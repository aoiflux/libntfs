package libntfs

import (
	"fmt"
	"io"
	"math/bits"
)

// Everything in this library that can modify a volume lives in this file, and
// nothing here is reachable without a handle that was deliberately opened for
// writing.
//
// # The boundary
//
// libntfs is a forensic reader first. Reads are the whole point of the library;
// writes exist only to support the narrow case of patching bytes back into an
// image that a caller owns. The two are kept apart on purpose:
//
//   - A volume opened with [OpenReadOnly], or Options.ReadOnly, refuses every
//     entry point below with [ErrReadOnlyMode] before touching the handle, and
//     holds a reader that cannot be asserted back to an [io.WriterAt].
//   - A volume opened with [Open] over a reader that is not an [io.WriterAt]
//     refuses them with [ErrReadOnlyVolume].
//   - Only [Open] over a reader that does implement [io.WriterAt] produces a
//     writable volume, and [Volume.IsWritable] says so.
//
// Read APIs never call anything here. A caller that never opens a writable
// volume cannot reach a write through any code path in this package.
//
// # What writing supports
//
// In-place overwrites of the same length, and nothing else. No allocation, no
// growth, no truncation, no metadata repair, no journal updates. Sparse,
// compressed, and encrypted streams are refused rather than guessed at. A write
// through this library leaves the file system exactly as consistent as it found
// it, which on a live or half-understood volume is not a guarantee worth
// relying on — take an image and work on the copy.

// IsWritable reports whether this volume supports in-place writes.
//
// It is false for a volume opened read-only and for one whose reader does not
// implement [io.WriterAt]. Use [Volume.IsReadOnly] to tell those two apart.
func (v *Volume) IsWritable() bool {
	return !v.readOnly && v.writer != nil
}

// checkWritable is the single gate every write entry point passes through.
//
// Ordering matters for the error a caller sees: a closed volume is closed
// whatever its mode, a volume opened read-only reports that it was asked to be,
// and only then does the handle's own capability come into it.
func (v *Volume) checkWritable() error {
	if v.IsClosed() {
		return ErrVolumeClosed
	}

	if v.readOnly {
		return ErrReadOnlyMode
	}

	if v.writer == nil {
		return ErrReadOnlyVolume
	}

	return nil
}

// WriteAt writes len(p) bytes to the volume at the given image-absolute offset.
//
// The offset is in the space the library reports offsets in, matching
// [Volume.ReadAt]: it includes Options.BaseOffset, and one below that is not on
// this volume and returns [ErrInvalidOffset].
//
// This method is thread-safe and requires a writable volume: one opened with
// [Open] over a handle implementing [io.WriterAt]. A read-only volume returns
// [ErrReadOnlyMode] and a non-writable handle returns [ErrReadOnlyVolume],
// in both cases without writing anything.
func (v *Volume) WriteAt(p []byte, offset int64) (int, error) {
	// The write gate comes first, before any arithmetic on the offset. A volume
	// that refuses writes must say so whatever it was handed; reporting a bad
	// offset for a handle that was never going to write would be the wrong
	// answer to the wrong question.
	if err := v.checkWritable(); err != nil {
		return 0, err
	}

	if offset < v.baseOffset {
		return 0, ErrInvalidOffset
	}

	return v.writeAtVolume(p, offset-v.baseOffset)
}

// writeAtVolume is [Volume.WriteAt] in volume space, which is what v.writer
// speaks.
//
// As with readAtVolume, the whole body sits below the translation on purpose:
// the sector alignment further down rounds to a boundary and then reads and
// writes back a window around it, and rounding an image offset here would
// centre that window in the wrong space — a read-modify-write that writes back
// bytes it never read.
func (v *Volume) writeAtVolume(p []byte, offset int64) (int, error) {
	defer v.writes.Add(1) // After the bytes land, so a read of the old ones is known to be

	if err := v.checkWritable(); err != nil {
		return 0, err
	}

	if offset < 0 {
		return 0, ErrInvalidOffset
	}

	if len(p) == 0 {
		return 0, nil
	}

	sectorSize := int64(v.bytesPerSector)
	if sectorSize > 0 {
		unalignedOffset := offset%sectorSize != 0
		unalignedLength := int64(len(p))%sectorSize != 0
		if unalignedOffset || unalignedLength {
			return v.writeAtSectorAligned(p, offset, sectorSize)
		}
	}

	n, err := v.writer.WriteAt(p, offset)
	if err != nil {
		return n, v.ioErrorAt("write", offset, len(p), err)
	}

	return n, nil
}

func (v *Volume) writeAtSectorAligned(p []byte, offset, sectorSize int64) (int, error) {
	alignedStart := offset - (offset % sectorSize)
	alignedEnd := alignUpInt64(offset+int64(len(p)), sectorSize)
	if alignedEnd <= alignedStart {
		return 0, ErrInvalidOffset
	}

	bufLen := alignedEnd - alignedStart
	buf := make([]byte, bufLen)

	if _, err := v.reader.ReadAt(buf, alignedStart); err != nil {
		return 0, v.ioErrorAt("read", alignedStart, len(buf), err)
	}

	copy(buf[offset-alignedStart:], p)

	n, err := v.writer.WriteAt(buf, alignedStart)
	if err != nil {
		return 0, v.ioErrorAt("write", alignedStart, len(buf), err)
	}
	if n != len(buf) {
		return 0, v.ioErrorAt("write", alignedStart, len(buf), io.ErrShortWrite)
	}

	return len(p), nil
}

// WriteDataRuns writes data into non-resident data runs at the logical stream offset.
//
// This method performs in-place overwrites only. It does not allocate clusters,
// update metadata, or support sparse/compressed/encrypted streams. It requires a
// writable volume; see [Volume.WriteAt] for what that means.
//
// Every run the write covers is checked before any byte is written, so a write
// that cannot be done whole changes nothing. It is refused with an error
// matching [ErrInvalidCluster] when a run reaches past the volume, whose bytes
// there belong to whatever follows it on the disk; [ErrInvalidDataRun] for a
// negative start cluster or a run length that overflows; [ErrStreamUnaddressable]
// when the runs end before the write does; and [ErrWriteUnsupported] for a
// sparse run. An I/O error part way can still leave the earlier runs written.
func (v *Volume) WriteDataRuns(runs []DataRun, offset int64, buf []byte) (int, error) {
	if len(buf) == 0 {
		return 0, nil
	}
	if offset < 0 {
		return 0, ErrInvalidOffset
	}

	if err := v.checkWritable(); err != nil {
		return 0, err
	}

	extents, err := v.writeExtents(runs, uint64(offset), uint64(len(buf)))
	if err != nil {
		return 0, err
	}

	written := 0
	for _, extent := range extents {
		part := buf[written : written+int(extent.length)]
		n, err := v.writeAtVolume(part, int64(extent.volumeOffset))
		written += n
		if err != nil {
			return written, err
		}
		if n != len(part) {
			return written, io.ErrShortWrite
		}
	}

	return written, nil
}

// writeExtent is one stretch of a write, placed on the volume.
type writeExtent struct {
	volumeOffset uint64
	length       uint64
}

// writeExtents places length bytes of a stream, from offset, on the volume
// through runs, or says why they cannot all be placed. It is the whole check
// WriteDataRuns makes before writing, so nothing is written for a write that
// would fail part way through its runs.
func (v *Volume) writeExtents(runs []DataRun, offset, length uint64) ([]writeExtent, error) {
	end, carry := bits.Add64(offset, length, 0)
	if carry != 0 {
		return nil, fmt.Errorf("%w: a %d byte write at %d overflows the stream's offsets", ErrInvalidOffset, length, offset)
	}

	var extents []writeExtent
	var runStart uint64
	for _, run := range runs {
		if runStart >= end {
			break
		}
		hi, runBytes := bits.Mul64(run.LengthClusters, uint64(v.bytesPerCluster))
		runEnd, carry := bits.Add64(runStart, runBytes, 0)
		if hi != 0 || carry != 0 {
			return nil, fmt.Errorf("%w: a run of %d clusters at stream offset %d overflows the stream's offsets",
				ErrInvalidDataRun, run.LengthClusters, runStart)
		}
		if runEnd <= offset {
			runStart = runEnd
			continue
		}

		from := max(offset, runStart)
		part := min(end, runEnd) - from
		switch {
		case run.IsSparse:
			return nil, fmt.Errorf("%w: %w at stream offset %d", ErrWriteUnsupported, ErrSparseData, from)
		case run.StartCluster < 0:
			return nil, fmt.Errorf("%w: negative start cluster %d", ErrInvalidDataRun, run.StartCluster)
		}
		start, inside := v.bytesInVolume(run.StartCluster, from-runStart, part)
		if inside < part {
			return nil, v.runOutsideVolumeError(run)
		}
		extents = append(extents, writeExtent{volumeOffset: start, length: part})
		runStart = runEnd
	}

	if runStart < end {
		return nil, fmt.Errorf("%w: the write ends at %d and the runs at %d", ErrStreamUnaddressable, end, runStart)
	}
	return extents, nil
}

// Write writes len(p) bytes to the file at the current file offset.
// The current offset is advanced by the number of bytes written.
func (f *File) Write(p []byte) (int, error) {
	f.readMu.Lock()
	defer f.readMu.Unlock()

	n, err := f.WriteAt(p, f.readPos)
	f.readPos += int64(n)
	return n, err
}

// WriteAt writes len(p) bytes to the file starting at the logical file offset.
//
// Current write support is intentionally narrow to avoid unsafe NTFS metadata edits:
//   - Requires a writable volume; a read-only one returns [ErrReadOnlyMode]
//   - Refuses sparse, compressed, and encrypted streams
//   - Refuses the unnamed stream of a file whose content is not in it, with an
//     error that also matches why. That includes a WOF-compacted file, though
//     its content reads
//   - Does not extend file size, and refuses a write past the valid data length
//     (InitializedSize), since Windows reads the bytes there as zero
//   - Writes nothing when a run it would write through is refused; see
//     [Volume.WriteDataRuns]
//
// Non-resident streams are written directly to their clusters. Resident streams,
// whose content lives inside the MFT record, are patched by rewriting that record
// with its fixups reapplied; the value cannot change length, and an attribute
// merged in from an extension record is refused rather than risking a write to
// the wrong record.
func (f *File) WriteAt(p []byte, offset int64) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}

	if err := f.volume.checkWritable(); err != nil {
		return 0, err
	}

	if f.isDir {
		return 0, ErrNotFile
	}

	if offset < 0 {
		return 0, ErrInvalidOffset
	}

	// A stream that is not the file's content takes no write: the bytes
	// would land where nothing reads them as the content. A file whose stream
	// is lost has nowhere to put them, and is told why.
	if err := f.content.writeError(); err != nil {
		return 0, fmt.Errorf("%w: %w", ErrWriteUnsupported, err)
	}

	if f.dataAttr == nil {
		return 0, ErrWriteUnsupported
	}

	if offset >= int64(f.size) {
		return 0, io.EOF
	}

	if f.dataAttr.Resident != nil {
		return f.writeResidentAt(f.dataAttr, p, offset)
	}

	if f.dataAttr.NonResident == nil {
		return 0, ErrWriteUnsupported
	}

	if f.dataAttr.IsEncrypted() {
		return 0, fmt.Errorf("%w: %v", ErrWriteUnsupported, ErrEncryptedData)
	}

	if f.dataAttr.IsCompressed() {
		return 0, fmt.Errorf("%w: %v", ErrWriteUnsupported, ErrCompressedData)
	}

	if f.dataAttr.IsSparse() {
		return 0, fmt.Errorf("%w: %v", ErrWriteUnsupported, ErrSparseData)
	}

	bytesToWrite := len(p)
	if offset+int64(bytesToWrite) > int64(f.size) {
		bytesToWrite = int(int64(f.size) - offset)
	}

	if bytesToWrite <= 0 {
		return 0, io.EOF
	}

	// Windows reads every byte past the valid data length as zero, so bytes
	// written there would never read back; making them count means raising
	// that length, a metadata update this write does not make.
	if end, valid := uint64(offset)+uint64(bytesToWrite), f.validDataLength(); end > valid {
		return 0, fmt.Errorf("%w: the write ends at %d, past the valid data length %d", ErrWriteUnsupported, end, valid)
	}

	n, err := f.volume.WriteDataRuns(f.dataAttr.NonResident.DataRuns, offset, p[:bytesToWrite])
	if err != nil {
		return n, err
	}

	if bytesToWrite < len(p) {
		return n, io.EOF
	}

	return n, nil
}
