package libntfs

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
)

// StreamInfo describes a single $DATA stream on a file.
//
// A file always has an unnamed stream, reported with an empty Name, and may
// carry any number of alternate data streams alongside it. Directories have no
// unnamed stream but can still carry alternate streams.
type StreamInfo struct {
	Name          string          `json:"name"`           // Stream name; empty for the default unnamed stream
	Size          uint64          `json:"size"`           // Stream length in bytes
	AllocatedSize uint64          `json:"allocated_size"` // Allocated size on disk; equals Size for resident streams
	Resident      bool            `json:"resident"`       // True when the content lives inside the MFT record
	Support       FileReadSupport `json:"support"`
}

// IsAlternate reports whether this is an alternate data stream rather than the
// file's default unnamed stream.
func (s StreamInfo) IsAlternate() bool {
	return s.Name != ""
}

// DataStreams returns every $DATA attribute on the entry, including alternate
// data streams. It needs no Volume, so it composes with ParseMFTRecord to
// enumerate stream names from a standalone $MFT, though reading their content
// still requires the volume the records came from.
func (e *MFTEntry) DataStreams() []*Attribute {
	return e.FindAllAttributes(AttrTypeData)
}

// Streams lists the file's $DATA streams, unnamed first when present. A file
// whose content is not to be had and whose record holds no unnamed stream, as
// one that lost it ([ErrDataStreamLost]), is listed with one anyway,
// unreadable, at the size its $FILE_NAME gives.
func (f *File) Streams() []StreamInfo {
	return f.volume.streamsFromEntry(f.entryNum, f.entry, f.volume.resolveContent(f.entry))
}

// streamsFromEntry describes an entry's $DATA streams without needing a File,
// so a report over the whole MFT can list streams without opening every record.
//
// content says where the entry's content lives when its unnamed stream does
// not hold it, and is nil when it does. It is passed in rather than resolved
// here so that this and [File.ReadSupport] cannot disagree about whether a
// stream holds content: the unnamed stream of a compacted, deduplicated or
// placeholder file is listed unreadable in both. A compressed stream is judged
// by the same compressionUnitError as a read.
func (v *Volume) streamsFromEntry(entryNum uint64, e *MFTEntry, content *contentState) []StreamInfo {
	if e == nil {
		return nil
	}

	attrs := e.DataStreams()
	streams := make([]StreamInfo, 0, len(attrs))

	for _, attr := range attrs {
		info := StreamInfo{
			Name:     attributeName(attr),
			Resident: attr.Resident != nil,
			Support:  attr.ReadSupport(),
		}
		v.applyCompressionSupport(&info.Support, entryNum, attr)
		applyContentSupport(&info.Support, contentForStream(content, attr))

		if attr.Resident != nil {
			info.Size = uint64(len(attr.Resident.Value))
			info.AllocatedSize = info.Size
		} else if attr.NonResident != nil {
			info.Size = attr.NonResident.RealSize
			info.AllocatedSize = attr.NonResident.AllocatedSize
		}

		if info.Name == "" {
			// Keep the default stream first regardless of on-disk attribute order.
			streams = append([]StreamInfo{info}, streams...)
			continue
		}

		streams = append(streams, info)
	}

	if contentStreamMissing(e, content) {
		// The stream is not on the record, but it is listed, so a caller going
		// through the streams meets why the content is not to be had rather
		// than a file that seems to have none.
		missing := StreamInfo{Size: fileNameSize(e)}
		applyContentSupport(&missing.Support, content)
		streams = append([]StreamInfo{missing}, streams...)
	}

	return streams
}

// OpenStream opens one of the file's $DATA streams by name, returning a File
// that reads that stream. An empty name selects the default unnamed stream.
//
// Stream names are matched case-insensitively, matching NTFS itself. A name
// with no matching stream returns ErrAttributeNotFound.
//
// The returned File supports the full read API, including compressed and sparse
// streams, and carries its own read offset independent of the file it came from.
func (f *File) OpenStream(name string) (*File, error) {
	if f.volume.IsClosed() {
		return nil, ErrVolumeClosed
	}

	if name == "" {
		// Return an independent handle rather than the receiver, so the caller's
		// read offset is its own.
		return &File{
			volume:   f.volume,
			entry:    f.entry,
			entryNum: f.entryNum,
			name:     f.name,
			isDir:    f.isDir,
			size:     f.size,
			dataAttr: f.dataAttr,
			// The unnamed stream is the content stream, so where its content
			// lives applies to this handle exactly as it does to the file.
			content: f.content,
		}, nil
	}

	attr := f.findStreamAttribute(name)
	if attr == nil {
		return nil, fmt.Errorf("%w: $DATA stream %q on entry %d",
			ErrAttributeNotFound, name, f.entryNum)
	}

	stream := &File{
		volume:   f.volume,
		entry:    f.entry,
		entryNum: f.entryNum,
		name:     f.name + ":" + attributeName(attr),
		// A named stream holds file content even when its host entry is a
		// directory, so it must not inherit the directory's read block.
		isDir:    false,
		dataAttr: attr,
		// content is deliberately left nil. A named stream is not what a
		// reparse point redirects: WofCompressedData holds the compressed
		// bytes, and a caller decoding them itself has to be able to read it.
	}

	if attr.Resident != nil {
		stream.size = uint64(len(attr.Resident.Value))
	} else if attr.NonResident != nil {
		stream.size = attr.NonResident.RealSize
	}

	return stream, nil
}

// readStreamChunks reads f from offset up to size, len(chunk) bytes at a time,
// for a walk that has to say what it could not read. name labels the stream in
// the errors it makes.
//
// Each piece read goes to deliver with its stream offset; deliver must not
// keep data, which the next read overwrites. A chunk that fails to read is
// read again unit bytes at a time, so a bad sector costs the walk one unit
// rather than the whole chunk. A unit that still fails goes to lose as
// SkipReadError, after whatever part of it did read has gone to deliver, or as
// SkipUnaddressable when a run places it outside the volume. A run list that
// ends before size sends the rest of the stream to lose as SkipUnaddressable,
// with an error matching ErrStreamUnaddressable. A nil from lose carries on
// past the stretch; an error stops the read and is returned, as are ctx's
// error, checked before each read, and ErrVolumeClosed.
func readStreamChunks(ctx context.Context, f *File, name string, offset, size int64, chunk []byte, unit int64,
	deliver func(data []byte, at int64) error,
	lose func(at, length int64, reason SkipReason, err error) error,
) error {
	if unit <= 0 || unit > int64(len(chunk)) {
		unit = int64(len(chunk))
	}
	var retryEnd int64

	for offset < size {
		if err := ctx.Err(); err != nil {
			return err
		}

		step := int64(len(chunk))
		if offset < retryEnd {
			step = unit
		}
		want := min(step, size-offset)

		n, err := f.ReadAt(chunk[:want], offset)
		switch {
		case int64(n) == want && (err == nil || errors.Is(err, io.EOF)):
			if err := deliver(chunk[:n], offset); err != nil {
				return err
			}
			offset += want

		case err == nil || errors.Is(err, io.EOF) || errors.Is(err, ErrStreamUnaddressable):
			// The runs end here, so nothing past them can be read.
			if err := deliver(chunk[:n], offset); err != nil {
				return err
			}
			end := offset + int64(n)
			lost := fmt.Errorf("%w: %s declares %d bytes and its runs end at %d",
				ErrStreamUnaddressable, name, size, end)
			if err := lose(end, size-end, SkipUnaddressable, lost); err != nil {
				return err
			}
			offset = size

		case errors.Is(err, ErrVolumeClosed):
			return err

		case want > unit:
			retryEnd = offset + want

		default:
			if err := deliver(chunk[:n], offset); err != nil {
				return err
			}
			reason := SkipReadError
			if errors.Is(err, ErrInvalidCluster) {
				// The run list places these bytes outside the volume; the
				// runs after it may still place the rest of the stream.
				reason = SkipUnaddressable
			}
			if err := lose(offset+int64(n), want-int64(n), reason, err); err != nil {
				return err
			}
			offset += want
		}
	}

	return nil
}

// findStreamAttribute returns the named $DATA attribute, preferring an exact
// match before falling back to a case-insensitive one.
func (f *File) findStreamAttribute(name string) *Attribute {
	var fallback *Attribute

	for _, attr := range f.entry.DataStreams() {
		attrName := attributeName(attr)
		if attrName == name {
			return attr
		}
		if fallback == nil && strings.EqualFold(attrName, name) {
			fallback = attr
		}
	}

	return fallback
}
