package libntfs

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"
)

// USN journal locations and limits.
const (
	USNJournalPath   = "$UsnJrnl" // Entry name inside the $Extend directory
	USNJournalStream = "$J"       // Named $DATA stream holding the records
	USNMaxStream     = "$Max"     // Named $DATA stream holding journal limits

	// USNRecordV2HeaderSize is the fixed portion of a V2 record, before the name.
	USNRecordV2HeaderSize = 60
	// USNRecordV3HeaderSize is the fixed portion of a V3 record, before the name.
	USNRecordV3HeaderSize = 76
	// USNRecordV4HeaderSize is the fixed portion of a V4 extent record.
	USNRecordV4HeaderSize = 64

	// USNMaxRecordLength bounds a single record, guarding against a corrupt
	// length field sending the walk off into nonsense.
	USNMaxRecordLength = 64 << 10

	// usnChunkSize is how much of $J is read per iteration while streaming.
	usnChunkSize = 1 << 20

	// usnAlignment is the boundary records are laid out on.
	usnAlignment = 8

	// usnCancelCheckInterval is how many loop steps pass between cancellation
	// checks while walking a buffer. A step over sparse space advances only 8
	// bytes, so checking every one would put a ctx.Err call on the hottest path
	// in the walk to no benefit; a few thousand steps is still sub-millisecond.
	usnCancelCheckInterval = 4096
)

// USN change reasons.
const (
	USNReasonDataOverwrite       = 0x00000001
	USNReasonDataExtend          = 0x00000002
	USNReasonDataTruncation      = 0x00000004
	USNReasonNamedDataOverwrite  = 0x00000010
	USNReasonNamedDataExtend     = 0x00000020
	USNReasonNamedDataTruncation = 0x00000040
	USNReasonFileCreate          = 0x00000100
	USNReasonFileDelete          = 0x00000200
	USNReasonEAChange            = 0x00000400
	USNReasonSecurityChange      = 0x00000800
	USNReasonRenameOldName       = 0x00001000
	USNReasonRenameNewName       = 0x00002000
	USNReasonIndexableChange     = 0x00004000
	USNReasonBasicInfoChange     = 0x00008000
	USNReasonHardLinkChange      = 0x00010000
	USNReasonCompressionChange   = 0x00020000
	USNReasonEncryptionChange    = 0x00040000
	USNReasonObjectIDChange      = 0x00080000
	USNReasonReparsePointChange  = 0x00100000
	USNReasonStreamChange        = 0x00200000
	USNReasonTransactedChange    = 0x00400000
	USNReasonIntegrityChange     = 0x00800000
	USNReasonDesiredStorageClass = 0x01000000
	USNReasonClose               = 0x80000000
)

// usnReasonNames pairs each reason bit with its name, ordered so the common
// lifecycle events read first.
var usnReasonNames = []struct {
	mask uint32
	name string
}{
	{USNReasonFileCreate, "FileCreate"},
	{USNReasonFileDelete, "FileDelete"},
	{USNReasonRenameOldName, "RenameOldName"},
	{USNReasonRenameNewName, "RenameNewName"},
	{USNReasonDataOverwrite, "DataOverwrite"},
	{USNReasonDataExtend, "DataExtend"},
	{USNReasonDataTruncation, "DataTruncation"},
	{USNReasonNamedDataOverwrite, "NamedDataOverwrite"},
	{USNReasonNamedDataExtend, "NamedDataExtend"},
	{USNReasonNamedDataTruncation, "NamedDataTruncation"},
	{USNReasonEAChange, "EAChange"},
	{USNReasonSecurityChange, "SecurityChange"},
	{USNReasonIndexableChange, "IndexableChange"},
	{USNReasonBasicInfoChange, "BasicInfoChange"},
	{USNReasonHardLinkChange, "HardLinkChange"},
	{USNReasonCompressionChange, "CompressionChange"},
	{USNReasonEncryptionChange, "EncryptionChange"},
	{USNReasonObjectIDChange, "ObjectIDChange"},
	{USNReasonReparsePointChange, "ReparsePointChange"},
	{USNReasonStreamChange, "StreamChange"},
	{USNReasonTransactedChange, "TransactedChange"},
	{USNReasonIntegrityChange, "IntegrityChange"},
	{USNReasonDesiredStorageClass, "DesiredStorageClassChange"},
	{USNReasonClose, "Close"},
}

// USNRecord is one entry from the USN change journal.
//
// Version 4 records track extents rather than name changes: they carry no
// timestamp and no file name, so those fields are zero for them.
type USNRecord struct {
	MajorVersion uint16 `json:"major_version"`
	MinorVersion uint16 `json:"minor_version"`
	USN          int64  `json:"usn"`

	// FileReference is the MFT record number of the changed file and
	// FileSequence that record's sequence number; ParentReference and
	// ParentSequence are the same pair for the directory containing it. The
	// sequence numbers are what let a journal entry be tied to the right
	// occupant of a reused record, and they match [NTFSFile.SequenceNumber] and
	// [NTFSFile.ParentSequence] in a volume report.
	FileReference   uint64 `json:"file_reference"`
	FileSequence    uint16 `json:"file_sequence"`
	ParentReference uint64 `json:"parent_reference"`
	ParentSequence  uint16 `json:"parent_sequence"`

	Timestamp      time.Time `json:"timestamp"`
	Reason         uint32    `json:"reason"`
	SourceInfo     uint32    `json:"source_info"`
	SecurityID     uint32    `json:"security_id"`
	FileAttributes uint32    `json:"file_attributes"`
	Name           string    `json:"name"`
}

// ReasonNames decodes the reason bitmask into readable names. Bits with no known
// name are reported as a trailing hex value so nothing is silently dropped.
func (r *USNRecord) ReasonNames() []string {
	var (
		names     []string
		remaining = r.Reason
	)

	for _, reason := range usnReasonNames {
		if r.Reason&reason.mask != 0 {
			names = append(names, reason.name)
			remaining &^= reason.mask
		}
	}

	if remaining != 0 {
		names = append(names, fmt.Sprintf("0x%08X", remaining))
	}

	return names
}

// IsDirectory reports whether the record describes a directory.
func (r *USNRecord) IsDirectory() bool {
	return r.FileAttributes&FileAttrDirectory != 0
}

// ParseUSNRecord parses a single USN record from the front of buf, returning the
// record and the number of bytes it occupies. It needs no Volume, so it can be
// pointed at an extracted $J file.
//
// Versions 2, 3, and 4 are decoded. A record length of zero means padding or
// sparse space rather than a record, and returns an error wrapping
// ErrInvalidUSNRecord. A record extending past the end of buf returns
// io.ErrUnexpectedEOF, which a chunked reader should treat as a signal to supply
// more data rather than as corruption.
func ParseUSNRecord(buf []byte) (*USNRecord, int, error) {
	if len(buf) < 4 {
		return nil, 0, io.ErrUnexpectedEOF
	}

	recordLength := int(ReadUint32LE(buf, 0))

	if recordLength == 0 {
		return nil, 0, fmt.Errorf("%w: zero record length", ErrInvalidUSNRecord)
	}

	if recordLength < USNRecordV4HeaderSize || recordLength > USNMaxRecordLength {
		return nil, 0, fmt.Errorf("%w: implausible record length %d",
			ErrInvalidUSNRecord, recordLength)
	}

	if recordLength > len(buf) {
		return nil, 0, io.ErrUnexpectedEOF
	}

	if len(buf) < 8 {
		return nil, 0, io.ErrUnexpectedEOF
	}

	record := &USNRecord{
		MajorVersion: ReadUint16LE(buf, 4),
		MinorVersion: ReadUint16LE(buf, 6),
	}

	var err error

	switch record.MajorVersion {
	case 2:
		err = parseUSNRecordV2(buf[:recordLength], record)
	case 3:
		err = parseUSNRecordV3(buf[:recordLength], record)
	case 4:
		err = parseUSNRecordV4(buf[:recordLength], record)
	default:
		return nil, recordLength, fmt.Errorf("%w: unsupported version %d.%d",
			ErrInvalidUSNRecord, record.MajorVersion, record.MinorVersion)
	}
	if err != nil {
		return nil, recordLength, err
	}

	return record, recordLength, nil
}

// parseUSNRecordV2 decodes a version 2 record, which uses 64-bit file references.
func parseUSNRecordV2(buf []byte, record *USNRecord) error {
	if len(buf) < USNRecordV2HeaderSize {
		return fmt.Errorf("%w: V2 record is %d bytes, need %d",
			ErrInvalidUSNRecord, len(buf), USNRecordV2HeaderSize)
	}

	record.FileReference = fileReferenceRecordNumber(ReadUint64LE(buf, 8))
	record.FileSequence = ReadUint16LE(buf, 14)
	record.ParentReference = fileReferenceRecordNumber(ReadUint64LE(buf, 16))
	record.ParentSequence = ReadUint16LE(buf, 22)
	record.USN = int64(ReadUint64LE(buf, 24))
	record.Timestamp = NTFSTimeToTime(ReadUint64LE(buf, 32))
	record.Reason = ReadUint32LE(buf, 40)
	record.SourceInfo = ReadUint32LE(buf, 44)
	record.SecurityID = ReadUint32LE(buf, 48)
	record.FileAttributes = ReadUint32LE(buf, 52)

	return readUSNName(buf, record, 56, 58)
}

// parseUSNRecordV3 decodes a version 3 record, which widens both file references
// to 128 bits. On NTFS the leading 8 bytes still hold the familiar reference.
func parseUSNRecordV3(buf []byte, record *USNRecord) error {
	if len(buf) < USNRecordV3HeaderSize {
		return fmt.Errorf("%w: V3 record is %d bytes, need %d",
			ErrInvalidUSNRecord, len(buf), USNRecordV3HeaderSize)
	}

	record.FileReference = fileReferenceRecordNumber(ReadUint64LE(buf, 8))
	record.FileSequence = ReadUint16LE(buf, 14)
	record.ParentReference = fileReferenceRecordNumber(ReadUint64LE(buf, 24))
	record.ParentSequence = ReadUint16LE(buf, 30)
	record.USN = int64(ReadUint64LE(buf, 40))
	record.Timestamp = NTFSTimeToTime(ReadUint64LE(buf, 48))
	record.Reason = ReadUint32LE(buf, 56)
	record.SourceInfo = ReadUint32LE(buf, 60)
	record.SecurityID = ReadUint32LE(buf, 64)
	record.FileAttributes = ReadUint32LE(buf, 68)

	return readUSNName(buf, record, 72, 74)
}

// parseUSNRecordV4 decodes a version 4 extent record. These track ranges written
// within a file and carry neither a timestamp nor a name.
func parseUSNRecordV4(buf []byte, record *USNRecord) error {
	if len(buf) < USNRecordV4HeaderSize {
		return fmt.Errorf("%w: V4 record is %d bytes, need %d",
			ErrInvalidUSNRecord, len(buf), USNRecordV4HeaderSize)
	}

	record.FileReference = fileReferenceRecordNumber(ReadUint64LE(buf, 8))
	record.FileSequence = ReadUint16LE(buf, 14)
	record.ParentReference = fileReferenceRecordNumber(ReadUint64LE(buf, 24))
	record.ParentSequence = ReadUint16LE(buf, 30)
	record.USN = int64(ReadUint64LE(buf, 40))
	record.Reason = ReadUint32LE(buf, 48)
	record.SourceInfo = ReadUint32LE(buf, 52)

	return nil
}

// readUSNName reads the record's file name using the length and offset fields at
// the given positions.
func readUSNName(buf []byte, record *USNRecord, lengthOffset, offsetOffset int) error {
	nameLength := int(ReadUint16LE(buf, lengthOffset))
	nameOffset := int(ReadUint16LE(buf, offsetOffset))

	if nameLength == 0 {
		return nil
	}

	if nameOffset < 0 || nameOffset+nameLength > len(buf) {
		return fmt.Errorf("%w: name at %d+%d exceeds the %d byte record",
			ErrInvalidUSNRecord, nameOffset, nameLength, len(buf))
	}

	r := NewBinaryReader(buf[nameOffset:])
	name, err := r.ReadUTF16String(nameLength / 2)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidUSNRecord, err)
	}

	record.Name = name

	return nil
}

// usnStreamName names the journal in a [StreamError] from a volume walk.
const usnStreamName = USNJournalPath + ":" + USNJournalStream

// USNWalkConfig sets what a walk of the change journal does about a stretch of
// $J that holds bytes but no record it can deliver. The zero value walks as
// [EachUSNRecord] and [Volume.EachUSNRecord] do.
//
// A stretch starts at bytes that are not zero and do not parse as a record
// (SkipCorruptRecord), a record the end of the journal cuts off
// (SkipTruncatedRecord), a read that fails (SkipReadError), or the end of the
// journal's run list before its size (SkipUnaddressable). It runs to the next
// record, or to the next zero bytes, or to the end of the journal, and takes
// the reason of its first bytes. Zero bytes are never a stretch: they are the
// journal's sparse front and the padding NTFS leaves at the end of a page, and
// a healthy journal holds nothing else that is not a record. A failed read is
// retried a cluster at a time, so a stretch it starts covers only the clusters
// that would not read.
type USNWalkConfig struct {
	// StopOnReadError makes the walk fail at the first stretch, returning the
	// *StreamError OnSkip would have received, after delivering every record
	// before it. A nil return then means every byte of the journal was either a
	// delivered record or zero.
	StopOnReadError bool

	// OnSkip is called once for each stretch, with where it starts (from the
	// start of the journal, or of buf), how many bytes it covers, the reason,
	// and a *StreamError carrying those and the cause. A nil return continues
	// the walk; an error stops it and is returned unchanged. It is called
	// between records, in journal order, never concurrently with the walk's
	// callback, and not at all when StopOnReadError is set.
	OnSkip func(offset, length int64, reason SkipReason, err error) error
}

// errUSNRecordCutOff is why the bytes at the end of a journal that begin a
// record but stop short of its length are not delivered.
var errUSNRecordCutOff = fmt.Errorf("%w: record runs past the end of the journal: %w",
	ErrInvalidUSNRecord, io.ErrUnexpectedEOF)

// EachUSNRecordWithConfig is [EachUSNRecordContext] with a walk configuration:
// see [USNWalkConfig]. Offsets are from the start of buf. Nothing is read, so
// the only stretches are bytes that do not parse and a record cut off by the
// end of buf.
func EachUSNRecordWithConfig(ctx context.Context, buf []byte, cfg USNWalkConfig, fn func(*USNRecord) error) error {
	if ctx == nil {
		ctx = context.Background()
	}

	w := newUSNWalk(ctx, "", cfg, fn)
	if err := w.feed(buf, 0); err != nil {
		return err
	}
	return w.finish(int64(len(buf)))
}

// EachUSNRecord walks every record in a $J buffer, calling fn for each one.
//
// Zero-filled regions, which is how the sparse front of $J and inter-record
// padding read, are skipped. Malformed records are skipped rather than ending
// the walk, so damage in one region does not hide the records after it;
// [EachUSNRecordWithConfig] refuses or reports them instead. If fn returns a
// non-nil error, iteration stops and that error is returned.
func EachUSNRecord(buf []byte, fn func(*USNRecord) error) error {
	return EachUSNRecordWithConfig(context.Background(), buf, USNWalkConfig{}, fn)
}

// EachUSNRecordContext is [EachUSNRecord] with cancellation. Cancelling ctx
// stops the walk and returns the context's error.
func EachUSNRecordContext(ctx context.Context, buf []byte, fn func(*USNRecord) error) error {
	return EachUSNRecordWithConfig(ctx, buf, USNWalkConfig{}, fn)
}

// usnWalk walks a change journal handed to it a piece at a time, in order. A
// record split across two pieces is carried into the next, and a stretch being
// passed over stays open until a record, padding or the end of the journal
// closes it, so it is reported once however many pieces it spans.
type usnWalk struct {
	ctx    context.Context
	stream string
	cfg    USNWalkConfig
	fn     func(*USNRecord) error

	// carry is the start of a record that runs past the last piece, for the
	// next one to complete.
	carry []byte
	// skip is how far a record that did not parse, but whose length was
	// believable, reaches into the next piece: the walk resumes where it ends.
	skip int

	stretch *StreamError // The stretch being passed over, or nil
	joined  []SkipReason // Other reasons whose errors were joined into it

	sinceCheck int
}

func newUSNWalk(ctx context.Context, stream string, cfg USNWalkConfig, fn func(*USNRecord) error) *usnWalk {
	return &usnWalk{
		ctx:    ctx,
		stream: stream,
		cfg:    cfg,
		fn:     fn,
		// Primed so the first step checks: a walk started under an already
		// cancelled context must stop, however short the journal is.
		sinceCheck: usnCancelCheckInterval - 1,
	}
}

// guaranteed reports whether the walk must account for every stretch.
func (w *usnWalk) guaranteed() bool {
	return w.cfg.StopOnReadError || w.cfg.OnSkip != nil
}

// feed walks piece, whose first byte is at offset at in the journal, straight
// after the last piece's last byte.
func (w *usnWalk) feed(piece []byte, at int64) error {
	if w.skip > 0 {
		n := min(w.skip, len(piece))
		piece, at, w.skip = piece[n:], at+int64(n), w.skip-n
	}

	data, base := piece, at
	if len(w.carry) > 0 {
		data = append(w.carry, piece...)
		base = at - int64(len(w.carry))
	}

	end, err := w.scan(data, base, false)
	if err != nil {
		return err
	}
	if end > len(data) {
		w.skip, end = end-len(data), len(data)
	}

	// Copied, not resliced: the caller reuses piece for its next read.
	w.carry = append(w.carry[:0], data[end:]...)
	return nil
}

// scan walks the records in data, whose first byte is at offset base in the
// journal, and returns where it stopped, which may be past the end of data when
// a record that did not parse was believed to run on. Unless final, it stops at
// a record that runs past the end, for the next piece to complete.
func (w *usnWalk) scan(data []byte, base int64, final bool) (int, error) {
	offset := 0

	for offset+4 <= len(data) {
		// Cancellation is checked every so many steps rather than every one:
		// stepping over padding advances 8 bytes at a time, and a ctx.Err call
		// per step would cost more than the scan it guards.
		if w.sinceCheck++; w.sinceCheck >= usnCancelCheckInterval {
			w.sinceCheck = 0
			if err := w.ctx.Err(); err != nil {
				return offset, err
			}
		}

		at := base + int64(offset)

		// Zero bytes are padding, or the sparse front of $J. Records are 8-byte
		// aligned, so stepping by the alignment is both correct and much faster
		// than a byte-at-a-time scan.
		if ReadUint32LE(data, offset) == 0 {
			if err := w.close(at); err != nil {
				return offset, err
			}
			offset += usnAlignment
			continue
		}

		record, consumed, err := ParseUSNRecord(data[offset:])
		if err == io.ErrUnexpectedEOF {
			if !final {
				return offset, nil
			}
			w.open(at, SkipTruncatedRecord, errUSNRecordCutOff)
			return len(data), nil
		}

		if err != nil {
			w.open(at, SkipCorruptRecord, err)
			// Step past the record when its length was believable; otherwise
			// resynchronise on the next alignment boundary.
			if consumed >= USNRecordV4HeaderSize {
				offset += AlignUp(consumed, usnAlignment)
			} else {
				offset += usnAlignment
			}
			continue
		}

		if err := w.close(at); err != nil {
			return offset, err
		}
		if err := w.fn(record); err != nil {
			return offset, err
		}
		offset += AlignUp(consumed, usnAlignment)
	}

	// Too few bytes are left for a record's length field. At the end of the
	// journal they are the start of a record cut off, unless they are padding.
	if final && offset < len(data) && !isZero(data[offset:]) {
		w.open(base+int64(offset), SkipTruncatedRecord, errUSNRecordCutOff)
		offset = len(data)
	}

	return offset, nil
}

// open starts a stretch at offset for reason, or adds to the open one, which
// keeps the reason of its first bytes. The error of a different reason is
// joined in once, so a caller matching *IOError still finds a failed read
// inside a stretch that began with bytes that did not parse.
func (w *usnWalk) open(offset int64, reason SkipReason, err error) {
	if w.stretch == nil {
		w.stretch = &StreamError{Stream: w.stream, Offset: offset, Reason: reason, Err: err}
		w.joined = w.joined[:0]
		return
	}
	if reason == w.stretch.Reason || slices.Contains(w.joined, reason) {
		return
	}
	w.stretch.Err = errors.Join(w.stretch.Err, err)
	w.joined = append(w.joined, reason)
}

// close ends the open stretch at end, then refuses or reports it as the walk's
// configuration says. A default walk passes over it in silence, as it always
// has.
func (w *usnWalk) close(end int64) error {
	stretch := w.stretch
	if stretch == nil {
		return nil
	}
	w.stretch = nil
	stretch.Length = end - stretch.Offset

	switch {
	case w.cfg.StopOnReadError:
		return stretch
	case w.cfg.OnSkip != nil:
		return w.cfg.OnSkip(stretch.Offset, stretch.Length, stretch.Reason, stretch)
	}
	return nil
}

// lose records that length bytes at offset at could not be read, for reason.
// A record carried into them from the last piece is lost with them.
func (w *usnWalk) lose(at, length int64, reason SkipReason, err error) error {
	start := at - int64(len(w.carry))
	w.carry, w.skip = w.carry[:0], 0

	if !w.guaranteed() {
		// A default walk passes over records that do not parse, but it never
		// claimed to pass over bytes it could not read. It stops here and says
		// why, rather than ending early with nil.
		return &StreamError{Stream: w.stream, Offset: start, Length: at + length - start, Reason: reason, Err: err}
	}

	w.open(start, reason, err)
	return nil
}

// finish ends the walk where the journal ends, at offset end: a record still
// carried was cut off, and an open stretch runs to the end.
func (w *usnWalk) finish(end int64) error {
	if len(w.carry) > 0 {
		carry := w.carry
		w.carry = nil
		if _, err := w.scan(carry, end-int64(len(carry)), true); err != nil {
			return err
		}
	}
	return w.close(end)
}

// isZero reports whether every byte of b is zero.
func isZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

// OpenUSNJournal opens the $J stream of \$Extend\$UsnJrnl, which holds the
// change journal records.
func (v *Volume) OpenUSNJournal() (*File, error) {
	if v.IsClosed() {
		return nil, ErrVolumeClosed
	}

	extend, err := v.Open(MFTEntryExtend)
	if err != nil {
		return nil, fmt.Errorf("open $Extend: %w", err)
	}

	entries, err := extend.ReadDir()
	if err != nil {
		return nil, fmt.Errorf("read $Extend: %w", err)
	}

	for _, entry := range entries {
		if entry.Deleted || entry.Name != USNJournalPath {
			continue
		}

		journal, err := v.Open(entry.EntryNum)
		if err != nil {
			return nil, fmt.Errorf("open %s: %w", USNJournalPath, err)
		}

		return journal.OpenStream(USNJournalStream)
	}

	return nil, fmt.Errorf("%w: %s not found in $Extend",
		ErrFileNotFound, USNJournalPath)
}

// EachUSNRecord walks the volume's change journal, calling fn for every record.
//
// The journal is read in chunks rather than loaded whole, since $J routinely
// runs to gigabytes, and its sparse leading region is skipped outright using the
// stream's data runs. Records that do not parse are passed over, as in
// [EachUSNRecord]; a read that fails, or a run list that ends before the
// journal does, stops the walk with a *StreamError. If fn returns a non-nil
// error, iteration stops and that error is returned.
func (v *Volume) EachUSNRecord(fn func(*USNRecord) error) error {
	return v.EachUSNRecordWithConfig(context.Background(), USNWalkConfig{}, fn)
}

// EachUSNRecordContext is [Volume.EachUSNRecord] with cancellation.
//
// $J routinely runs to gigabytes, so this is one of the long operations on a
// large volume. Cancelling ctx stops the walk between chunks and returns the
// context's error; records already handed to fn stay handed over.
func (v *Volume) EachUSNRecordContext(ctx context.Context, fn func(*USNRecord) error) error {
	return v.EachUSNRecordWithConfig(ctx, USNWalkConfig{}, fn)
}

// EachUSNRecordWithConfig is [Volume.EachUSNRecordContext] with a walk
// configuration: see [USNWalkConfig]. Offsets are from the start of $J.
//
// With the zero configuration, a read that fails or a run list that ends early
// stops the walk with the *StreamError that says where, after every record
// before it has been delivered. Up to v0.3.6 the walk stopped there and
// returned nil.
func (v *Volume) EachUSNRecordWithConfig(ctx context.Context, cfg USNWalkConfig, fn func(*USNRecord) error) error {
	if ctx == nil {
		ctx = context.Background()
	}

	journal, err := v.OpenUSNJournal()
	if err != nil {
		return err
	}

	size := journal.Size()
	offset := usnFirstAllocatedOffset(journal, v.BytesPerCluster())
	if size <= 0 || offset >= size {
		return nil
	}

	w := newUSNWalk(ctx, usnStreamName, cfg, fn)
	// A bad sector costs the walk its cluster rather than a whole chunk.
	err = readStreamChunks(ctx, journal, usnStreamName, offset, size, make([]byte, usnChunkSize),
		int64(v.BytesPerCluster()), w.feed, w.lose)
	if err != nil {
		return err
	}
	return w.finish(size)
}

// usnFirstAllocatedOffset returns the logical offset of the first allocated byte
// of the journal, skipping the sparse region that $J carries at its front.
func usnFirstAllocatedOffset(journal *File, bytesPerCluster uint32) int64 {
	attr := journal.dataAttr
	if attr == nil || attr.NonResident == nil || bytesPerCluster == 0 {
		return 0
	}

	var offset int64
	for _, run := range attr.NonResident.DataRuns {
		if !run.IsSparse {
			break
		}
		offset += int64(run.LengthClusters * uint64(bytesPerCluster))
	}

	return offset
}
