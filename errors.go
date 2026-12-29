package libntfs

import (
	"errors"
	"fmt"
)

// Common errors
var (
	// ErrInvalidBootSector indicates the boot sector is invalid or corrupted.
	ErrInvalidBootSector = errors.New("invalid or corrupted NTFS boot sector")

	// ErrInvalidMagic indicates an unexpected magic number was encountered.
	ErrInvalidMagic = errors.New("invalid magic number")

	// ErrInvalidMFTEntry indicates an MFT entry is invalid or corrupted.
	ErrInvalidMFTEntry = errors.New("invalid or corrupted MFT entry")

	// ErrMFTEntryBlank indicates an MFT record whose signature is zero: a record
	// never written, or a region of the image that reads back as zeros. Only the
	// $MFT $BITMAP can say which; see [Volume.MFTRecordInUse]. It wraps
	// ErrInvalidMFTEntry.
	ErrMFTEntryBlank = fmt.Errorf("%w: entry not allocated", ErrInvalidMFTEntry)

	// ErrMFTEntryBAAD indicates an MFT record carrying the BAAD signature, which
	// NTFS writes over a record whose multi-sector transfer failed. It wraps
	// ErrInvalidMFTEntry.
	ErrMFTEntryBAAD = fmt.Errorf("%w: entry marked as bad (BAAD)", ErrInvalidMFTEntry)

	// ErrMFTEntryUnaddressable indicates an MFT record number the $MFT's own run
	// list does not locate: it falls in a sparse run, or past the last run, so
	// nothing was read. It wraps ErrInvalidMFTEntry.
	ErrMFTEntryUnaddressable = fmt.Errorf("%w: record is not located by the $MFT run list", ErrInvalidMFTEntry)

	// ErrIncompleteAttributeList indicates a record's $ATTRIBUTE_LIST could not
	// be resolved in full: the list itself, or an extension record it names,
	// could not be read, an extension record it names belongs to another file
	// ([ErrForeignExtensionRecord]), or an attribute it names was not found
	// there. The record still parses, holding what could be read; see
	// [MFTEntry.AttributeListError].
	ErrIncompleteAttributeList = errors.New("$ATTRIBUTE_LIST could not be resolved in full")

	// ErrForeignExtensionRecord indicates an extension record a file's
	// $ATTRIBUTE_LIST names that does not name the file back as its base: its
	// header points at another record or at none, or, while the file is in use,
	// carries another sequence number, so it was written for an earlier file
	// that held the same record. Its attributes are another file's, so none is
	// merged, and the file's [MFTEntry.AttributeListError] carries this. A
	// deleted file's extension records are often reused this way; a file in use
	// whose record says so is damaged.
	ErrForeignExtensionRecord = errors.New("extension record belongs to another file")

	// ErrExtensionRecord indicates [Volume.Open] was given an extension record
	// that names no file: a record holding attributes that did not fit in
	// another file's base record, which its BaseRecordRef names. Open the base
	// record instead.
	ErrExtensionRecord = errors.New("record is an extension of another file's record")

	// ErrInvalidStandardInformation indicates a $STANDARD_INFORMATION that
	// cannot be read: it is non-resident, which NTFS never writes, or too short
	// to hold the timestamps and file attributes. A walk given
	// WalkConfig.StopOnReadError or OnSkip also reports a live base record that
	// has none. It wraps ErrInvalidAttribute.
	ErrInvalidStandardInformation = fmt.Errorf("%w: unusable $STANDARD_INFORMATION", ErrInvalidAttribute)

	// ErrInvalidMFTBitmap indicates the $MFT's own $BITMAP, which says which
	// records are in use, is missing, unreadable, does not cover the records
	// the $MFT declares, or does not mark the $MFT's own record in use. Without
	// it a lost record cannot be told from a free one, so
	// [Volume.MFTRecordInUse] and every walk given WalkConfig.StopOnReadError
	// or OnSkip fail with it rather than guess.
	ErrInvalidMFTBitmap = errors.New("$MFT $BITMAP is unusable")

	// ErrInvalidAttribute indicates an attribute is malformed.
	ErrInvalidAttribute = errors.New("invalid or malformed attribute")

	// ErrAttributeNotFound indicates a requested attribute was not found.
	ErrAttributeNotFound = errors.New("attribute not found")

	// ErrUpdateSequence indicates update sequence validation failed.
	ErrUpdateSequence = errors.New("update sequence validation failed")

	// ErrNotDirectory indicates the entry is not a directory.
	ErrNotDirectory = errors.New("not a directory")

	// ErrNotFile indicates the entry is not a regular file.
	ErrNotFile = errors.New("not a regular file")

	// ErrInputIsDirectory indicates the provided input reader points to a directory,
	// but a volume device or image file was expected.
	ErrInputIsDirectory = errors.New("input is a directory")

	// ErrFileNotFound indicates the requested file was not found.
	ErrFileNotFound = errors.New("file not found")

	// ErrInvalidPath indicates the provided path is invalid.
	ErrInvalidPath = errors.New("invalid path")

	// ErrInvalidCluster indicates a cluster the volume does not have: a negative
	// cluster number, or a run, a cluster range or an MFT record that reaches
	// past the volume's last cluster. Bytes past the volume belong to whatever
	// follows it on the disk, so they are never read as part of it.
	ErrInvalidCluster = errors.New("invalid cluster number")

	// ErrInvalidDataRun indicates a data run is malformed.
	ErrInvalidDataRun = errors.New("invalid or malformed data run")

	// ErrInvalidMFTRuns indicates the $MFT's own $DATA run list cannot be
	// trusted to locate every record: a run reaches past the last cluster, the
	// run lengths total more clusters than the volume has, or the runs map less
	// than the $MFT declares ([*MFTRunCoverageError]).
	//
	// The default, tolerant reader opens such a volume, reports this from
	// [Volume.MFTDataRunsError], and never counts more records than volume
	// bytes over record size, so a damaged volume stays readable.
	// Options.Strict refuses to open it instead, with a [*StrictError] (check
	// "mft-runs" or "mft-coverage", record 0) wrapping this.
	//
	// It wraps ErrInvalidDataRun, so a caller already matching that keeps
	// matching.
	ErrInvalidMFTRuns = fmt.Errorf("%w: invalid $MFT data runs", ErrInvalidDataRun)

	// ErrStreamUnaddressable indicates part of a stream that its own run list
	// does not locate: the runs end before the size the stream declares, so
	// nothing past them can be read. It wraps ErrInvalidDataRun.
	ErrStreamUnaddressable = fmt.Errorf("%w: stream data lies past its run list", ErrInvalidDataRun)

	// ErrIncompleteFragments indicates a fragment map that does not place the
	// whole stream on the volume. [File.Fragments] and
	// [Volume.AttributeFragments] return it together with the fragments the run
	// list gives, so a caller can see what the list claims; those are not the
	// stream's layout. The error also wraps the cause: ErrStreamUnaddressable
	// (the runs end before the declared size), ErrInvalidCluster (a run reaches
	// past the volume) or ErrInvalidDataRun (a run's length overflows the
	// stream's byte offsets, or the stream declares more bytes than it can
	// hold). It wraps ErrInvalidDataRun.
	ErrIncompleteFragments = fmt.Errorf("%w: fragments do not map the whole stream onto the volume", ErrInvalidDataRun)

	// ErrCompressedData indicates compressed data libntfs cannot decode or
	// write here: a compressed metadata attribute, a write to a compressed
	// stream, or, through [ErrInvalidCompressionUnit], a compression unit it
	// refuses. LZNT1-compressed $DATA streams are decoded.
	ErrCompressedData = errors.New("compressed data not supported")

	// ErrInvalidCompressionUnit indicates a compressed non-resident attribute's
	// compression-unit field is outside the range NTFS can mean. The field is
	// log2 of the clusters per unit, so a damaged value would otherwise
	// overflow the shift or size a unit buffer no volume could hold. Under
	// Options.Strict any value but [StandardCompressionUnit] is refused too,
	// with a [*StrictError] (check "compression-unit") wrapping this.
	//
	// It wraps ErrCompressedData, so a caller already matching that keeps
	// matching; match this one to tell a field libntfs refuses apart from a
	// stream it cannot decode.
	ErrInvalidCompressionUnit = fmt.Errorf("%w: invalid compression unit", ErrCompressedData)

	// ErrEncryptedData indicates data is encrypted (not yet supported).
	ErrEncryptedData = errors.New("encrypted data not supported")

	// ErrWOFCompressed indicates a file compacted by the Windows Overlay
	// Filter, which Windows calls CompactOS, whose content libntfs cannot
	// produce from this volume: it is in a WIM archive, the reparse point names
	// a version or format libntfs does not know, or one of its two streams is
	// missing. A file that lacks none of these reads as its content.
	//
	// The unnamed $DATA stream of such a file holds none of its content.
	// Reading it returns this rather than the zeros or stub that stream really
	// contains, and [File.ReadSupport] reports Readable false with this as its
	// BlockingError. Writing to any WOF-compacted file returns it with
	// [ErrWriteUnsupported].
	ErrWOFCompressed = errors.New("WOF-compressed content is not in the unnamed $DATA stream")

	// ErrInvalidWOFStream indicates a WOF-compacted file whose
	// WofCompressedData stream is damaged: its offset table is impossible, or a
	// chunk does not decode to exactly the content it should hold. A read
	// returns the bytes before the bad chunk with it, never zeros or a short
	// file in their place. A stream the disk could not deliver fails with the
	// disk's own error instead.
	//
	// It wraps ErrWOFCompressed, so a caller already matching that keeps
	// matching.
	ErrInvalidWOFStream = fmt.Errorf("%w: damaged WofCompressedData stream", ErrWOFCompressed)

	// ErrContentElsewhere indicates a file whose unnamed $DATA stream does not
	// hold all of its content, because a reparse point or Windows' own file
	// attributes put it elsewhere: a deduplicated file's content is in the
	// volume's chunk store, an HSM or Single Instance Storage file's in another
	// store, a container layer's placeholder's in a layer below, and a cloud,
	// ProjFS or Azure File Sync placeholder's with its provider until it is
	// fetched. The stream holds zeros, or some of the content and zeros, so
	// reading it as the content would be wrong.
	// Reading the unnamed stream returns this, and [File.ReadSupport] reports
	// Readable false and ContentElsewhere true. A WOF-compacted file returns
	// [ErrWOFCompressed] instead.
	ErrContentElsewhere = errors.New("file content is not all in its unnamed $DATA stream")

	// ErrDataStreamLost indicates a file whose record holds no unnamed $DATA
	// stream although something says it has one: a $FILE_NAME gives the stream
	// a size, or the file's $ATTRIBUTE_LIST could not be resolved in full and
	// the stream may be in what it could not bring in, when the error also
	// matches [ErrIncompleteAttributeList]. Every file Windows creates has an
	// unnamed stream, even an empty one, so reading such a file as empty, or as
	// one of its alternate streams, would be wrong.
	//
	// Reading or writing the file returns this, [File.ReadSupport] reports
	// Readable false with this as its BlockingError, [File.Fragments] returns
	// it with [ErrIncompleteFragments], and [File.Streams] lists the unnamed
	// stream, unreadable, at the size its $FILE_NAME gives, which [File.Size]
	// reports too. A walk keeping its guarantees reports such a live file as
	// [SkipPartialRecord]. A file with no unnamed stream and nothing saying it
	// had one, such as $Secure, reads as before.
	ErrDataStreamLost = errors.New("the file's unnamed $DATA stream is missing from its record")

	// ErrSparseData indicates data is sparse.
	ErrSparseData = errors.New("sparse data encountered")

	// ErrInvalidOffset indicates an invalid offset was provided.
	ErrInvalidOffset = errors.New("invalid offset")

	// ErrBufferTooSmall indicates the provided buffer is too small.
	ErrBufferTooSmall = errors.New("buffer too small")

	// ErrVolumeClosed indicates the volume has been closed.
	ErrVolumeClosed = errors.New("volume is closed")

	// ErrReadOnlyVolume indicates the volume cannot be written to, either because
	// it was opened read-only or because the underlying handle does not support
	// writes.
	ErrReadOnlyVolume = errors.New("volume is read-only")

	// ErrReadOnlyMode indicates the volume was deliberately opened read-only,
	// with [OpenReadOnly] or Options.ReadOnly, and so refuses every write
	// regardless of what the underlying handle supports.
	//
	// It wraps ErrReadOnlyVolume, so callers already matching that keep matching;
	// match this one to tell "the caller asked for evidence-safe" apart from "the
	// handle happens not to be writable".
	ErrReadOnlyMode = fmt.Errorf("%w: opened with Options.ReadOnly", ErrReadOnlyVolume)

	// ErrWriteUnsupported indicates the requested write operation is unsupported.
	ErrWriteUnsupported = errors.New("write operation not supported")

	// ErrWriteOutOfRange indicates a write extends beyond the current file bounds.
	ErrWriteOutOfRange = errors.New("write out of range")

	// ErrInvalidIndex indicates an index structure is invalid.
	ErrInvalidIndex = errors.New("invalid index structure")

	// ErrCorruptIndex indicates a directory index entry or index record could
	// not be parsed. It wraps ErrInvalidIndex so callers already matching the
	// broader error keep matching.
	ErrCorruptIndex = fmt.Errorf("%w: corrupt directory index", ErrInvalidIndex)

	// ErrTruncatedRecord indicates a record ended before the structures it
	// declared did. It wraps ErrInvalidIndex for the same reason.
	ErrTruncatedRecord = fmt.Errorf("%w: truncated index record", ErrInvalidIndex)

	// ErrCacheFull indicates the cache is full.
	ErrCacheFull = errors.New("cache is full")

	// ErrInvalidSecurityDescriptor indicates a malformed security descriptor.
	ErrInvalidSecurityDescriptor = errors.New("invalid or malformed security descriptor")

	// ErrSecurityDescriptorNotFound indicates no descriptor exists for a security ID.
	ErrSecurityDescriptorNotFound = errors.New("security descriptor not found")

	// ErrInvalidSecurityIndex indicates $Secure:$SII, which lists every security
	// ID in use and where its $SDS entry lies, is missing, unreadable or
	// inconsistent. Without it a lost descriptor cannot be told from one that
	// never existed, so a walk given SecurityWalkConfig.StopOnReadError or
	// OnSkip fails with it rather than guess.
	ErrInvalidSecurityIndex = errors.New("$Secure:$SII is unusable")

	// ErrInvalidUSNRecord indicates a malformed USN change journal record.
	ErrInvalidUSNRecord = errors.New("invalid or malformed USN record")

	// ErrInvalidExtendedAttribute indicates a malformed $EA or $EA_INFORMATION value.
	ErrInvalidExtendedAttribute = errors.New("invalid or malformed extended attribute")

	// ErrInvalidReparsePoint indicates a malformed $REPARSE_POINT value.
	ErrInvalidReparsePoint = errors.New("invalid or malformed reparse point")

	// ErrInvalidLogRecord indicates a malformed $LogFile page or record.
	ErrInvalidLogRecord = errors.New("invalid or malformed log record")

	// ErrInvalidLogRestartArea indicates that neither copy of $LogFile's restart
	// area can be read, or that the one read describes a layout libntfs cannot
	// check. Without it a record the walk could not deliver cannot be told from
	// a page the log never wrote, so a walk given LogWalkConfig.StopOnReadError
	// or OnSkip fails with it rather than guess. It wraps ErrInvalidLogRecord.
	ErrInvalidLogRestartArea = fmt.Errorf("%w: $LogFile restart area is unusable", ErrInvalidLogRecord)

	// ErrInvalidUpCase indicates an $UpCase table that is not the 128 KiB
	// NTFS requires.
	ErrInvalidUpCase = errors.New("invalid or malformed $UpCase table")

	// ErrStrictViolation indicates a structure that the default, tolerant
	// reader would have read past but Options.Strict rejects. Every
	// [*StrictError] matches it.
	ErrStrictViolation = errors.New("strict check failed")
)

// StrictError reports a structural check that failed under Options.Strict, or
// in [Volume.VerifyReparseIndex].
//
// It names where the damage is: the MFT record, the index within it, and the
// VCN of the INDX block (-1 for $INDEX_ROOT, or when no block is involved).
// Entry, when non-zero, is the MFT record an index entry points at. Check is a
// short, stable name for the failed check, suitable for tests and reports. It
// matches ErrStrictViolation as well as Err.
type StrictError struct {
	Record uint64 // MFT record holding the structure
	Index  string // Index name ("$I30", "$R", ...); empty when not an index check
	VCN    int64  // INDX block VCN; -1 for $INDEX_ROOT or no block
	Entry  uint64 // MFT record an index entry refers to; 0 when none
	Check  string // Name of the failed check
	Err    error  // Detail
}

func (e *StrictError) Error() string {
	msg := fmt.Sprintf("strict: record %d", e.Record)
	if e.Index != "" {
		msg += fmt.Sprintf(" index %s", e.Index)
		if e.VCN >= 0 {
			msg += fmt.Sprintf(" vcn %d", e.VCN)
		} else {
			msg += " root"
		}
	}
	if e.Entry != 0 {
		msg += fmt.Sprintf(" entry %d", e.Entry)
	}
	return fmt.Sprintf("%s: %s: %v", msg, e.Check, e.Err)
}

func (e *StrictError) Unwrap() error {
	return e.Err
}

// Is reports whether target is ErrStrictViolation, so errors.Is matches every
// StrictError without callers having to know the detail error.
func (e *StrictError) Is(target error) bool {
	return target == ErrStrictViolation
}

// MFTRunCoverageError reports that the $MFT's own $DATA run list, after its
// $ATTRIBUTE_LIST is merged, does not map the allocation the attribute
// declares. [Volume.MFTDataRunsError] returns it.
//
// Records from Addressable up to Declared lie past the runs: no read can reach
// them, so [Volume.GetMFTEntry] fails for them with ErrMFTEntryUnaddressable,
// and a walk given WalkConfig.StopOnReadError or WalkConfig.OnSkip reports the
// ones the $MFT $BITMAP marks in use as SkipUnaddressable. The range is empty
// when the runs reach every record in use but not the whole allocation.
//
// It matches ErrInvalidMFTRuns. Options.Strict refuses such a volume at open
// with a [*StrictError] (check "mft-coverage") wrapping it.
type MFTRunCoverageError struct {
	RunBytes       uint64 // Bytes the merged run list maps
	AllocatedBytes uint64 // Allocated size the $MFT's $DATA declares
	DataBytes      uint64 // Data size the $MFT's $DATA declares: the records in use
	Addressable    uint64 // Records the run list maps: RunBytes over the record size
	Declared       uint64 // Records the $MFT declares: DataBytes over the record size
}

func (e *MFTRunCoverageError) Error() string {
	msg := fmt.Sprintf("%v: runs map %d bytes of the %d the $MFT allocates (%d in use)",
		ErrInvalidMFTRuns, e.RunBytes, e.AllocatedBytes, e.DataBytes)
	if e.Addressable < e.Declared {
		msg += fmt.Sprintf("; records %d to %d cannot be read", e.Addressable, e.Declared-1)
	}
	return msg
}

// Unwrap returns ErrInvalidMFTRuns, so a caller matching that or
// ErrInvalidDataRun keeps matching.
func (e *MFTRunCoverageError) Unwrap() error {
	return ErrInvalidMFTRuns
}

// StreamError reports a stretch of a metadata stream that a walk could not
// deliver records from: which stream, where the stretch starts, how long it is,
// why its first bytes were lost, and the error that said so. [USNWalkConfig]
// describes when a change journal walk makes one. A $LogFile walk returns one
// when a page will not read or its run list ends before the log does.
//
// It unwraps to Err, so errors.As finds the *IOError behind a failed read and
// errors.Is matches ErrInvalidUSNRecord behind a record that does not parse.
type StreamError struct {
	Stream string     // Stream walked, such as "$UsnJrnl:$J"; empty for a caller's buffer
	Offset int64      // Where the stretch starts, in bytes from the start of the stream
	Length int64      // Bytes the stretch covers
	Reason SkipReason // Why its first bytes were lost
	Err    error      // The error that said so
}

func (e *StreamError) Error() string {
	where := fmt.Sprintf("%d bytes at offset 0x%X", e.Length, e.Offset)
	if e.Stream != "" {
		where = e.Stream + ": " + where
	}
	return fmt.Sprintf("%s hold no record (%s): %v", where, e.Reason, e.Err)
}

func (e *StreamError) Unwrap() error {
	return e.Err
}

// SecurityDescriptorError reports a security ID whose descriptor $Secure:$SDS
// does not yield: $SII lists the ID, or an $SDS entry header carries it, but
// neither copy of its entry gives a descriptor.
//
// Offset is where $SII, or the entry header, places the entry in $SDS, and
// Reason says what happened to the copy there: SkipReadError or
// SkipUnaddressable when it could not be read, SkipCorruptRecord when it was
// read but does not hold that ID's descriptor. Err says why, joined, for an ID
// $SII lists, with why its mirror copy failed too. errors.As finds the
// [*StreamError] of a stretch that would not read, and errors.Is matches
// ErrInvalidSecurityDescriptor for a copy that read but did not parse.
//
// Only the first 256 lost IDs say what was wrong with such a copy. The rest
// share an Err saying that the details were left out, so that a forged $SDS
// cannot make them large; what errors.As and errors.Is find is the same.
type SecurityDescriptorError struct {
	SecurityID uint32     // The security ID whose descriptor was lost
	Offset     uint64     // Where its entry lies in $SDS
	Reason     SkipReason // What happened to the copy at Offset
	Err        error      // Why
}

func (e *SecurityDescriptorError) Error() string {
	return fmt.Sprintf("security ID %d at $SDS offset 0x%X (%s): %v", e.SecurityID, e.Offset, e.Reason, e.Err)
}

func (e *SecurityDescriptorError) Unwrap() error {
	return e.Err
}

// PartialDirError reports that a directory listing is incomplete.
//
// ReadDir returns it alongside the entries it did recover, so a walk over a
// damaged volume can record what was lost and carry on rather than treating
// the whole subtree as unreadable. Callers that only care whether the listing
// is trustworthy can keep testing err != nil; callers that want the surviving
// names should check for this type:
//
//	entries, err := dir.ReadDir()
//	var partial *libntfs.PartialDirError
//	if errors.As(err, &partial) {
//		// entries holds partial.Recovered names; partial.Skipped were lost.
//	}
//
// A listing is also partial when the index itself read whole but something
// the listing depends on was lost, and Skipped is then 0. An entry listed with
// size 0 whose own record, which holds the real size, could not be read keeps
// its 0. The opt-in [Volume.SetMFTParentFallback] scan could not read an
// in-use MFT record, which might have named this directory as its parent, or
// could not use the $MFT $BITMAP to tell in-use records from free ones. Err
// says which, joined with any index error.
type PartialDirError struct {
	EntryNum  uint64 // MFT entry of the directory
	Recovered int    // Entries successfully parsed and returned
	Skipped   int    // Index records that could not be parsed
	Err       error  // Underlying error (ErrCorruptIndex, ErrTruncatedRecord, ...)
}

func (e *PartialDirError) Error() string {
	return fmt.Sprintf("directory %d: recovered %d entries, skipped %d index records: %v",
		e.EntryNum, e.Recovered, e.Skipped, e.Err)
}

func (e *PartialDirError) Unwrap() error {
	return e.Err
}

// VolumeError wraps errors specific to volume operations.
type VolumeError struct {
	Op  string // Operation that failed
	Err error  // Underlying error
}

func (e *VolumeError) Error() string {
	return fmt.Sprintf("volume %s: %v", e.Op, e.Err)
}

func (e *VolumeError) Unwrap() error {
	return e.Err
}

// MFTError wraps errors specific to MFT operations.
type MFTError struct {
	Entry uint64 // MFT entry number
	Op    string // Operation that failed
	Err   error  // Underlying error
}

func (e *MFTError) Error() string {
	return fmt.Sprintf("MFT entry %d: %s: %v", e.Entry, e.Op, e.Err)
}

func (e *MFTError) Unwrap() error {
	return e.Err
}

// AttributeError wraps errors specific to attribute operations.
type AttributeError struct {
	Type uint32 // Attribute type
	Name string // Attribute name
	Op   string // Operation that failed
	Err  error  // Underlying error
}

func (e *AttributeError) Error() string {
	if e.Name != "" {
		return fmt.Sprintf("attribute type 0x%X (%s): %s: %v", e.Type, e.Name, e.Op, e.Err)
	}
	return fmt.Sprintf("attribute type 0x%X: %s: %v", e.Type, e.Op, e.Err)
}

func (e *AttributeError) Unwrap() error {
	return e.Err
}

// ParseError wraps errors that occur during parsing.
type ParseError struct {
	Offset int64  // Offset where error occurred
	Field  string // Field being parsed
	Err    error  // Underlying error
}

func (e *ParseError) Error() string {
	return fmt.Sprintf("parse error at offset 0x%X (%s): %v", e.Offset, e.Field, e.Err)
}

func (e *ParseError) Unwrap() error {
	return e.Err
}

// IOError wraps I/O errors with context.
type IOError struct {
	Offset int64  // Offset where I/O failed
	Size   int    // Number of bytes attempted
	Op     string // Operation (read/write/seek)
	Err    error  // Underlying error
}

func (e *IOError) Error() string {
	return fmt.Sprintf("I/O %s at offset 0x%X (size %d): %v", e.Op, e.Offset, e.Size, e.Err)
}

func (e *IOError) Unwrap() error {
	return e.Err
}

// PathError wraps path traversal failures with path context.
type PathError struct {
	Op        string // Operation (open, readdir, lookup, traverse)
	Path      string // Full path requested
	Component string // Component or traversed subpath that failed
	Err       error  // Underlying error
}

func (e *PathError) Error() string {
	if e.Component != "" {
		return fmt.Sprintf("path %s (%s, component %s): %v", e.Op, e.Path, e.Component, e.Err)
	}
	return fmt.Sprintf("path %s (%s): %v", e.Op, e.Path, e.Err)
}

func (e *PathError) Unwrap() error {
	return e.Err
}

// Helper functions for creating errors

// wrapVolumeError creates a VolumeError.
func wrapVolumeError(op string, err error) error {
	if err == nil {
		return nil
	}
	return &VolumeError{Op: op, Err: err}
}

// wrapMFTError creates an MFTError.
func wrapMFTError(entry uint64, op string, err error) error {
	if err == nil {
		return nil
	}
	return &MFTError{Entry: entry, Op: op, Err: err}
}

// wrapAttributeError creates an AttributeError.
func wrapAttributeError(attrType uint32, name, op string, err error) error {
	if err == nil {
		return nil
	}
	return &AttributeError{Type: attrType, Name: name, Op: op, Err: err}
}

// wrapParseError creates a ParseError.
func wrapParseError(offset int64, field string, err error) error {
	if err == nil {
		return nil
	}
	return &ParseError{Offset: offset, Field: field, Err: err}
}

// wrapIOError creates an IOError.
func wrapIOError(op string, offset int64, size int, err error) error {
	if err == nil {
		return nil
	}
	return &IOError{Op: op, Offset: offset, Size: size, Err: err}
}

// ioErrorAt is wrapIOError for a failure at a volume-relative offset.
//
// It lifts the offset into image space before reporting it, so IOError.Offset
// speaks the same coordinates as every other offset the library hands out. The
// read and write paths work in volume space throughout; this is the one place
// that matters to a caller, because the offset in the error is the only part of
// it they see.
func (v *Volume) ioErrorAt(op string, volumeOffset int64, size int, err error) error {
	return wrapIOError(op, v.baseOffset+volumeOffset, size, err)
}

// wrapPathError creates a PathError.
func wrapPathError(op, fullPath, component string, err error) error {
	if err == nil {
		return nil
	}
	return &PathError{Op: op, Path: fullPath, Component: component, Err: err}
}
