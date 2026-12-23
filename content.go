package libntfs

import (
	"fmt"
	"math/bits"
)

// Where a file's content lives.
//
// A file's unnamed $DATA stream is its content unless something says
// otherwise, and on NTFS a reparse point is what says so. A WOF-compacted
// file keeps its content compressed in a named stream (wof.go). A
// deduplicated file keeps it in the volume's chunk store, and an HSM or Single
// Instance Storage file in a store of its own, and a container layer's
// placeholder in a layer below. A placeholder's provider (the cloud files
// filter behind OneDrive, a projected file system, Azure File Sync) keeps
// whatever part of it has not been fetched yet.
// In every case the unnamed stream holds zeros where the content is missing,
// so reading it as the content returns zeros of the right length and no error,
// which is worse than failing.

const (
	// reparseTagCloudVariants are the bits by which the sixteen cloud files
	// tags differ (IO_REPARSE_TAG_CLOUD_MASK): each sync provider may use its
	// own, and all of them are placeholders.
	reparseTagCloudVariants = 0x0000F000
)

// contentKind is why an unnamed $DATA stream is not the file's content.
type contentKind int

const (
	// contentWOF: the file is WOF-compacted. It alone can still be read.
	contentWOF contentKind = iota + 1
	// contentElsewhere: the content is held outside the stream.
	contentElsewhere
	// contentUnknown: the reparse point that would say where the content is
	// cannot be read, so whether the stream holds it is unknown.
	contentUnknown
	// contentLost: the unnamed stream is missing from the record, though
	// something says the file has one.
	contentLost
)

// contentState is what a File remembers about where its content lives, when
// that is not simply its unnamed $DATA stream. A nil *contentState means the
// stream is the content.
//
// It is resolved once, where the File is built, rather than on every read: the
// reparse point is a separate attribute, and consulting it per ReadAt would put
// an attribute lookup on the hot path of every read on the volume.
type contentState struct {
	kind contentKind
	err  error      // what a read of the unnamed stream fails with, if it does
	wof  *wofSource // where a WOF file's content is read from, when err is nil
}

// blockingError returns the error a read of the unnamed stream fails with, or
// nil when the content can be read.
func (c *contentState) blockingError() error {
	if c == nil {
		return nil
	}
	return c.err
}

// writeError returns why the unnamed stream takes no write, or nil when it is
// the content. A WOF file that reads takes none all the same: its content is
// not in that stream, so nothing would read the written bytes back.
func (c *contentState) writeError() error {
	if c != nil && c.err == nil {
		return fmt.Errorf("%w: a write would not change what it reads as", ErrWOFCompressed)
	}
	return c.blockingError()
}

// wofSource returns where the content is read from when it is not the unnamed
// stream, or nil.
func (c *contentState) wofSource() *wofSource {
	if c == nil {
		return nil
	}
	return c.wof
}

// dataLost reports whether the file's unnamed stream is lost from its record.
func (c *contentState) dataLost() bool {
	return c != nil && c.kind == contentLost
}

// resolveContent reports where an entry's content lives when its unnamed
// $DATA stream does not hold all of it, and nil when it does.
//
// The reparse point is almost always resident, so this costs no I/O in the
// common case; a non-resident one costs the read that File.ReparsePoint would.
func (v *Volume) resolveContent(e *MFTEntry) *contentState {
	if e == nil {
		return nil
	}

	// First: a reparse point says where a stream keeps its content, which
	// tells nothing about a stream that is not there.
	lost := dataStreamLost(e)

	fileAttrs, haveFileAttrs := standardFileAttributes(e)

	attr := e.FindAttribute(AttrTypeReparsePoint, "")
	if lost != nil && attr == nil {
		return &contentState{kind: contentLost, err: lost}
	}
	if attr == nil {
		// Only a filter fetching content sets this, and it does so through a
		// reparse point; if that is gone, Windows' own flag is what is left.
		if haveFileAttrs && fileAttrs&FileAttrRecallOnDataAccess != 0 {
			return elsewhere("Windows marks it recall on data access, so not all of it is on this volume")
		}
		return nil
	}

	value, err := v.readAttributeValue(attr, maxReparseValueBytes)
	var reparse *ReparsePoint
	if err == nil {
		reparse, err = ParseReparsePoint(value)
	}
	if lost != nil {
		if err == nil && reparse.ReparseType == ReparsePointWOF {
			lost = fmt.Errorf("%w: %w", ErrWOFCompressed, lost)
		}
		return &contentState{kind: contentLost, err: lost}
	}
	if err != nil {
		// The tag it carries is unknown, so it may be one that keeps the
		// content elsewhere, WOF's included.
		return &contentState{kind: contentUnknown, err: fmt.Errorf(
			"where the content is cannot be told: its $REPARSE_POINT cannot be read: %w", err)}
	}

	tag := reparse.ReparseType
	switch {
	case tag == ReparsePointWOF:
		return v.wofContent(e, reparse.Data)

	case tag == ReparsePointDedup, tag == ReparsePointHSM, tag == ReparsePointHSM2, tag == ReparsePointSIS:
		// The stream may hold part of the content, recalled in place, but the
		// rest stays in the store, and nothing on the record says which part.
		return elsewhere(fmt.Sprintf("its %s reparse point keeps it in another store", reparse.TagName()))

	case tag == ReparsePointWCI, tag == ReparsePointWCI1:
		// A container layer's placeholder stands for a file in a layer below,
		// which may not even give it a size, so a stream with no holes is no
		// sign the content is here. A file changed in the layer is copied up
		// whole and loses the tag.
		return elsewhere(fmt.Sprintf("its %s reparse point keeps it in a container layer below this one", reparse.TagName()))

	case isPlaceholderTag(tag):
		if missing := v.placeholderMissing(unnamedDataAttribute(e)); missing != "" {
			return elsewhere(fmt.Sprintf("it is a %s placeholder %s", reparse.TagName(), missing))
		}
	}

	// A user can mark any file offline, so the flag counts only beside a
	// reparse point, which is where an HSM, a third party's included, keeps
	// the rest of the content.
	if haveFileAttrs && fileAttrs&(FileAttrOffline|FileAttrRecallOnDataAccess) != 0 {
		return elsewhere(fmt.Sprintf("Windows marks it offline or recall on data access, and it has a %s reparse point",
			reparse.TagName()))
	}
	return nil
}

// elsewhere is a contentState for content held outside the stream, for why.
func elsewhere(why string) *contentState {
	return &contentState{kind: contentElsewhere, err: fmt.Errorf("%w: %s", ErrContentElsewhere, why)}
}

// wofContent is the contentState of a WOF-compacted file e whose reparse data is
// data: where to read its content, or why it cannot be had.
func (v *Volume) wofContent(e *MFTEntry, data []byte) *contentState {
	source, err := v.findWOFSource(e, data)
	return &contentState{kind: contentWOF, err: err, wof: source}
}

func (v *Volume) findWOFSource(e *MFTEntry, data []byte) (*wofSource, error) {
	info, err := ParseWOFExternalInfo(data)
	if err != nil {
		// Whatever the content is, it is not the zeros the stream holds.
		return nil, fmt.Errorf("%w: unreadable WOF reparse point: %v", ErrWOFCompressed, err)
	}
	if info.Provider == WOFProviderWIM {
		return nil, fmt.Errorf("%w: content is held in a WIM archive, not on this volume", ErrWOFCompressed)
	}

	unnamed := unnamedDataAttribute(e)
	if unnamed == nil {
		return nil, fmt.Errorf("%w: the unnamed $DATA stream, which gives the content's size, is missing", ErrWOFCompressed)
	}
	stream := e.namedDataAttribute(WOFCompressedDataStream)
	if stream == nil {
		err := fmt.Errorf("%w: the %s stream holding the %s content is missing",
			ErrWOFCompressed, WOFCompressedDataStream, info.Algorithm)
		if listErr := e.AttributeListError(); listErr != nil {
			err = fmt.Errorf("%w, and it may be in what the $ATTRIBUTE_LIST could not bring in: %w", err, listErr)
		}
		return nil, err
	}
	support := stream.ReadSupport()
	v.applyCompressionSupport(&support, uint64(e.RecordNumber), stream)
	if !support.Readable {
		return nil, fmt.Errorf("%w: the %s stream cannot be read: %w",
			ErrWOFCompressed, WOFCompressedDataStream, support.BlockingError)
	}
	return newWOFSource(info.Algorithm, stream, attributeSize(unnamed))
}

// isPlaceholderTag reports whether tag marks a placeholder: a file whose
// provider fetches its content on demand, so that until all of it has been
// fetched some of the stream is a hole.
func isPlaceholderTag(tag uint32) bool {
	switch tag &^ reparseTagCloudVariants {
	case ReparsePointCloud:
		return true
	}
	switch tag {
	case ReparsePointProjFS, ReparsePointStorageSync, ReparsePointOneDrive:
		return true
	}
	return false
}

// placeholderMissing says what of a placeholder's content its unnamed $DATA,
// data, lacks, or "" when it holds all of it. A provider leaves what it has not
// fetched as a hole, so a placeholder with no hole inside its size is whole. A
// compressed stream is taken as whole: its holes are how compression units are
// stored, so they say nothing about fetching, and only Windows' file
// attributes can.
func (v *Volume) placeholderMissing(data *Attribute) string {
	switch {
	case data == nil:
		return "with no $DATA stream"
	case data.Resident != nil || data.NonResident == nil || data.IsCompressed():
		return ""
	}

	clusterBytes := uint64(v.bytesPerCluster)
	if clusterBytes == 0 {
		// Open refuses such a volume; a Volume built by hand can still be one,
		// and its runs place nothing.
		return "on a volume with no cluster size"
	}
	size := data.NonResident.RealSize
	needed := size/clusterBytes + min(size%clusterBytes, 1)

	var vcn uint64
	for _, run := range data.NonResident.DataRuns {
		if vcn >= needed {
			break
		}
		if run.IsSparse {
			return fmt.Sprintf("missing its content from byte %d", vcn*clusterBytes)
		}
		next, carry := bits.Add64(vcn, run.LengthClusters, 0)
		if carry != 0 {
			// The runs claim more than any stream holds; reading the stream
			// reports that, and up to here there was no hole.
			break
		}
		vcn = next
	}
	return ""
}

// dataStreamLost is why e, a file's base record, should hold an unnamed $DATA
// stream it does not, or nil when it holds one or nothing says it should.
//
// Every file Windows creates has an unnamed stream, even an empty one, and the
// size a $FILE_NAME holds is that stream's, so a metadata file without one,
// such as $Secure, gives none. A missing stream is therefore lost when a
// $FILE_NAME gives a size, or when the $ATTRIBUTE_LIST could not be resolved
// in full and the stream may be in what it could not bring in. Windows often
// leaves a $FILE_NAME's size at 0, so a stream lost from a record whose list is
// whole and whose names give no size is not caught.
func dataStreamLost(e *MFTEntry) error {
	if e.IsDirectory() || e.BaseRecordRef != 0 || unnamedDataAttribute(e) != nil {
		return nil
	}
	if listErr := e.AttributeListError(); listErr != nil {
		return fmt.Errorf("%w, and it may be in what the $ATTRIBUTE_LIST could not bring in: %w",
			ErrDataStreamLost, listErr)
	}
	if size := fileNameSize(e); size > 0 {
		return fmt.Errorf("%w, though its $FILE_NAME gives it %d bytes", ErrDataStreamLost, size)
	}
	return nil
}

// contentStreamMissing reports whether e is a file whose content c says is not
// to be had from its unnamed stream, and that has no unnamed stream at all. A
// read of such a file goes to no stream: the first named one, which a file
// with no unnamed stream otherwise reads, is an alternate stream, or WOF's
// compressed bytes, and is never the content.
func contentStreamMissing(e *MFTEntry, c *contentState) bool {
	return c != nil && !e.IsDirectory() && unnamedDataAttribute(e) == nil
}

// unnamedDataAttribute returns e's unnamed $DATA stream, or nil when it has
// none. FindAttribute cannot tell: an empty name there matches any.
func unnamedDataAttribute(e *MFTEntry) *Attribute {
	for _, attr := range e.FindAllAttributes(AttrTypeData) {
		if attributeName(attr) == "" {
			return attr
		}
	}
	return nil
}

// fileNameSize returns the largest size e's $FILE_NAMEs give its unnamed
// stream. Each records the size when it was last written, so any one of them
// giving a size is evidence the stream held data.
func fileNameSize(e *MFTEntry) uint64 {
	// A name that does not parse gives no size; a path walk reports it, and
	// it is no evidence either way here.
	names, _ := e.FileNames()
	var size uint64
	for _, fn := range names {
		size = max(size, fn.RealSize)
	}
	return size
}

// standardFileAttributes returns the FileAttributes of e's
// $STANDARD_INFORMATION, and false when it has none that parses.
func standardFileAttributes(e *MFTEntry) (uint32, bool) {
	si, err := e.GetStandardInformation()
	if err != nil || si == nil {
		return 0, false
	}
	return si.FileAttributes, true
}

// applyContentSupport corrects a stream's read support when its content is not
// in it: to unreadable, unless the content can be read from where it is. state
// is the stream's own, from contentForStream.
func applyContentSupport(support *FileReadSupport, state *contentState) {
	if state == nil {
		return
	}

	support.Readable = state.err == nil
	support.BlockingError = state.err
	support.WOFCompressed = state.kind == contentWOF
	support.ContentElsewhere = state.kind == contentElsewhere
}

// contentForStream returns the contentState that applies to one $DATA stream
// of the entry; attr is nil for a file with none to read.
//
// It applies to the unnamed stream alone, or to the file when it has none. The
// WofCompressedData stream holds the compressed bytes, and a caller decoding
// them itself has to be able to read it; so does this library. Any other named
// stream is an ordinary alternate data stream, whose content no reparse point
// moves.
func contentForStream(state *contentState, attr *Attribute) *contentState {
	if state == nil || attributeName(attr) != "" {
		return nil
	}

	return state
}
