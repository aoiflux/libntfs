package libntfs

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
)

// $LogFile layout around its ring of record pages.
//
// The log file service writes the log as a ring of fixed-size pages after a
// few pages of its own. Every rule the walk below relies on was checked against
// nine logs Windows wrote, 2.2 million records, and every page of them obeys
// it:
//
//   - A record's LSN encodes where its header lies. The low bits, shifted up
//     three, are its byte offset in the log; the high SeqNumberBits are the
//     round, how many times writing has started over at the ring's first page.
//   - A page header names the last record that starts on the page, and the last
//     record that ends on it and where it ends. A record that does not fit
//     continues at the data offset of the next page, and a page with less room
//     left than a record header is abandoned for the next.
//   - Each mount starts writing at the ring's first page in a new round, so the
//     ring holds rounds newest first up to where the newest session stopped,
//     and older ones after. Where a newer round stopped, the next page can begin
//     with the end of an older record whose start it overwrote, and the record
//     that spills off the ring's last page finishes on its first page, unless a
//     newer session has overwritten that since.
//   - Ahead of the ring the log keeps copies of recent pages: pages 2 and 3
//     copy the page being written, their header holding its file offset where
//     the others hold an LSN; a version 2 layout keeps 30 more, copies of every
//     page of a recent write. Windows 10 lays the log out that way even where
//     its restart area says version 1.1.
//   - A page never written is 0xFF throughout, and the bytes after the last
//     record a page header accounts for are whatever the page held before.
//   - The restart area's current LSN names the newest record the ring holds,
//     and every ring page up to the one it lies on holds its round.
//
// What stays unproven is a log Windows did not shut down cleanly, such as a
// checkpoint of a running machine: all nine were clean. The walk applies the
// same rules to one and reports what they cannot account for, which may
// include a page torn by the write the snapshot interrupted.
const (
	// logRestartPages is how many restart pages open the log: two copies of
	// the restart area, so one survives a torn write to the other.
	logRestartPages = 2
	// logV1CopyPages is how many pages a version 1 layout keeps after its
	// restart pages for copies of the page being written.
	logV1CopyPages = 2
	// logV2CopyPages is how many a version 2 layout keeps, room for every page
	// of a multi-page write.
	logV2CopyPages = 32
	// logHeadPages is the most pages that precede the ring: restart pages and
	// the larger copy area. The walk reads them first, since the ring cannot be
	// placed without them.
	logHeadPages = logRestartPages + logV2CopyPages

	// logPageEndsRecord is the record page flag saying a record ends on the
	// page.
	logPageEndsRecord = 0x1

	// logUnwrittenByte fills every byte of a page the log has never written.
	logUnwrittenByte = 0xFF

	// logMinSeqBits is the narrowest sequence field that leaves the offset
	// field room to address a log: an LSN shifted left by fewer bits, then
	// right by three less, would overflow an offset.
	logMinSeqBits = 4
	// logLSNBits is the width of an LSN.
	logLSNBits = 64
	// logOffsetShift is how far an LSN's offset field is shifted: records
	// are aligned to 8 bytes, so their offsets' low three bits are never kept.
	logOffsetShift = 3

	// logRecordPreviousLSN and logRecordUndoNextLSN are where a record header
	// keeps the two LSNs of earlier records it names: its client's previous
	// record, and the next to undo.
	logRecordPreviousLSN = 0x08
	logRecordUndoNextLSN = 0x10
)

// LogWalkConfig sets what a walk of $LogFile does about records it cannot
// deliver. The zero value walks as [EachLogRecord] and [Volume.EachLogRecord]
// do.
//
// The walk follows the layout the log file service writes, so it can tell a
// record the log has lost from bytes that were never one. A stretch of the log
// that held, or may have held, a record the walk cannot deliver starts at a
// page that will not read (SkipReadError) or lies past the run list
// (SkipUnaddressable); a page whose update sequence check fails
// (SkipTornRecord); a page that is not a record page, whose records do not lie
// where their LSNs and the page header say, or that holds an older round, or
// was never written, where the newest session wrote (SkipCorruptRecord); or a
// record that runs on to a page that never received the rest of it, or past
// the end of a log shorter than its restart area says (SkipTruncatedRecord). It
// runs to the next record the walk delivers, or to the end of the ring, and
// takes the reason of its first bytes. Where the newest session wrote follows
// from the restart area, whose current LSN names the newest record: each round
// starts at the ring's first page, so it wrote every page up to that record's.
// Damage in the copies of recent pages the log keeps ahead of its ring is
// reported after the ring, a stretch to a page.
//
// None of these is a stretch: a page the log never wrote, past those the newest
// session wrote; the bytes after the last record a page header accounts for;
// the end of a record whose start a newer session overwrote, at the start of
// the first page it left alone; a record that spills off the ring's last page
// whose end a newer session has overwritten; and a copy ahead of the ring that
// is torn, that cannot be placed, or whose record runs on past the copies kept.
// A copy is a duplicate of a ring page, or a page the ring has since
// overwritten, so losing one loses no record the ring holds.
//
// Some damage reads exactly as a healthy log does, and no walk can report it.
// Pages at the far end of what the log has written, past the newest session's,
// that read as never written look like pages it never reached, unless a record
// runs on to them. Damage confined to the bytes ahead of the first record on
// the first page past where a newer round stopped looks like the end of a
// record that round overwrote, unless a later record on the page names one
// that lay there. And a restart area whose current LSN is zero names no newest
// record, so the walk cannot hold the ring to one.
type LogWalkConfig struct {
	// StopOnReadError makes the walk fail at the first stretch, returning the
	// *StreamError OnSkip would have received, after delivering every record
	// before it. A nil return then means the walk delivered every record the
	// log holds whole.
	StopOnReadError bool

	// OnSkip is called once for each stretch, with where it starts in
	// $LogFile, how many bytes it covers, the reason, and a *StreamError
	// carrying those and the cause. A nil return continues the walk; an error
	// stops it and is returned unchanged. It is called between records, never
	// concurrently with the walk's callback, and not at all when
	// StopOnReadError is set.
	OnSkip func(offset, length int64, reason SkipReason, err error) error
}

// logGeometry is the layout a restart area describes, checked.
type logGeometry struct {
	pageSize   int64
	dataOffset int64  // Where records start within a record page
	fileSize   int64  // Bytes of $LogFile the log uses
	seqBits    uint32 // Width of an LSN's round
	clients    uint16
	major      int16
}

// checkLogGeometry checks a restart area describes a layout the walk can
// follow. Every log Windows writes has the same page size for its restart and
// record pages; one that does not is refused rather than guessed at.
func checkLogGeometry(r *LogRestartArea) (logGeometry, error) {
	g := logGeometry{
		pageSize:   int64(r.LogPageSize),
		dataOffset: int64(r.LogPageDataOffset),
		seqBits:    r.SeqNumberBits,
		clients:    r.LogClientCount,
		major:      r.MajorVersion,
	}
	bad := func(format string, args ...any) (logGeometry, error) {
		return logGeometry{}, fmt.Errorf("%w: "+format, append([]any{ErrInvalidLogRestartArea}, args...)...)
	}

	updateSequenceEnd := int64(logRecordPageHeaderSize + 2*(int(r.LogPageSize)/UpdateSequenceStride+1))
	switch {
	case r.MajorVersion != 1 && r.MajorVersion != 2:
		return bad("version %d.%d", r.MajorVersion, r.MinorVersion)
	case r.LogPageSize != r.SystemPageSize:
		return bad("record pages of %d bytes after restart pages of %d", r.LogPageSize, r.SystemPageSize)
	case r.LogPageSize < UpdateSequenceStride || r.LogPageSize > maxLogPageSize || r.LogPageSize&(r.LogPageSize-1) != 0:
		return bad("page size %d", r.LogPageSize)
	case r.RecordLength != LogRecordHeaderSize:
		return bad("record headers of %d bytes", r.RecordLength)
	case g.dataOffset%logAlignment != 0 || g.dataOffset < updateSequenceEnd || g.dataOffset+LogRecordHeaderSize > g.pageSize:
		return bad("record data at offset %d of a %d byte page", r.LogPageDataOffset, r.LogPageSize)
	case r.SeqNumberBits < logMinSeqBits || r.SeqNumberBits >= logLSNBits:
		return bad("sequence numbers of %d bits", r.SeqNumberBits)
	case r.LogClientCount == 0:
		return bad("no log clients")
	}

	// The offset field must reach every byte of the log.
	addressable := logLSNBits - r.SeqNumberBits + logOffsetShift
	minSize := uint64(logRestartPages+logV1CopyPages+1) * uint64(r.LogPageSize)
	if r.FileSize%uint64(r.LogPageSize) != 0 || r.FileSize < minSize ||
		(addressable < logLSNBits-1 && r.FileSize > uint64(1)<<addressable) {
		return bad("log size %d for %d byte pages and %d bit sequence numbers", r.FileSize, r.LogPageSize, r.SeqNumberBits)
	}
	g.fileSize = int64(r.FileSize)

	return g, nil
}

// offsetOf is where the record with lsn lies, from the start of the log.
func (g *logGeometry) offsetOf(lsn uint64) int64 {
	return int64((lsn << g.seqBits) >> (g.seqBits - logOffsetShift))
}

// roundOf is the round lsn was written in.
func (g *logGeometry) roundOf(lsn uint64) uint64 {
	return lsn >> (logLSNBits - g.seqBits)
}

// lsnAt is the LSN a record of round lying at offset carries.
func (g *logGeometry) lsnAt(round uint64, offset int64) uint64 {
	return round<<(logLSNBits-g.seqBits) | uint64(offset)>>logOffsetShift
}

// logPageKind is what a page of the log holds.
type logPageKind uint8

const (
	logPageRecords   logPageKind = iota // A record page whose update sequence holds
	logPageUnwritten                    // A page never written: 0xFF throughout
	logPageTorn                         // A record page whose update sequence check fails
	logPageForeign                      // Anything else
	logPageUnread                       // A page that could not be read
)

// logPage is one page of the log.
type logPage struct {
	index  int64 // Where it lies, in pages from the start of the log
	home   int64 // The page its records place themselves on: index, but for a copy
	kind   logPageKind
	reason SkipReason // Why a page that is not a record page holds no record
	err    error

	data       []byte // The page with its update sequence applied
	lastLSN    uint64 // The last record starting on the page, or a copy's home offset
	flags      uint32
	nextRecord int64  // Where the last record ending on the page ends
	lastEndLSN uint64 // and which record that is
}

// readPage decodes the page at index from its raw bytes, which it does not keep.
func (g *logGeometry) readPage(index int64, raw []byte) logPage {
	p := logPage{index: index, home: index}

	if isFilled(raw, logUnwrittenByte) {
		p.kind = logPageUnwritten
		return p
	}

	if magic := ReadUint32LE(raw, 0); magic != LogRecordPageMagic {
		p.kind, p.reason = logPageForeign, SkipCorruptRecord
		p.err = fmt.Errorf("%w: page %d has magic 0x%08X", ErrInvalidLogRecord, index, magic)
		return p
	}

	// An update sequence that leaves a sector out cannot show that sector was
	// written with the rest.
	usaOffset, usaCount := ReadUint16LE(raw, 4), ReadUint16LE(raw, 6)
	if int64(usaCount) != g.pageSize/UpdateSequenceStride+1 || usaOffset < logRecordPageHeaderSize ||
		int64(usaOffset)+2*int64(usaCount) > g.dataOffset {
		p.kind, p.reason = logPageForeign, SkipCorruptRecord
		p.err = fmt.Errorf("%w: page %d's update sequence (%d entries at 0x%X) does not cover it",
			ErrInvalidLogRecord, index, usaCount, usaOffset)
		return p
	}

	data := bytes.Clone(raw)
	if err := applyUpdateSequence(data, usaOffset, usaCount); err != nil {
		p.kind, p.reason = logPageTorn, SkipTornRecord
		p.err = fmt.Errorf("%w: page %d: %w", ErrInvalidLogRecord, index, err)
		return p
	}

	p.kind = logPageRecords
	p.data = data
	p.lastLSN = ReadUint64LE(data, 0x08)
	p.flags = ReadUint32LE(data, 0x10)
	p.nextRecord = int64(ReadUint16LE(data, 0x18))
	p.lastEndLSN = ReadUint64LE(data, 0x20)
	return p
}

// isFilled reports whether every byte of b is c.
func isFilled(b []byte, c byte) bool {
	for _, x := range b {
		if x != c {
			return false
		}
	}
	return true
}

// logRingState is how the ring page the walk last read ended, which says what
// the next one may begin with.
type logRingState uint8

const (
	ringAtStart    logRingState = iota // No page yet
	ringEndedClean                     // Its records ended on it; the next of round start the next page
	ringSpilled                        // Its last record, span, continues on the next page
	ringOrphan                         // It held only the middle of a record whose start is gone, in round
	ringBroken                         // It was damaged, and the stretch is open
	ringUnwritten                      // It was never written
)

// logSpan is a record whose bytes continue on the pages after the one its
// header lies on.
type logSpan struct {
	lsn   uint64
	round uint64
	start int64  // Where its header lies, from the start of the log
	data  []byte // Its bytes so far
	need  int64  // and how many more it has
}

// logRun is a stretch of consecutive ring pages written in one round; a page
// never written counts as round 0, older than any.
type logRun struct {
	round uint64
	start int64 // Where its first page lies, from the start of the log
}

// logWalk walks a $LogFile's ring a page at a time, in file order, then the
// records found only in the copies ahead of it.
type logWalk struct {
	ctx    context.Context
	stream string
	cfg    LogWalkConfig
	fn     func(*LogRecord) error

	g     logGeometry
	first int64 // The ring's first page
	end   int64 // Pages in the log

	copies   []logPage             // The copy area, pages logRestartPages to first
	history  map[uint64]*LogRecord // Records whole in the copies that the ring has not delivered
	copyLoss []*StreamError        // Damage in the copies, reported after the ring

	state logRingState
	round uint64
	span  *logSpan
	runs  []logRun // The rounds the ring has held so far, newest first

	// The ring's first pages are kept until the end, for the record that wraps
	// from its last page on to them; startOrphans are the bytes at their front
	// that no record starting there accounts for, which only that record can.
	wrap         []logPage
	keepWrap     bool
	maxWrapPages int
	inStartRun   bool
	startOrphans [2]int64 // Offset and length

	stretch    *StreamError // The stretch being passed over, or nil
	joined     []SkipReason // Other reasons whose errors were joined into it
	reportedTo int64        // Where the last stretch of the ring reported ends

	// newest is the record the restart area names as the newest; newestDone
	// is set once it is delivered, held by a copy for delivery after the ring,
	// inside a stretch, or found lost (see noteNewest).
	newest     uint64
	newestDone bool
	prev       logPage // The ring page walked last, or the copy that stood in for it
}

func newLogWalk(ctx context.Context, stream string, cfg LogWalkConfig, fn func(*LogRecord) error) *logWalk {
	return &logWalk{ctx: ctx, stream: stream, cfg: cfg, fn: fn}
}

// guaranteed reports whether the walk must account for every stretch.
func (w *logWalk) guaranteed() bool {
	return w.cfg.StopOnReadError || w.cfg.OnSkip != nil
}

// errLogNeverWritten is why a log with no restart area may still be walked: it
// was never written, so it holds no record.
var errLogNeverWritten = fmt.Errorf("%w: restart pages were never written", ErrInvalidLogRestartArea)

// logRestartSizeOffset is where a restart page records its own size.
const logRestartSizeOffset = 0x10

// logUnread reports whether bytes of the log could not be read, and why.
type logUnread func(at, length int64) (SkipReason, error)

// logAllRead is the logUnread of a log held whole in memory.
func logAllRead(int64, int64) (SkipReason, error) { return "", nil }

// validLogPageSize reports whether size can be the size of a log page.
func validLogPageSize(size int64) bool {
	return size >= UpdateSequenceStride && size <= maxLogPageSize && size&(size-1) == 0
}

// logRestartFrom reads the restart area from the first copy of it in head that
// can be read and parsed. A restart page records its own size, and the second
// copy follows the first at that distance, so a size other than the usual one
// is taken from the first page's header before either is parsed.
func logRestartFrom(head []byte, unread logUnread) (*LogRestartArea, error) {
	sizes := []int64{DefaultLogPageSize}
	if len(head) >= logRestartSizeOffset+4 {
		if own := int64(ReadUint32LE(head, logRestartSizeOffset)); own != DefaultLogPageSize && validLogPageSize(own) {
			sizes = append(sizes, own)
		}
	}

	var errs []error
	unwritten := 0
	for _, size := range sizes {
		for i := range int64(logRestartPages) {
			at := i * size
			if _, err := unread(at, size); err != nil {
				errs = append(errs, err)
				continue
			}
			if at+size > int64(len(head)) {
				errs = append(errs, fmt.Errorf("$LogFile is %d bytes, too short for a %d byte restart page %d", len(head), size, i))
				continue
			}
			page := head[at : at+size]
			if size == DefaultLogPageSize && isFilled(page, logUnwrittenByte) {
				unwritten++
				continue
			}

			area, err := ParseLogRestartPage(page)
			if err == nil && int64(area.SystemPageSize) != size {
				err = fmt.Errorf("restart page %d is %d bytes and says it is %d", i, size, area.SystemPageSize)
			}
			if err != nil {
				errs = append(errs, err)
				continue
			}
			return area, nil
		}
	}

	if unwritten == logRestartPages {
		return nil, errLogNeverWritten
	}
	return nil, fmt.Errorf("%w: %w", ErrInvalidLogRestartArea, errors.Join(errs...))
}

// newestCurrentLSN returns the highest current LSN of the restart areas in head
// that read and parse as pageSize byte pages: either copy may be the one the
// log wrote last.
func newestCurrentLSN(head []byte, pageSize int64, unread logUnread) uint64 {
	var newest uint64
	for i := range int64(logRestartPages) {
		at := i * pageSize
		if at+pageSize > int64(len(head)) {
			break
		}
		if _, err := unread(at, pageSize); err != nil {
			continue
		}
		if area, err := ParseLogRestartPage(head[at : at+pageSize]); err == nil && int64(area.SystemPageSize) == pageSize {
			newest = max(newest, area.CurrentLSN)
		}
	}
	return newest
}

// holdNewest takes current, the restart area's current LSN, as the newest
// record the ring holds, which noteNewest holds the ring to. Zero names none.
// One that places no record in the ring describes a log the walk cannot check,
// which a walk that must account for every record refuses.
func (w *logWalk) holdNewest(current uint64) error {
	w.newest, w.newestDone = current, current == 0
	if current == 0 {
		return nil
	}
	at := w.g.offsetOf(current)
	if in := at % w.g.pageSize; w.g.roundOf(current) == 0 || at < w.first*w.g.pageSize || at >= w.end*w.g.pageSize ||
		in < w.g.dataOffset || in+LogRecordHeaderSize > w.g.pageSize {
		w.newestDone = true
		if w.guaranteed() {
			return fmt.Errorf("%w: its current LSN 0x%X places no record in the ring", ErrInvalidLogRestartArea, current)
		}
	}
	return nil
}

// setup reads the copy area out of head, which holds the log's first pages or
// all of it if shorter, and places the ring after it.
func (w *logWalk) setup(g logGeometry, head []byte, unread logUnread) error {
	w.g = g
	w.end = g.fileSize / g.pageSize
	w.history = make(map[uint64]*LogRecord)

	// A page past the end of head is past the end of a short log, which the
	// walk reports once, from where the log ends.
	held := int64(len(head)) / g.pageSize
	pageAt := func(i int64) logPage {
		if reason, err := unread(i*g.pageSize, g.pageSize); err != nil {
			return logPage{index: i, home: i, kind: logPageUnread, reason: reason, err: err}
		}
		if i >= held {
			return logPage{index: i, home: i, kind: logPageUnwritten}
		}
		return g.readPage(i, head[i*g.pageSize:(i+1)*g.pageSize])
	}

	w.first = w.firstRingPage(pageAt)
	if w.first >= w.end {
		return fmt.Errorf("%w: a %d page log leaves no ring after page %d", ErrInvalidLogRestartArea, w.end, w.first)
	}

	for i := int64(logRestartPages); i < min(w.first, held); i++ {
		w.copies = append(w.copies, pageAt(i))
	}
	if err := w.readCopies(); err != nil {
		return err
	}

	w.maxWrapPages = int((LogRecordHeaderSize+LogMaxRecordDataLength+g.pageSize-g.dataOffset-1)/(g.pageSize-g.dataOffset)) + 1
	w.keepWrap, w.inStartRun = true, true
	return nil
}

// firstRingPage places the ring. A version 2 layout starts it after 32 copy
// pages; so does Windows 10 under a version 1.1 restart area, which shows in a
// copy ahead of page 34 whose records place themselves at or past it, or in
// page 4 not being the ring's first page, which in a version 1 layout writing
// has started at on every mount.
func (w *logWalk) firstRingPage(pageAt func(int64) logPage) int64 {
	const v1First, v2First = logRestartPages + logV1CopyPages, logHeadPages
	if w.g.major >= 2 {
		return v2First
	}
	if w.end <= v2First {
		return v1First
	}

	first := pageAt(v1First)
	if home, ok := w.selfPlaced(&first); !ok || home != v1First {
		return v2First
	}
	for i := int64(v1First + 1); i < v2First; i++ {
		p := pageAt(i)
		if home, ok := w.selfPlaced(&p); ok && home >= v2First {
			return v2First
		}
	}
	return v1First
}

// selfPlaced returns the page p's records place themselves on, when its header
// names a record that starts on it: the record lies where its LSN says on that
// page.
func (w *logWalk) selfPlaced(p *logPage) (int64, bool) {
	if p.kind != logPageRecords || w.g.roundOf(p.lastLSN) == 0 {
		return 0, false
	}
	at := w.g.offsetOf(p.lastLSN)
	home, in := at/w.g.pageSize, at%w.g.pageSize
	if home < logRestartPages || home >= w.end || in < w.g.dataOffset || in+LogRecordHeaderSize > w.g.pageSize ||
		ReadUint64LE(p.data, int(in)) != p.lastLSN {
		return 0, false
	}
	return home, true
}

// placeCopy returns the page a copy ahead of the ring copies and the round of
// its records. A copy in pages 2 and 3 names the page by its file offset, and
// its round is that of the first record placed on it.
func (w *logWalk) placeCopy(c *logPage) (home int64, round uint64, ok bool) {
	if home, ok := w.selfPlaced(c); ok {
		return home, w.g.roundOf(c.lastLSN), true
	}

	if c.lastLSN%uint64(w.g.pageSize) != 0 || c.lastLSN/uint64(w.g.pageSize) >= uint64(w.end) {
		return 0, 0, false
	}
	home = int64(c.lastLSN / uint64(w.g.pageSize))
	if home < w.first {
		return 0, 0, false
	}
	for x := w.g.dataOffset; x+LogRecordHeaderSize <= w.g.pageSize; x += logAlignment {
		if lsn := ReadUint64LE(c.data, int(x)); w.g.roundOf(lsn) > 0 && w.g.offsetOf(lsn) == home*w.g.pageSize+x {
			round = w.g.roundOf(lsn)
			c.lastLSN = w.lastStartOf(c, home, round, x)
			return home, round, true
		}
	}
	return 0, 0, false
}

// lastStartOf finds the record a copy in offset form would name as the last to
// start on it, had it kept that where its page does: the record its records end
// at, if one of round starts there, or else the last to end on it. On a page
// no record ends on, that is the one record that starts there, at first.
func (w *logWalk) lastStartOf(c *logPage, home int64, round uint64, first int64) uint64 {
	if c.flags&logPageEndsRecord == 0 {
		return w.g.lsnAt(round, home*w.g.pageSize+first)
	}
	if o := c.nextRecord; o >= w.g.dataOffset && o%logAlignment == 0 && o+LogRecordHeaderSize <= w.g.pageSize {
		if lsn := w.g.lsnAt(round, home*w.g.pageSize+o); ReadUint64LE(c.data, int(o)) == lsn {
			return lsn
		}
	}
	return c.lastEndLSN
}

// readCopies collects the records whole in the copies ahead of the ring, for
// delivery after it of those the ring does not hold, and the damage in them.
func (w *logWalk) readCopies() error {
	for i := range w.copies {
		c := &w.copies[i]
		switch c.kind {
		case logPageUnwritten, logPageTorn:
			// A copy never written, or one whose write was interrupted. Either
			// way the ring holds the page or has moved on from it.
			continue
		case logPageForeign, logPageUnread:
			if !w.guaranteed() && c.kind == logPageUnread {
				// A default walk never claimed to pass over a page it could
				// not read: c.err is the *StreamError saying where.
				return c.err
			}
			w.copyLoss = append(w.copyLoss, w.copyStretch(c, 0, c.reason, c.err))
			continue
		}

		home, round, ok := w.placeCopy(c)
		if !ok {
			// The rest of a record a copy before it holds, or a page no record
			// places itself on, such as one left from an older layout.
			continue
		}
		c.home = home
		if err := w.readCopy(i, round); err != nil {
			w.copyLoss = append(w.copyLoss, err.(*StreamError))
		}
	}
	return nil
}

// copyStretch is the *StreamError for the bytes of copy c from offset o on.
func (w *logWalk) copyStretch(c *logPage, o int64, reason SkipReason, err error) *StreamError {
	return &StreamError{Stream: w.stream, Offset: c.index*w.g.pageSize + o, Length: w.g.pageSize - o, Reason: reason, Err: err}
}

// readCopy collects the records of round on copy i, which must agree with its
// header as a ring page's do. A record that spills over is completed from the
// copies after it, which hold the following pages of the same write.
func (w *logWalk) readCopy(i int, round uint64) error {
	c := &w.copies[i]
	o := w.nextPlaced(c, w.g.dataOffset, round)
	if o < 0 {
		return nil // Nothing starts here
	}

	end := o
	if c.flags&logPageEndsRecord != 0 {
		end = c.nextRecord
	}
	var ended uint64
	for o < end {
		rec, total, err := w.recordAt(c, o, round)
		if err == nil && o+total > end {
			err = w.pastHeaderEnd(c, o, end)
		}
		if err != nil {
			return w.copyStretch(c, o, SkipCorruptRecord, err)
		}
		if _, seen := w.history[rec.LSN]; !seen {
			w.history[rec.LSN] = rec
		}
		ended, o = rec.LSN, o+total
	}

	spill, err := w.pageTail(c, o, round, ended)
	if err != nil {
		return w.copyStretch(c, o, SkipCorruptRecord, err)
	}
	if spill == nil {
		return nil
	}

	// The following pages of the write are the copies after this one.
	for j := i + 1; j < len(w.copies) && spill.need > 0; j++ {
		next := &w.copies[j]
		if !w.continues(next, c.home+int64(j-i), spill, round) {
			break
		}
		next.home = c.home + int64(j-i)
		w.extend(spill, next)
	}
	if spill.need > 0 {
		return nil // Its end is not among the copies kept
	}
	if rec, _, err := ParseLogRecord(spill.data); err == nil {
		if _, seen := w.history[rec.LSN]; !seen {
			w.history[rec.LSN] = rec
		}
	}
	return nil
}

// nextPlaced returns the first offset from from on p that holds a record of
// round placed where its LSN says, or -1.
func (w *logWalk) nextPlaced(p *logPage, from int64, round uint64) int64 {
	if round == 0 {
		return -1
	}
	base := p.home * w.g.pageSize
	for x := from; x+LogRecordHeaderSize <= w.g.pageSize; x += logAlignment {
		if ReadUint64LE(p.data, int(x)) == w.g.lsnAt(round, base+x) {
			return x
		}
	}
	return -1
}

// recordAt decodes the record of round at offset o of p, which must lie where
// its LSN says. A record that runs past the page returns io.ErrUnexpectedEOF,
// with its length, after its header has been checked.
func (w *logWalk) recordAt(p *logPage, o int64, round uint64) (*LogRecord, int64, error) {
	if o+LogRecordHeaderSize > w.g.pageSize {
		return nil, 0, fmt.Errorf("%w: page %d has no room for a record header at 0x%X", ErrInvalidLogRecord, p.index, o)
	}
	want := w.g.lsnAt(round, p.home*w.g.pageSize+o)
	if got := ReadUint64LE(p.data, int(o)); got != want {
		return nil, 0, fmt.Errorf("%w: page %d holds 0x%X at 0x%X, where a record of round %d carries LSN 0x%X",
			ErrInvalidLogRecord, p.index, got, o, round, want)
	}
	if client := ReadUint16LE(p.data, int(o)+0x1E); client >= w.g.clients {
		return nil, 0, fmt.Errorf("%w: page %d record 0x%X names client %d of the %d the log serves",
			ErrInvalidLogRecord, p.index, want, client, w.g.clients)
	}

	rec, total, err := ParseLogRecord(p.data[o:])
	if err != nil && err != io.ErrUnexpectedEOF {
		return nil, 0, fmt.Errorf("page %d record 0x%X: %w", p.index, want, err)
	}
	if over := w.placedWithin(p, o+logAlignment, min(o+int64(total), w.g.pageSize), round); over >= 0 {
		return nil, 0, fmt.Errorf("%w: page %d record 0x%X says it is %d bytes, which runs over the record of its round at 0x%X",
			ErrInvalidLogRecord, p.index, want, total, over)
	}
	if err != nil {
		return nil, int64(total), err // It runs past the page
	}
	return rec, int64(total), nil
}

// placedWithin returns the first offset of p in [from, to) that holds a record
// of round where its LSN says, or -1. No record of a round is written inside
// another of that round, so the bytes of a record never hold one: a record that
// says they do says the wrong length.
func (w *logWalk) placedWithin(p *logPage, from, to int64, round uint64) int64 {
	base := p.home * w.g.pageSize
	for x := from; x < to && x+LogRecordHeaderSize <= w.g.pageSize; x += logAlignment {
		if ReadUint64LE(p.data, int(x)) == w.g.lsnAt(round, base+x) {
			return x
		}
	}
	return -1
}

// pastHeaderEnd is why a record at o of p that runs past end, where the page
// header says its records end, is not one of them.
func (w *logWalk) pastHeaderEnd(p *logPage, o, end int64) error {
	return fmt.Errorf("%w: page %d's record at 0x%X runs past 0x%X, where its header says its records end",
		ErrInvalidLogRecord, p.index, o, end)
}

// pageTail checks how p ends at o, after its records of round that end on it,
// the last of them ended: with the record its header names as the last to start
// on it spilling over, which it returns, or with nothing more of that round.
func (w *logWalk) pageTail(p *logPage, o int64, round, ended uint64) (*logSpan, error) {
	ends := p.flags&logPageEndsRecord != 0
	if ends && ended != 0 && ended != p.lastEndLSN {
		return nil, fmt.Errorf("%w: page %d's header names 0x%X as the last record to end on it, not 0x%X",
			ErrInvalidLogRecord, p.index, p.lastEndLSN, ended)
	}

	base := p.home * w.g.pageSize
	if !ends || p.lastLSN != p.lastEndLSN {
		_, total, err := w.recordAt(p, o, round)
		switch {
		case err == nil:
			return nil, fmt.Errorf("%w: page %d's record at 0x%X fits on it, yet its header says it spills over",
				ErrInvalidLogRecord, p.index, o)
		case err != io.ErrUnexpectedEOF:
			return nil, err
		}
		if lsn := w.g.lsnAt(round, base+o); lsn != p.lastLSN {
			return nil, fmt.Errorf("%w: page %d's record at 0x%X is 0x%X, not 0x%X, which its header says spills over",
				ErrInvalidLogRecord, p.index, o, lsn, p.lastLSN)
		}
		return &logSpan{
			lsn:   p.lastLSN,
			round: round,
			start: base + o,
			data:  bytes.Clone(p.data[o:]),
			need:  total - (w.g.pageSize - o),
		}, nil
	}

	if o+LogRecordHeaderSize <= w.g.pageSize && ReadUint64LE(p.data, int(o)) == w.g.lsnAt(round, base+o) {
		return nil, fmt.Errorf("%w: page %d holds a record at 0x%X, past where its header says its records end",
			ErrInvalidLogRecord, p.index, o)
	}
	return nil, nil
}

// continues reports whether p, holding the page at home, holds the next bytes of
// span, with the records after its end in round.
func (w *logWalk) continues(p *logPage, home int64, span *logSpan, round uint64) bool {
	if p.kind != logPageRecords {
		return false
	}
	room := w.g.pageSize - w.g.dataOffset
	if span.need > room {
		return p.flags&logPageEndsRecord == 0 && p.lastLSN == span.lsn
	}
	if p.flags&logPageEndsRecord == 0 {
		return false
	}
	end := w.g.dataOffset + span.need
	if p.lastEndLSN == span.lsn {
		return p.nextRecord == end
	}
	return end+LogRecordHeaderSize <= w.g.pageSize &&
		ReadUint64LE(p.data, int(end)) == w.g.lsnAt(round, home*w.g.pageSize+end)
}

// extend adds the bytes p holds of span to it, returning where they end on p.
func (w *logWalk) extend(span *logSpan, p *logPage) int64 {
	take := min(span.need, w.g.pageSize-w.g.dataOffset)
	span.data = append(span.data, p.data[w.g.dataOffset:w.g.dataOffset+take]...)
	span.need -= take
	return w.g.dataOffset + take
}

// ringPage walks the next page of the ring.
func (w *logWalk) ringPage(p logPage) error {
	if err := w.ctx.Err(); err != nil {
		return err
	}
	if !w.newestDone && p.index > w.g.offsetOf(w.newest)/w.g.pageSize {
		if err := w.noteNewest(); err != nil {
			return err
		}
	}
	if p.kind == logPageTorn || p.kind == logPageForeign || p.kind == logPageUnread {
		// The log writes a page's copy ahead of the ring before the page
		// itself, so a write the system stopped part way leaves the whole page
		// there.
		if c := w.copyOf(p.index); c != nil {
			p = *c
		}
	}
	w.prev = p

	base := p.index * w.g.pageSize
	round := w.g.roundOf(p.lastLSN)
	switch {
	case p.kind == logPageUnwritten:
		if err := w.noteRound(base, 0); err != nil {
			return err
		}
	case p.kind == logPageRecords && (!w.inStartRun || w.nextPlaced(&p, w.g.dataOffset, round) >= 0):
		// The pages at the front of the ring that hold only the end of the
		// record that wraps on to them were written in the round after its own.
		if err := w.noteRound(base, round); err != nil {
			return err
		}
	}

	if w.keepWrap {
		w.wrap = append(w.wrap, p)
		if p.kind != logPageRecords || len(w.wrap) >= w.maxWrapPages {
			w.keepWrap = false
		}
	}
	if p.kind != logPageRecords {
		w.inStartRun = false
	}

	switch p.kind {
	case logPageUnwritten:
		if w.span != nil {
			if err := w.loseSpan(&p, SkipTruncatedRecord,
				fmt.Errorf("%w: record 0x%X runs on to page %d, which was never written: %w",
					ErrInvalidLogRecord, w.span.lsn, p.index, io.ErrUnexpectedEOF)); err != nil {
				return err
			}
		}
		if err := w.close(base); err != nil {
			return err
		}
		w.state = ringUnwritten
		return nil

	case logPageTorn, logPageForeign, logPageUnread:
		if w.span != nil {
			if err := w.loseSpan(&p, p.reason, p.err); err != nil {
				return err
			}
		}
		w.open(base, p.reason, p.err)
		w.state = ringBroken
		return nil
	}

	if w.span != nil {
		if w.continues(&p, p.index, w.span, w.span.round) {
			return w.extendRing(&p)
		}
		reason, cause := SkipCorruptRecord, fmt.Errorf("%w: page %d does not continue record 0x%X",
			ErrInvalidLogRecord, p.index, w.span.lsn)
		if round < w.span.round {
			reason, cause = SkipTruncatedRecord, fmt.Errorf("%w: record 0x%X runs on to page %d, which holds an older round: %w",
				ErrInvalidLogRecord, w.span.lsn, p.index, io.ErrUnexpectedEOF)
		}
		if err := w.loseSpan(&p, reason, cause); err != nil {
			return err
		}
	}

	if w.state == ringEndedClean && round == w.round {
		w.inStartRun = false
		return w.walkRing(&p, w.g.dataOffset, round, 0)
	}
	return w.boundary(&p, round)
}

// copyOf returns the copy ahead of the ring of page index, placed there, or nil.
func (w *logWalk) copyOf(index int64) *logPage {
	for i := range w.copies {
		if c := w.copies[i]; c.kind == logPageRecords && c.home == index {
			c.index = index
			return &c
		}
	}
	return nil
}

// noteRound records that the ring page at offset holds round, and reports the
// pages before it that hold an older one. Each session writes from the ring's
// first page on, so a page holding a newer round than one before it shows that
// the newer session's write to that earlier page was lost, and the records it
// wrote there with it. The records the page still holds have been delivered.
func (w *logWalk) noteRound(offset int64, round uint64) error {
	n := len(w.runs)
	switch {
	case n > 0 && w.runs[n-1].round == round:
		return nil
	case n == 0 || w.runs[n-1].round > round:
		w.runs = append(w.runs, logRun{round: round, start: offset})
		return nil
	}

	stale := slices.IndexFunc(w.runs, func(r logRun) bool { return r.round < round })
	from, was := w.runs[stale].start, w.runs[stale].round
	w.runs = w.runs[:stale]
	if stale == 0 || w.runs[stale-1].round != round {
		w.runs = append(w.runs, logRun{round: round, start: from})
	}

	cause := fmt.Errorf("%w: the pages from offset %d hold round %d, older than round %d at offset %d after them, "+
		"so that round's writes to them are lost", ErrInvalidLogRecord, from, was, round, offset)
	if w.stretch != nil {
		// The pages lost the newer round's write as well as being damaged.
		w.stretch.Offset = min(w.stretch.Offset, from)
		w.stretch.Err = errors.Join(w.stretch.Err, cause)
		return nil
	}
	return w.report(&StreamError{Stream: w.stream, Offset: from, Length: offset - from, Reason: SkipCorruptRecord, Err: cause})
}

// noteNewest holds the ring to the record the restart area names as the
// newest, once the walk has read the page it lies on. Unless that record was
// delivered, is held by a copy for delivery after the ring, or lies within a
// stretch, it is lost, and with it the newest session's writes back to where
// the ring stops holding its round. noteRound cannot see that loss: no page
// after the newest session's last holds a newer round to show it.
//
// A ring holding a round newer than the record's has been written since the
// restart area was, which then says nothing of where the log ends.
func (w *logWalk) noteNewest() error {
	if w.span != nil && w.span.lsn == w.newest {
		return nil // It runs on past its page; its span delivers it or reports it lost.
	}
	w.newestDone = true
	at, round := w.g.offsetOf(w.newest), w.g.roundOf(w.newest)
	if _, held := w.history[w.newest]; held || (w.stretch != nil && w.stretch.Offset <= at) ||
		slices.ContainsFunc(w.runs, func(r logRun) bool { return r.round > round }) {
		return nil
	}

	end := (at/w.g.pageSize + 1) * w.g.pageSize
	from := at
	var cause error
	if stale := slices.IndexFunc(w.runs, func(r logRun) bool { return r.round < round }); stale >= 0 {
		var was uint64
		from, was = w.runs[stale].start, w.runs[stale].round
		w.runs = w.runs[:stale]
		if stale == 0 || w.runs[stale-1].round != round {
			w.runs = append(w.runs, logRun{round: round, start: from})
		}
		cause = fmt.Errorf("%w: the restart area names 0x%X, at offset %d, as the newest record, yet the pages from offset %d "+
			"hold round %d, so the newest session's writes to them are lost", ErrInvalidLogRecord, w.newest, at, from, was)
	} else {
		// The page holds the newest round, but not the record. Its header may
		// say its records end before it, leaving the rest to read as its stale
		// tail.
		if p := w.prev; p.kind == logPageRecords && p.flags&logPageEndsRecord != 0 && p.nextRecord >= w.g.dataOffset &&
			p.index*w.g.pageSize+p.nextRecord < at {
			from = p.index*w.g.pageSize + p.nextRecord
		}
		cause = fmt.Errorf("%w: the restart area names 0x%X, at offset %d, as the newest record, and the ring does not hold it",
			ErrInvalidLogRecord, w.newest, at)
	}

	if w.stretch != nil {
		w.stretch.Offset = min(w.stretch.Offset, from)
		w.stretch.Err = errors.Join(w.stretch.Err, cause)
		return nil
	}
	// The pages may begin with bytes a stretch already reported: the end of a
	// record of the newest round that spilled on to them.
	if w.reportedTo > from && w.reportedTo <= at {
		from = w.reportedTo
	}
	return w.report(&StreamError{Stream: w.stream, Offset: from, Length: end - from, Reason: SkipCorruptRecord, Err: cause})
}

// loseSpan gives up the record the ring was assembling, which p, the page after
// it, does not continue, for reason, unless a copy ahead of the ring holds its
// next page. That is how the head of a log looks when the newest page reached
// its copy but not its place in the ring.
func (w *logWalk) loseSpan(p *logPage, reason SkipReason, cause error) error {
	span := w.span
	w.span = nil

	if rec := w.completeFromCopies(span, p.index); rec != nil {
		w.state, w.round = ringEndedClean, span.round
		return w.deliver(span.start, rec)
	}

	if err := w.close(span.start); err != nil {
		return err
	}
	w.open(span.start, reason, cause)
	w.state = ringBroken
	return nil
}

// completeFromCopies returns span completed from the copies of page home and
// those after it, or nil.
func (w *logWalk) completeFromCopies(span *logSpan, home int64) *LogRecord {
	for i := range w.copies {
		if w.copies[i].home != home || !w.continues(&w.copies[i], home, span, span.round) {
			continue
		}
		trial := *span
		trial.data = bytes.Clone(span.data)
		for j := i; j < len(w.copies) && trial.need > 0; j++ {
			if !w.continues(&w.copies[j], home+int64(j-i), &trial, trial.round) {
				break
			}
			w.extend(&trial, &w.copies[j])
		}
		if trial.need > 0 {
			continue
		}
		if rec, _, err := ParseLogRecord(trial.data); err == nil {
			return rec
		}
	}
	return nil
}

// extendRing adds p's bytes to the record being assembled, delivering it if it
// ends there and walking the records of its round after it.
func (w *logWalk) extendRing(p *logPage) error {
	span := w.span
	w.inStartRun = false
	o := w.extend(span, p)
	if span.need > 0 {
		w.state = ringSpilled
		return nil
	}
	w.span = nil

	rec, _, err := ParseLogRecord(span.data)
	if err != nil {
		w.open(span.start, SkipCorruptRecord, fmt.Errorf("record 0x%X: %w", span.lsn, err))
	} else if err := w.deliver(span.start, rec); err != nil {
		return err
	}
	return w.walkRing(p, o, span.round, span.lsn)
}

// boundary walks a page that does not follow on from the one before it: where a
// newer round stopped and an older one resumes, at the ring's first page, or
// after damage. Its records start at the first that lies where its LSN says.
func (w *logWalk) boundary(p *logPage, round uint64) error {
	base := p.index * w.g.pageSize
	x := w.nextPlaced(p, w.g.dataOffset, round)
	orphaned := x
	if x < 0 {
		// Where the header says a record ends counts only on the page;
		// orphanPage reports a header that says otherwise.
		orphaned = w.g.pageSize
		if p.flags&logPageEndsRecord != 0 && p.nextRecord > w.g.dataOffset && p.nextRecord <= w.g.pageSize {
			orphaned = p.nextRecord
		}
	}

	if orphaned > w.g.dataOffset {
		switch {
		case w.inStartRun:
			// Only the record that wraps from the ring's last page accounts for
			// these, and that page has not been read yet.
			if w.startOrphans[1] == 0 {
				w.startOrphans[0] = base + w.g.dataOffset
			}
			w.startOrphans[1] = base + orphaned - w.startOrphans[0]
		case w.orphansBenign(round):
			if x >= 0 {
				if at := w.namedBefore(p, round, x); at >= 0 {
					w.open(base+at, SkipCorruptRecord, fmt.Errorf("%w: page %d's record at 0x%X names a record of its round at 0x%X, "+
						"which the page no longer holds", ErrInvalidLogRecord, p.index, x, at))
				}
			}
		default:
			w.open(base+w.g.dataOffset, SkipCorruptRecord, fmt.Errorf("%w: page %d begins with %d bytes no record accounts for",
				ErrInvalidLogRecord, p.index, orphaned-w.g.dataOffset))
		}
	}

	if x >= 0 {
		w.inStartRun, w.keepWrap = false, false
		return w.walkRing(p, x, round, 0)
	}

	// No record starts on the page: it holds the middle, or the end, of one
	// that started before it.
	if err := w.orphanPage(p, round); err != nil {
		if w.inStartRun {
			// The stretch covers the page; what it holds is not the end of a
			// record wrapping on to the ring, and no page after it is.
			w.startOrphans[1] = max(0, base+w.g.dataOffset-w.startOrphans[0])
			w.inStartRun = false
		}
		w.open(base+w.g.dataOffset, SkipCorruptRecord, err)
		w.state = ringBroken
		return nil
	}
	w.state, w.round = ringOrphan, round
	if p.flags&logPageEndsRecord != 0 {
		w.state = ringEndedClean
	}
	return nil
}

// orphansBenign reports whether bytes at the front of a page of round that no
// record starting there accounts for are the end of a record whose start was
// overwritten, or are within damage already being reported.
func (w *logWalk) orphansBenign(round uint64) bool {
	switch w.state {
	case ringEndedClean:
		// The ring holds rounds newest first, so where a round stops the next
		// page is older. A newer one is not a layout the log file service
		// writes.
		return round < w.round
	case ringOrphan:
		// The record the page before held the middle of goes on here.
		return round == w.round
	case ringBroken:
		return w.stretch != nil
	}
	return false
}

// namedBefore returns the lowest offset on p, past its data offset and before x,
// at which the record of round at x names a record of its round, as its
// client's previous record or the next to undo, or -1. A page is written once a
// round, in order, so the record named lay there whole: bytes there that the
// walk would take for the end of a record whose start was overwritten held it.
func (w *logWalk) namedBefore(p *logPage, round uint64, x int64) int64 {
	if x+LogRecordHeaderSize > w.g.pageSize {
		return -1
	}
	base := p.home * w.g.pageSize
	lowest := int64(-1)
	for _, field := range []int64{logRecordPreviousLSN, logRecordUndoNextLSN} {
		lsn := ReadUint64LE(p.data, int(x+field))
		if w.g.roundOf(lsn) != round {
			continue
		}
		if at := w.g.offsetOf(lsn) - base; at >= w.g.dataOffset && at < x && (lowest < 0 || at < lowest) {
			lowest = at
		}
	}
	return lowest
}

// orphanPage checks a page of round on which no record starts: its header must
// name, as the record it holds the middle or the end of, one of that round that
// starts on another page of the ring.
func (w *logWalk) orphanPage(p *logPage, round uint64) error {
	lsn := p.lastLSN
	ends := p.flags&logPageEndsRecord != 0
	if ends {
		lsn = p.lastEndLSN
	}
	at := w.g.offsetOf(lsn)
	switch {
	case round == 0 || w.g.roundOf(lsn) != round || at < w.first*w.g.pageSize || at >= w.g.fileSize || at/w.g.pageSize == p.index:
		return fmt.Errorf("%w: page %d holds no record start, and its header names 0x%X", ErrInvalidLogRecord, p.index, lsn)
	case ends && (p.lastLSN != p.lastEndLSN || p.nextRecord <= w.g.dataOffset || p.nextRecord > w.g.pageSize ||
		p.nextRecord%logAlignment != 0):
		return fmt.Errorf("%w: page %d holds no record start, yet its header says records end at 0x%X and 0x%X is the last to start",
			ErrInvalidLogRecord, p.index, p.nextRecord, p.lastLSN)
	}
	return nil
}

// walkRing walks the records of round on ring page p from offset o; ended is a
// record that ended at o, if any.
func (w *logWalk) walkRing(p *logPage, o int64, round, ended uint64) error {
	base := p.index * w.g.pageSize
	end := o
	if p.flags&logPageEndsRecord != 0 {
		end = p.nextRecord
	}

	for o < end {
		rec, total, err := w.recordAt(p, o, round)
		if err == nil && o+total > end {
			err = w.pastHeaderEnd(p, o, end)
		}
		if err != nil {
			return w.salvage(p, o, round, err)
		}
		if err := w.deliver(base+o, rec); err != nil {
			return err
		}
		ended, o = rec.LSN, o+total
	}

	span, err := w.pageTail(p, o, round, ended)
	if err != nil {
		return w.salvage(p, o, round, err)
	}
	if span != nil {
		return w.startSpan(span)
	}
	w.state, w.round = ringEndedClean, round
	return nil
}

// startSpan starts assembling a record that continues on the next page.
func (w *logWalk) startSpan(span *logSpan) error {
	if err := w.close(span.start); err != nil {
		return err
	}
	w.span = span
	w.state = ringSpilled
	return nil
}

// salvage walks the rest of a page whose records do not agree with its header,
// from o, where they stopped agreeing: every record of round the page holds
// where its LSN says is delivered, a last one that spills over is assembled if
// it is the one the header names, and the bytes in between are a stretch. The
// bytes after the end the header gives its records are the page's stale tail,
// not a stretch, unless the header says a record runs on past the page.
func (w *logWalk) salvage(p *logPage, o int64, round uint64, cause error) error {
	base := p.index * w.g.pageSize
	accounted := w.g.pageSize
	if p.flags&logPageEndsRecord != 0 && p.lastLSN == p.lastEndLSN && p.nextRecord >= w.g.dataOffset && p.nextRecord <= w.g.pageSize {
		accounted = p.nextRecord
	}

	for o+LogRecordHeaderSize <= w.g.pageSize {
		rec, total, err := w.recordAt(p, o, round)
		switch {
		case err == nil && o+total <= w.g.pageSize:
			if err := w.deliver(base+o, rec); err != nil {
				return err
			}
			o += total
			continue
		case err == io.ErrUnexpectedEOF && w.g.lsnAt(round, base+o) == p.lastLSN:
			return w.startSpan(&logSpan{
				lsn: p.lastLSN, round: round, start: base + o,
				data: bytes.Clone(p.data[o:]), need: total - (w.g.pageSize - o),
			})
		case o >= accounted:
			o = w.g.pageSize
			continue
		}
		w.open(base+o, SkipCorruptRecord, cause)
		o += logAlignment
	}

	w.state, w.round = ringEndedClean, round
	if w.stretch != nil {
		w.state = ringBroken
	}
	return nil
}

// deliver hands rec, whose header lies at offset at, to the caller, ending any
// stretch there.
func (w *logWalk) deliver(at int64, rec *LogRecord) error {
	if err := w.close(at); err != nil {
		return err
	}
	delete(w.history, rec.LSN)
	if rec.LSN == w.newest {
		w.newestDone = true
	}
	return w.fn(rec)
}

// open starts a stretch at offset for reason, or adds to the open one, which
// keeps the reason of its first bytes. The error of a different reason is
// joined in once, so a caller matching *IOError still finds a failed read
// inside a stretch that began with bytes that did not parse.
func (w *logWalk) open(offset int64, reason SkipReason, err error) {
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

// close ends the open stretch at end and refuses or reports it.
func (w *logWalk) close(end int64) error {
	stretch := w.stretch
	if stretch == nil {
		return nil
	}
	w.stretch = nil
	stretch.Length = end - stretch.Offset
	return w.report(stretch)
}

// report refuses or reports a stretch, as the walk's configuration says. A
// default walk passes over it in silence.
func (w *logWalk) report(stretch *StreamError) error {
	end := stretch.Offset + stretch.Length
	if at := w.g.offsetOf(w.newest); !w.newestDone && stretch.Offset <= at && at < end {
		w.newestDone = true
	}
	if stretch.Offset >= w.first*w.g.pageSize {
		w.reportedTo = max(w.reportedTo, end)
	}
	switch {
	case w.cfg.StopOnReadError:
		return stretch
	case w.cfg.OnSkip != nil:
		return w.cfg.OnSkip(stretch.Offset, stretch.Length, stretch.Reason, stretch)
	}
	return nil
}

// shortLog is why the pages of a log from offset on, which its restart area
// says it has, are not there.
func (w *logWalk) shortLog(offset int64) error {
	return fmt.Errorf("%w: the log ends at %d bytes and its restart area says %d: %w",
		ErrInvalidLogRecord, offset, w.g.fileSize, io.ErrUnexpectedEOF)
}

// finish ends the walk of a ring whose pages up to ringEnd it has read: it
// completes the record that wraps from the ring's last page to its first, then
// reports the damage in the copies ahead of the ring and delivers, oldest first,
// the records only they hold.
func (w *logWalk) finish(ringEnd int64) error {
	whole := ringEnd >= w.g.fileSize
	if whole {
		if err := w.finishWrap(); err != nil {
			return err
		}
	} else {
		start := ringEnd
		if w.span != nil {
			start, w.span = w.span.start, nil
		}
		if err := w.close(start); err != nil {
			return err
		}
		w.open(start, SkipTruncatedRecord, w.shortLog(ringEnd))
	}
	if err := w.close(w.g.fileSize); err != nil {
		return err
	}

	if whole && w.startOrphans[1] > 0 {
		if err := w.report(&StreamError{
			Stream: w.stream, Offset: w.startOrphans[0], Length: w.startOrphans[1], Reason: SkipCorruptRecord,
			Err: fmt.Errorf("%w: the ring's first page begins with %d bytes that no record wrapping on to it accounts for",
				ErrInvalidLogRecord, w.startOrphans[1]),
		}); err != nil {
			return err
		}
	}
	if !w.newestDone {
		// The newest record lies on the ring's last page, or runs on past it.
		if err := w.noteNewest(); err != nil {
			return err
		}
	}

	for _, loss := range w.copyLoss {
		if err := w.report(loss); err != nil {
			return err
		}
	}

	held := make([]*LogRecord, 0, len(w.history))
	for _, rec := range w.history {
		held = append(held, rec)
	}
	slices.SortFunc(held, func(a, b *LogRecord) int { return cmp.Compare(a.LSN, b.LSN) })
	for _, rec := range held {
		if err := w.fn(rec); err != nil {
			return err
		}
	}
	return nil
}

// finishWrap completes the record that spills off the ring's last page on to
// its first, where writing carried on in the next round.
func (w *logWalk) finishWrap() error {
	span := w.span
	if span == nil {
		return nil
	}
	w.span = nil

	trial := *span
	for i := range w.wrap {
		if trial.need <= 0 || !w.continues(&w.wrap[i], w.first+int64(i), &trial, span.round+1) {
			break
		}
		w.extend(&trial, &w.wrap[i])
	}
	if trial.need <= 0 {
		rec, _, err := ParseLogRecord(trial.data)
		if err == nil {
			w.startOrphans = [2]int64{}
			return w.deliver(span.start, rec)
		}
		w.open(span.start, SkipCorruptRecord, fmt.Errorf("record 0x%X: %w", span.lsn, err))
		return nil
	}
	if rec := w.completeFromCopies(span, w.first); rec != nil {
		w.startOrphans = [2]int64{}
		return w.deliver(span.start, rec)
	}

	first := w.wrap[0]
	reason, cause := SkipTruncatedRecord, fmt.Errorf("%w: record 0x%X runs on to the ring's first page, which was never written: %w",
		ErrInvalidLogRecord, span.lsn, io.ErrUnexpectedEOF)
	switch round := w.g.roundOf(first.lastLSN); {
	case first.kind == logPageUnwritten:
	case first.kind != logPageRecords:
		reason, cause = first.reason, first.err
	case round > span.round+1:
		// A newer session has overwritten the record's end: it is older than
		// anything the ring holds whole.
		return nil
	case round == span.round+1:
		reason, cause = SkipCorruptRecord, fmt.Errorf("%w: the ring's first page does not continue record 0x%X",
			ErrInvalidLogRecord, span.lsn)
	default:
		cause = fmt.Errorf("%w: record 0x%X runs on to the ring's first page, which holds an older round: %w",
			ErrInvalidLogRecord, span.lsn, io.ErrUnexpectedEOF)
	}
	w.open(span.start, reason, cause)
	return nil
}

// EachLogRecordWithConfig is [EachLogRecordContext] with a walk configuration:
// see [LogWalkConfig]. Offsets are from the start of buf. Nothing is read, so
// pages are never unreadable, but buf may be shorter than the log its restart
// area describes.
//
// A walk given StopOnReadError or OnSkip fails at once, wrapping
// [ErrInvalidLogRestartArea], when neither restart area can be read, the one
// read describes a layout it cannot check, or its current LSN places no record
// in the ring, since it could then not tell a lost record from bytes that were
// never one. A log whose restart pages, and every other page, were never
// written holds no record and is walked without one.
func EachLogRecordWithConfig(ctx context.Context, buf []byte, cfg LogWalkConfig, fn func(*LogRecord) error) error {
	if ctx == nil {
		ctx = context.Background()
	}
	w := newLogWalk(ctx, "", cfg, fn)

	restart, err := logRestartFrom(buf, logAllRead)
	var g logGeometry
	if err == nil {
		g, err = checkLogGeometry(restart)
	}
	if err == nil {
		err = w.setup(g, buf[:min(int64(len(buf)), logHeadPages*g.pageSize)], logAllRead)
	}
	if err == nil {
		err = w.holdNewest(newestCurrentLSN(buf, g.pageSize, logAllRead))
	}
	if err != nil {
		switch {
		case errors.Is(err, errLogNeverWritten) && isFilled(buf, logUnwrittenByte):
			return nil
		case w.guaranteed():
			return err
		}
		// Without a restart area to place records by, a default walk falls
		// back to reading pages for whatever parses as one.
		return eachLogRecordByPageScan(ctx, buf, fn)
	}

	ringEnd := min(int64(len(buf)), g.fileSize) / g.pageSize * g.pageSize
	for at := w.first * g.pageSize; at < ringEnd; at += g.pageSize {
		if err := w.ringPage(g.readPage(at/g.pageSize, buf[at:at+g.pageSize])); err != nil {
			return err
		}
	}
	return w.finish(ringEnd)
}

// EachLogRecordWithConfig is [Volume.EachLogRecordContext] with a walk
// configuration: see [LogWalkConfig]. Offsets are from the start of $LogFile.
//
// With the zero configuration, a page that will not read, or a run list that
// ends before the log does, stops the walk with the *StreamError that says
// where, after every record of the ring before it has been delivered. A page
// of the restart area or the copy area that will not read stops it before any
// record is delivered, except one of the two restart pages, which NTFS writes
// twice for exactly that. A walk given StopOnReadError or OnSkip refuses a log
// up front for the reasons [EachLogRecordWithConfig] gives.
func (v *Volume) EachLogRecordWithConfig(ctx context.Context, cfg LogWalkConfig, fn func(*LogRecord) error) error {
	if ctx == nil {
		ctx = context.Background()
	}

	logFile, err := v.OpenLogFile()
	if err != nil {
		return err
	}
	size := logFile.Size()
	w := newLogWalk(ctx, logStreamName, cfg, fn)

	head, unread, err := readLogHead(ctx, logFile, size, DefaultLogPageSize)
	if err != nil {
		return err
	}
	restart, err := logRestartFrom(head, unread)
	var g logGeometry
	if err == nil {
		g, err = checkLogGeometry(restart)
	}
	if err == nil && g.pageSize != DefaultLogPageSize {
		head, unread, err = readLogHead(ctx, logFile, size, g.pageSize)
		if err != nil {
			return err
		}
	}
	if err == nil {
		err = w.setup(g, head, unread)
	}
	if err == nil {
		err = w.holdNewest(newestCurrentLSN(head, g.pageSize, unread))
	}
	var lost *StreamError
	switch {
	case err == nil:
	case errors.As(err, &lost):
		return err // A copy that will not read stops a default walk.
	case w.guaranteed() && !(errors.Is(err, errLogNeverWritten) && v.logNeverWritten(ctx, logFile, size)):
		return err
	default:
		return v.eachLogRecordByPageScan(ctx, logFile, size, fn)
	}

	// Ring pages within the head were read with it.
	held := int64(len(head)) / g.pageSize
	ringEnd := min(size, g.fileSize)
	for i := w.first; i < held && i*g.pageSize < ringEnd; i++ {
		page := g.readPage(i, head[i*g.pageSize:(i+1)*g.pageSize])
		if reason, err := unread(i*g.pageSize, g.pageSize); err != nil {
			if !w.guaranteed() {
				return err
			}
			page = logPage{index: i, home: i, kind: logPageUnread, reason: reason, err: err}
		}
		if err := w.ringPage(page); err != nil {
			return err
		}
	}

	if from := max(w.first, held) * g.pageSize; from < ringEnd {
		err := readStreamChunks(ctx, logFile, logStreamName, from, ringEnd, make([]byte, g.pageSize*logChunkPages), g.pageSize,
			func(data []byte, at int64) error {
				for start := int64(0); start+g.pageSize <= int64(len(data)); start += g.pageSize {
					index := (at + start) / g.pageSize
					if err := w.ringPage(g.readPage(index, data[start:start+g.pageSize])); err != nil {
						return err
					}
				}
				return nil
			},
			func(at, length int64, reason SkipReason, err error) error {
				first := at / g.pageSize
				if !w.guaranteed() {
					// A default walk never claimed to pass over a page it could
					// not read. Only whole pages are walked, so the loss is
					// reported from the start of the page it falls in.
					return &StreamError{Stream: logStreamName, Offset: first * g.pageSize,
						Length: at + length - first*g.pageSize, Reason: reason, Err: err}
				}
				for i := first; i*g.pageSize < at+length; i++ {
					if err := w.ringPage(logPage{index: i, home: i, kind: logPageUnread, reason: reason, err: err}); err != nil {
						return err
					}
				}
				return nil
			})
		if err != nil {
			return err
		}
	}
	return w.finish(ringEnd / g.pageSize * g.pageSize)
}

// readLogHead reads the pages of pageSize bytes ahead of the ring, as far as
// the log has them. The pages that will not read are left zero, and the
// logUnread returned reports them.
func readLogHead(ctx context.Context, f *File, size, pageSize int64) ([]byte, logUnread, error) {
	head := make([]byte, min(size, logHeadPages*pageSize))
	var lost []*StreamError

	err := readStreamChunks(ctx, f, logStreamName, 0, int64(len(head)), make([]byte, len(head)), pageSize,
		func(data []byte, at int64) error {
			copy(head[at:], data)
			return nil
		},
		func(at, length int64, reason SkipReason, err error) error {
			lost = append(lost, &StreamError{Stream: logStreamName, Offset: at, Length: length, Reason: reason, Err: err})
			return nil
		})
	if err != nil {
		return nil, nil, err
	}

	return head, func(at, length int64) (SkipReason, error) {
		for _, l := range lost {
			if l.Offset < at+length && at < l.Offset+l.Length {
				return l.Reason, l
			}
		}
		return "", nil
	}, nil
}

// logNeverWritten reports whether every byte of the log reads as never written.
func (v *Volume) logNeverWritten(ctx context.Context, f *File, size int64) bool {
	blank := true
	err := readStreamChunks(ctx, f, logStreamName, 0, size, make([]byte, DefaultLogPageSize*logChunkPages), DefaultLogPageSize,
		func(data []byte, _ int64) error {
			if !isFilled(data, logUnwrittenByte) {
				blank = false
				return errLogNeverWritten
			}
			return nil
		},
		func(int64, int64, SkipReason, error) error {
			blank = false
			return errLogNeverWritten
		})
	return err == nil && blank
}
