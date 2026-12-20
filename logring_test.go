package libntfs

import (
	"bytes"
	"context"
	"reflect"
	"slices"
	"testing"
)

// A $LogFile walk used to read the log as one stream of pages in file order,
// guessing where records start. Checked against nine logs Windows wrote, that
// delivered 500 to 800 records twice per log, from the copies of recent pages
// the log keeps ahead of its ring; delivered a record made of bytes that were
// never one; swallowed the record after a page whose last record left too
// little room for another header; and could never assemble the record that
// wraps from the ring's last page to its first (NTFS-W26). The walk now follows
// the layout the log file service writes: a record's LSN encodes where it lies,
// and each page header names where the page's records end.
//
// ringLog builds logs the way the log file service writes them, so these tests
// pin the same rules the nine real logs obey.

const (
	// ringTestSeqBits is the LSN sequence width the fixtures use, as the small
	// Windows logs carry: it addresses 8 MiB, far more than a fixture needs.
	ringTestSeqBits = 44

	// ringTestFirstPage is where the ring starts on a Windows 10 log: after
	// the restart pages and the copy area of a version 2 layout, whatever
	// version its restart area gives.
	ringTestFirstPage = logRestartPages + logV2CopyPages

	// ringTestPageData is the bytes of records a page holds.
	ringTestPageData = testLogPageSize - testLogDataStart
)

// ringRecord is one record a ringLog wrote: its LSN, where it lies, and the
// pages its bytes went to, each with the generation of the page they went to.
type ringRecord struct {
	lsn    uint64
	offset int // Where its header lies, from the start of the log
	pages  [][2]int
}

// ringLog lays records out in a $LogFile as the log file service does. A
// session starts writing at the ring's first page in a new round; a record goes
// where its LSN says, continuing at the data offset of the next page when it
// spills over; a page with less room than a record header left is abandoned for
// the next; and at the end of the ring writing wraps to its first page in the
// next round. Each page's header names the last record that starts on it, and
// where and with which record the last record ending on it ends.
type ringLog struct {
	t     testing.TB
	pages [][]byte // Raw pages before their update sequence is stamped; nil is never written

	round uint64
	page  int // Page the next record goes on
	off   int // and where on it

	started    map[int]bool // Pages this pass of the ring has started afresh
	generation map[int]int  // How many times each page has been started afresh
	records    []ringRecord
	last       uint64 // LSN of the last record written

	major, minor int16
}

// newRingLog makes a log with ringPages pages in its ring, every page unwritten.
func newRingLog(t testing.TB, ringPages int) *ringLog {
	t.Helper()
	return &ringLog{
		t:          t,
		pages:      make([][]byte, ringTestFirstPage+ringPages),
		generation: make(map[int]int),
	}
}

func (b *ringLog) lsnAt(round uint64, offset int) uint64 {
	return round<<(64-ringTestSeqBits) | uint64(offset)>>3
}

// session starts a mount: writing restarts at the ring's first page.
func (b *ringLog) session(round uint64) {
	b.round, b.page, b.off = round, ringTestFirstPage, testLogDataStart
	b.started = make(map[int]bool)
}

// start returns page i, starting it afresh the first time this pass of the
// ring writes to it: a new header, and nothing of what it held before.
func (b *ringLog) start(i int) []byte {
	if !b.started[i] {
		page := make([]byte, testLogPageSize)
		WriteUint32LE(page, 0, LogRecordPageMagic)
		WriteUint16LE(page, 0x14, 1) // Page count
		WriteUint16LE(page, 0x16, 1) // Page position
		b.pages[i] = page
		b.started[i] = true
		b.generation[i]++
	}
	return b.pages[i]
}

// nextPage moves writing to the next page's data, wrapping at the end of the
// ring into the next round.
func (b *ringLog) nextPage() {
	b.page, b.off = b.page+1, testLogDataStart
	if b.page == len(b.pages) {
		b.page = ringTestFirstPage
		b.round++
		b.started = make(map[int]bool)
	}
}

// flush abandons the rest of the current page, as the log file service does
// when it writes a page out before it is full.
func (b *ringLog) flush() {
	b.nextPage()
}

// add writes a client record carrying clientData, linked to the last record,
// and returns its LSN.
func (b *ringLog) add(clientData []byte) uint64 {
	return b.addAfter(b.last, clientData)
}

// addAfter is add with the record's ClientPreviousLSN set to prev.
func (b *ringLog) addAfter(prev uint64, clientData []byte) uint64 {
	if testLogPageSize-b.off < LogRecordHeaderSize {
		b.nextPage()
	}

	offset := b.page*testLogPageSize + b.off
	lsn := b.lsnAt(b.round, offset)
	record := buildLogRecord(lsn, LogRecordTypeClient, clientData)
	WriteUint64LE(record, 0x08, prev)

	written := ringRecord{lsn: lsn, offset: offset}
	WriteUint64LE(b.start(b.page), 0x08, lsn)
	for rest := record; ; {
		n := copy(b.start(b.page)[b.off:], rest)
		written.pages = append(written.pages, [2]int{b.page, b.generation[b.page]})
		rest, b.off = rest[n:], b.off+n
		if len(rest) == 0 {
			break
		}
		b.nextPage()
		// A page the record runs on to names it until a record starts there.
		WriteUint64LE(b.start(b.page), 0x08, lsn)
	}

	page := b.pages[b.page]
	WriteUint32LE(page, 0x10, ReadUint32LE(page, 0x10)|logPageEndsRecord)
	WriteUint16LE(page, 0x18, uint16(b.off))
	WriteUint64LE(page, 0x20, lsn)

	b.records = append(b.records, written)
	b.last = lsn
	return lsn
}

// fill writes records of total bytes each until fewer than total bytes are left
// on the current page, returning their LSNs.
func (b *ringLog) fill(total int) []uint64 {
	var lsns []uint64
	for testLogPageSize-b.off >= total {
		lsns = append(lsns, b.add(ringClientData(total)))
	}
	return lsns
}

// copyTo puts page from, as it stands, in slot of the copy area.
func (b *ringLog) copyTo(slot, from int) {
	b.pages[slot] = bytes.Clone(b.pages[from])
}

// copyByOffsetTo is copyTo in the form pages 2 and 3 take, whose header holds
// the copied page's file offset where the others hold its last LSN.
func (b *ringLog) copyByOffsetTo(slot, from int) {
	b.copyTo(slot, from)
	WriteUint64LE(b.pages[slot], 0x08, uint64(from*testLogPageSize))
}

// surviving returns the LSNs of the records the ring still holds whole, in the
// order their headers lie in the file: those no page of which has been started
// afresh since they were written to it.
func (b *ringLog) surviving() []uint64 {
	var held []ringRecord
	for _, r := range b.records {
		if !slices.ContainsFunc(r.pages, func(p [2]int) bool { return b.generation[p[0]] != p[1] }) {
			held = append(held, r)
		}
	}
	slices.SortFunc(held, func(x, y ringRecord) int { return x.offset - y.offset })

	lsns := make([]uint64, len(held))
	for i, r := range held {
		lsns[i] = r.lsn
	}
	return lsns
}

// image assembles the log: two restart pages, then every page with its update
// sequence stamped, and 0xFF filling the pages never written.
func (b *ringLog) image() []byte {
	b.t.Helper()

	restart := buildLogRestartPage(logRestartOpts{
		currentLSN: b.last,
		fileSize:   uint64(len(b.pages) * testLogPageSize),
		openCount:  1,
		clientName: "NTFS",
		seqBits:    ringTestSeqBits,
		major:      b.major,
		minor:      b.minor,
	})

	image := make([]byte, 0, len(b.pages)*testLogPageSize)
	image = append(image, restart...)
	image = append(image, restart...)
	for _, raw := range b.pages[logRestartPages:] {
		if raw == nil {
			image = append(image, bytes.Repeat([]byte{0xFF}, testLogPageSize)...)
			continue
		}
		page := bytes.Clone(raw)
		stampLogPageFixups(page, logRecordPageHeaderSize)
		image = append(image, page...)
	}
	return image
}

// ringClientData is client data that makes a record total bytes long, header
// included; total must be a multiple of 8 and at least 0x50. Its payload is
// never zero, as real payloads mostly are not, so a walk cannot pass over it
// as padding.
func ringClientData(total int) []byte {
	redo := bytes.Repeat([]byte{0xA5}, total-LogRecordHeaderSize-logNTFSRecordHeaderSize)
	return buildNTFSLogData(LogOpUpdateResidentValue, LogOpNoop, 0, nil, redo, nil)
}

// fillPage fills the current page with records of total bytes and moves to the
// next, abandoning what room is left.
func (b *ringLog) fillPage(total int) []uint64 {
	lsns := b.fill(total)
	b.flush()
	return lsns
}

// walkLogLSNs walks a whole $LogFile buffer, returning the LSNs delivered.
func walkLogLSNs(t *testing.T, image []byte) []uint64 {
	t.Helper()

	var lsns []uint64
	if err := EachLogRecord(image, func(r *LogRecord) error {
		lsns = append(lsns, r.LSN)
		return nil
	}); err != nil {
		t.Fatalf("EachLogRecord: %v", err)
	}
	return lsns
}

// buildHealthyRing writes one session across five pages: records that end on
// the page they start on, one that spills onto the next page, one that runs
// over a whole page, a page whose last record leaves less room than a header,
// and a page written out before it was full. The log keeps copies of the last
// three pages, and of the page being written, ahead of its ring.
func buildHealthyRing(t testing.TB) *ringLog {
	t.Helper()

	b := newRingLog(t, 8)
	b.session(1)
	b.fill(0x200)                                     // Seven records, then room for 0x1C0 bytes
	b.add(ringClientData(0x200))                      // Spills 0x40 bytes onto the next page
	b.add(ringClientData(2*ringTestPageData + 0x100)) // Runs over the whole page after it
	b.fill(0x100)                                     // to leave 0x58 + 0x28 bytes
	b.add(ringClientData(0x58))                       // and then too little room for a header
	b.add(ringClientData(0x400))                      // so this one starts the next page
	b.fill(0x400)
	b.flush()
	b.add(ringClientData(0x80))
	b.add(ringClientData(0x80))

	head := ringTestFirstPage + 5
	b.copyByOffsetTo(2, head)
	b.copyByOffsetTo(3, head)
	for i, page := range []int{head - 3, head - 2, head - 1} {
		b.copyTo(logRestartPages+logV1CopyPages+i, page)
	}
	return b
}

// TestLogWalkDeliversEachRecordOnce pins NTFS-W26's duplicates: the copy area
// repeats the ring's recent pages, and every record must come once.
func TestLogWalkDeliversEachRecordOnce(t *testing.T) {
	b := buildHealthyRing(t)

	got := walkLogLSNs(t, b.image())
	if want := b.surviving(); !reflect.DeepEqual(got, want) {
		t.Fatalf("delivered %d records %x;\nwant each of the %d the ring holds, once, in ring order: %x",
			len(got), got, len(want), want)
	}
}

// TestLogWalkReadsNothingPastTheHeadersEnd pins NTFS-W26's garbage record. The
// bytes after the last record a page header accounts for are whatever the page
// held before, and passed the record checks often enough for the old walk to
// deliver one Windows log's LSN 0x158 that no record carries.
func TestLogWalkReadsNothingPastTheHeadersEnd(t *testing.T) {
	b := buildHealthyRing(t)

	head := b.pages[ringTestFirstPage+5]
	stale := buildLogRecord(0x158, LogRecordTypeClient, buildNTFSLogData(LogOpNoop, LogOpNoop, 0, nil, nil, nil))
	copy(head[ReadUint16LE(head, 0x18):], stale)

	got := walkLogLSNs(t, b.image())
	if slices.Contains(got, 0x158) {
		t.Errorf("delivered LSN 0x158 from the page's unused tail")
	}
	if want := b.surviving(); !reflect.DeepEqual(got, want) {
		t.Errorf("delivered %x;\nwant %x", got, want)
	}
}

// TestLogWalkStartsTheNextPageAfterAShortTail pins NTFS-W26's lost record. A
// page whose last record leaves less room than a record header sends the next
// record to the start of the next page, and the bytes left over are stale.
// Windows 10 page 15433 left 40; carried into the next page as the start of a
// record, they swallowed the record there.
func TestLogWalkStartsTheNextPageAfterAShortTail(t *testing.T) {
	b := buildHealthyRing(t)
	// A copy of the next page would hand that record over anyway.
	for slot := logRestartPages; slot < ringTestFirstPage; slot++ {
		b.pages[slot] = nil
	}

	// The page with the short tail, and the start of an older record's header
	// left in it.
	short := b.pages[ringTestFirstPage+3]
	tail := int(ReadUint16LE(short, 0x18))
	if room := testLogPageSize - tail; room >= LogRecordHeaderSize {
		t.Fatalf("fixture leaves %d bytes, want less than a record header", room)
	}
	older := buildLogRecord(b.lsnAt(1, 0x40), LogRecordTypeClient, ringClientData(0x88))
	copy(short[tail:], older[:testLogPageSize-tail])

	got := walkLogLSNs(t, b.image())
	next := b.lsnAt(1, (ringTestFirstPage+4)*testLogPageSize+testLogDataStart)
	if !slices.Contains(got, next) {
		t.Errorf("lost LSN 0x%X, the record at the start of the page after the short tail", next)
	}
	if want := b.surviving(); !reflect.DeepEqual(got, want) {
		t.Errorf("delivered %x;\nwant %x", got, want)
	}
}

// wrappedRing writes one session over every page of a four page ring and on
// past its end: the record that starts on the last page finishes on the first,
// in the next round, and records after it overwrite the rest of that page. It
// returns the record that wraps.
func wrappedRing(t testing.TB) (*ringLog, uint64) {
	t.Helper()
	b := newRingLog(t, 4)
	b.session(1)
	for range 3 {
		b.fillPage(0x200)
	}
	b.fill(0x200)
	wrapped := b.add(ringClientData(0x400)) // From the last page onto the first
	if b.page != ringTestFirstPage || b.round != 2 {
		t.Fatalf("fixture did not wrap: writing is at page %d, round %d", b.page, b.round)
	}
	b.fill(0x200)
	return b, wrapped
}

// remountedRing writes a log mounted twice. The first session spills a record
// onto each of six pages; the second overwrites the start of the first one's
// records, so the first page it leaves alone begins with the end of a record
// whose start is gone.
func remountedRing(t testing.TB) *ringLog {
	t.Helper()
	b := newRingLog(t, 8)
	b.session(1)
	for range 6 {
		b.fill(0x300)
		b.add(ringClientData(0x300)) // Spills onto the next page
	}
	b.session(2)
	b.fill(0x200)
	b.add(ringClientData(0x200))
	b.fill(0x200)
	b.add(ringClientData(0x200))
	b.fill(0x400)
	return b
}

// copyOnlyRing writes a log mounted twice whose first session left two copies
// of its second page ahead of the ring. The second session has since
// overwritten that page, so only the copies hold the records it returns.
func copyOnlyRing(t testing.TB) (*ringLog, []uint64) {
	t.Helper()
	b := newRingLog(t, 8)
	b.session(1)
	b.fillPage(0x200)
	older := b.fill(0x200)
	b.copyTo(logRestartPages+logV1CopyPages, ringTestFirstPage+1)
	b.copyTo(logRestartPages+logV1CopyPages+1, ringTestFirstPage+1) // The same page twice

	b.session(2)
	b.fillPage(0x200)
	b.fill(0x200)
	return b, older
}

// TestLogWalkCompletesTheRecordThatWraps covers the record that starts on the
// ring's last page and finishes on its first, in the next round. Walking pages
// in file order meets its end before its start, so the old walk lost it.
func TestLogWalkCompletesTheRecordThatWraps(t *testing.T) {
	b, wrapped := wrappedRing(t)

	got := walkLogLSNs(t, b.image())
	if !slices.Contains(got, wrapped) {
		t.Errorf("lost LSN 0x%X, the record that wraps from the ring's last page to its first", wrapped)
	}
	if want := b.surviving(); !reflect.DeepEqual(got, want) {
		t.Errorf("delivered %x;\nwant %x", got, want)
	}
}

// TestLogWalkCrossesRounds pins a log mounted twice. The second session
// overwrites the start of the first one's records, so the first page it left
// alone begins with the end of a record whose start is gone, which is not
// damage. The old walk resynchronised past those bytes, and so does the new
// one, by the record its LSN places after them.
func TestLogWalkCrossesRounds(t *testing.T) {
	b := remountedRing(t)

	got := walkLogLSNs(t, b.image())
	if want := b.surviving(); !reflect.DeepEqual(got, want) {
		t.Errorf("delivered %x;\nwant %x", got, want)
	}
}

// TestLogWalkDeliversCopyOnlyRecordsAfterTheRing covers records the ring has
// since overwritten but a copy ahead of it still holds. They are delivered
// once, after the ring's records, in LSN order.
func TestLogWalkDeliversCopyOnlyRecordsAfterTheRing(t *testing.T) {
	b, older := copyOnlyRing(t)

	got := walkLogLSNs(t, b.image())
	want := append(b.surviving(), older...)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("delivered %x;\nwant the ring's %x\nthen the copy's %x", got, b.surviving(), older)
	}
}

// TestVolumeLogAttributeTableAppliesTheNewestCheckpoint pins NTFS-W28. Dumps
// were applied in the order the walk met them, and the ring holds rounds
// newest first only until the newest session ends: past it lie older rounds, so
// on eight of nine Windows logs an older checkpoint's table was applied last.
func TestVolumeLogAttributeTableAppliesTheNewestCheckpoint(t *testing.T) {
	const slot = 0x18
	checkpoint := func(b *ringLog, record uint64, name string) {
		table := b.add(buildNTFSLogData(LogOpOpenAttributeTableDump, LogOpNoop, 0, nil,
			buildOpenAttributeTableDump(buildOpenAttributeEntry(true, AttrTypeData, record, 1, 100)), nil))
		b.addAfter(table, buildNTFSLogData(LogOpAttributeNamesDump, LogOpNoop, 0, nil,
			buildAttributeNamesDump(map[uint32]string{slot: name}, slot), nil))
	}

	b := newRingLog(t, 8)
	b.session(1)
	for range 4 {
		b.fillPage(0x400)
	}
	checkpoint(b, 40, "older")
	b.session(2)
	checkpoint(b, 41, "newer")

	vol := newLogTestVolume(t, b.image())
	table, err := vol.LogAttributeTable()
	if err != nil {
		t.Fatalf("LogAttributeTable: %v", err)
	}
	entry, ok := table.Lookup(slot)
	if !ok || entry.RecordNumber != 41 || entry.Name != "newer" {
		t.Errorf("slot 0x%X = %s named %q (found %v); want the newer checkpoint's record 41 named \"newer\"",
			slot, entry, entry.Name, ok)
	}
}

// TestVolumeLogAttributeTableNamesNeedTheirOwnTable covers a names dump paired
// by order with a table dump that is not its own. Every names dump Windows
// wrote in nine logs, 452 of them, links to its own table dump by its
// ClientPreviousLSN. Paired by order instead, a checkpoint whose names dump is
// lost took the names of a later checkpoint whose table dump is lost.
func TestVolumeLogAttributeTableNamesNeedTheirOwnTable(t *testing.T) {
	const slot = 0x18
	tableDump := func(record uint64) []byte {
		return buildNTFSLogData(LogOpOpenAttributeTableDump, LogOpNoop, 0, nil,
			buildOpenAttributeTableDump(buildOpenAttributeEntry(true, AttrTypeData, record, 1, 100)), nil)
	}
	namesDump := func(name string) []byte {
		return buildNTFSLogData(LogOpAttributeNamesDump, LogOpNoop, 0, nil,
			buildAttributeNamesDump(map[uint32]string{slot: name}, slot), nil)
	}

	b := newRingLog(t, 8)
	b.session(1)
	first := b.add(tableDump(40))
	b.flush()
	b.addAfter(first, namesDump("$J")) // Lost with its page
	b.flush()
	second := b.add(tableDump(41)) // Lost with its page
	b.flush()
	b.addAfter(second, namesDump("$Max"))

	image := b.image()
	for _, page := range []int{ringTestFirstPage + 1, ringTestFirstPage + 2} {
		image[page*testLogPageSize+UpdateSequenceStride-1] ^= 0xFF // Tear its first sector
	}

	vol := newLogTestVolume(t, image)
	got, err := vol.LogAttributeTable()
	if err != nil {
		t.Fatalf("LogAttributeTable: %v", err)
	}
	if entry, ok := got.Lookup(slot); !ok || entry.RecordNumber != 40 || entry.Name != "" {
		t.Errorf("slot 0x%X = %s named %q (found %v); want record 40 unnamed, its names dump being lost",
			slot, entry, entry.Name, ok)
	}
}

// TestLogWalkWithConfigZeroValueIsTheDefault checks the zero configuration
// walks as EachLogRecord does.
func TestLogWalkWithConfigZeroValueIsTheDefault(t *testing.T) {
	image := buildHealthyRing(t).image()

	var got []uint64
	if err := EachLogRecordWithConfig(context.Background(), image, LogWalkConfig{}, func(r *LogRecord) error {
		got = append(got, r.LSN)
		return nil
	}); err != nil {
		t.Fatalf("EachLogRecordWithConfig: %v", err)
	}
	if want := walkLogLSNs(t, image); !reflect.DeepEqual(got, want) {
		t.Errorf("zero LogWalkConfig delivered %x; EachLogRecord %x", got, want)
	}
}
