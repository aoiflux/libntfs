package libntfs

import (
	"bytes"
	"errors"
	"io"
	"slices"
	"testing"
)

const (
	testLogPageSize  = 4096
	testLogDataStart = 0x40 // Past the record page header and its update sequence
)

// stampLogPageFixups stamps a log page's update sequence the way NTFS does:
// stash the real last two bytes of every sector in the array, then write the
// sequence number in their place.
func stampLogPageFixups(page []byte, usaOffset int) {
	const usn = 0x0C0D

	usaSize := len(page)/UpdateSequenceStride + 1

	WriteUint16LE(page, 4, uint16(usaOffset))
	WriteUint16LE(page, 6, uint16(usaSize))
	WriteUint16LE(page, usaOffset, usn)

	for i := 0; i < usaSize-1; i++ {
		sectorEnd := (i+1)*UpdateSequenceStride - 2
		WriteUint16LE(page, usaOffset+2+i*2, ReadUint16LE(page, sectorEnd))
		WriteUint16LE(page, sectorEnd, usn)
	}
}

// logRestartOpts describes a restart page fixture.
type logRestartOpts struct {
	magic      uint32 // 0 means LogRestartPageMagic
	currentLSN uint64
	chkdskLSN  uint64
	fileSize   uint64
	openCount  uint32
	clientName string
	seqBits    uint32 // 0 means 45
	major      int16  // 0, with minor 0, means version 1.1
	minor      int16
}

// buildLogRestartPage assembles a restart page with a single client entry.
func buildLogRestartPage(opts logRestartOpts) []byte {
	page := make([]byte, testLogPageSize)

	magic := opts.magic
	if magic == 0 {
		magic = LogRestartPageMagic
	}

	// The update sequence array sits at 0x1E and runs to 0x30 for a 4 KiB page,
	// so the restart area starts immediately after it.
	const restartOffset = 0x30

	WriteUint32LE(page, 0, magic)
	WriteUint64LE(page, 0x08, opts.chkdskLSN)
	WriteUint32LE(page, 0x10, testLogPageSize) // System page size
	WriteUint32LE(page, 0x14, testLogPageSize) // Log page size
	major, minor := opts.major, opts.minor
	if major == 0 && minor == 0 {
		major, minor = 1, 1
	}
	seqBits := opts.seqBits
	if seqBits == 0 {
		seqBits = 45
	}

	WriteUint16LE(page, 0x18, restartOffset)
	WriteUint16LE(page, 0x1A, uint16(minor))
	WriteUint16LE(page, 0x1C, uint16(major))

	area := page[restartOffset:]
	const clientArrayOffset = logRestartAreaSize

	WriteUint64LE(area, 0x00, opts.currentLSN)
	WriteUint16LE(area, 0x08, 1) // Log clients
	WriteUint16LE(area, 0x0E, 0) // Flags
	WriteUint32LE(area, 0x10, seqBits)
	WriteUint16LE(area, 0x14, logRestartAreaSize)
	WriteUint16LE(area, 0x16, clientArrayOffset)
	WriteUint64LE(area, 0x18, opts.fileSize)
	WriteUint32LE(area, 0x20, 64)
	WriteUint16LE(area, 0x24, LogRecordHeaderSize)
	WriteUint16LE(area, 0x26, testLogDataStart)
	WriteUint32LE(area, 0x28, opts.openCount)

	client := area[clientArrayOffset:]
	WriteUint64LE(client, 0x00, 100) // Oldest LSN
	WriteUint64LE(client, 0x08, 200) // Client restart LSN
	WriteUint16LE(client, 0x14, 7)   // Sequence number

	nameBytes := utf16LEFromString(opts.clientName)
	WriteUint32LE(client, 0x1C, uint32(len(nameBytes)))
	copy(client[0x20:], nameBytes)

	stampLogPageFixups(page, logRestartPageHeaderSize)

	return page
}

// buildNTFSLogData assembles the NTFS client half of a log record.
func buildNTFSLogData(redoOp, undoOp uint16, targetVCN int64,
	lcns []uint64, redo, undo []byte,
) []byte {
	redoOffset := logNTFSRecordHeaderSize + len(lcns)*8
	undoOffset := redoOffset + len(redo)

	data := make([]byte, undoOffset+len(undo))

	WriteUint16LE(data, 0x00, redoOp)
	WriteUint16LE(data, 0x02, undoOp)
	WriteUint16LE(data, 0x04, uint16(redoOffset))
	WriteUint16LE(data, 0x06, uint16(len(redo)))
	WriteUint16LE(data, 0x08, uint16(undoOffset))
	WriteUint16LE(data, 0x0A, uint16(len(undo)))
	WriteUint16LE(data, 0x0C, 0x18) // Target attribute
	WriteUint16LE(data, 0x0E, uint16(len(lcns)))
	WriteUint16LE(data, 0x10, 0x38) // Record offset
	WriteUint16LE(data, 0x12, 0x30) // Attribute offset
	WriteUint16LE(data, 0x14, 2)    // MFT cluster index
	WriteUint64LE(data, 0x18, uint64(targetVCN))

	for i, lcn := range lcns {
		WriteUint64LE(data, logNTFSRecordHeaderSize+i*8, lcn)
	}

	copy(data[redoOffset:], redo)
	copy(data[undoOffset:], undo)

	return data
}

// buildLogRecord wraps client data in a log-file-service record header.
func buildLogRecord(lsn uint64, recordType uint32, clientData []byte) []byte {
	total := AlignUp(LogRecordHeaderSize+len(clientData), logAlignment)
	record := make([]byte, total)

	WriteUint64LE(record, 0x00, lsn)
	// No earlier record is named: an LSN here must be one a record was
	// written at, which ringLog sets where it links records.
	WriteUint64LE(record, 0x08, 0) // Client previous LSN
	WriteUint64LE(record, 0x10, 0) // Client undo next LSN
	WriteUint32LE(record, 0x18, uint32(len(clientData)))
	WriteUint16LE(record, 0x1C, 3) // Client sequence
	WriteUint16LE(record, 0x1E, 0) // Client index
	WriteUint32LE(record, 0x20, recordType)
	WriteUint32LE(record, 0x24, 0x2A) // Transaction ID
	WriteUint16LE(record, 0x28, 0)    // Flags

	copy(record[LogRecordHeaderSize:], clientData)

	return record
}

// buildLogFileImage lays out one session of client records carrying clientData,
// in order, each linked to the one before, as the log file service writes them
// (see ringLog), with the page being written copied ahead of the ring as
// Windows does. It returns the whole $LogFile and the records' LSNs.
func buildLogFileImage(t testing.TB, clientData ...[]byte) ([]byte, []uint64) {
	t.Helper()

	// A page loses less than a record header to the room it leaves unused, and
	// two spare pages leave the ring unwrapped and part unwritten.
	total := 0
	for _, data := range clientData {
		total += AlignUp(LogRecordHeaderSize+len(data), logAlignment)
	}
	b := newRingLog(t, total/(ringTestPageData-LogRecordHeaderSize)+2)

	b.session(1)
	lsns := make([]uint64, len(clientData))
	for i, data := range clientData {
		lsns[i] = b.add(data)
	}
	b.copyByOffsetTo(logRestartPages, b.page)
	b.copyByOffsetTo(logRestartPages+1, b.page)

	return b.image(), lsns
}

func TestParseLogRestartPage(t *testing.T) {
	page := buildLogRestartPage(logRestartOpts{
		currentLSN: 0x1234_5678,
		chkdskLSN:  0x99,
		fileSize:   64 << 20,
		openCount:  12,
		clientName: "NTFS",
	})

	restart, err := ParseLogRestartPage(page)
	if err != nil {
		t.Fatalf("ParseLogRestartPage failed: %v", err)
	}

	if restart.CurrentLSN != 0x1234_5678 {
		t.Errorf("expected CurrentLSN 0x12345678, got 0x%X", restart.CurrentLSN)
	}
	if restart.ChkdskLSN != 0x99 {
		t.Errorf("expected ChkdskLSN 0x99, got 0x%X", restart.ChkdskLSN)
	}
	if restart.LogPageSize != testLogPageSize || restart.SystemPageSize != testLogPageSize {
		t.Errorf("unexpected page sizes: %+v", restart)
	}
	if restart.FileSize != 64<<20 {
		t.Errorf("expected FileSize %d, got %d", 64<<20, restart.FileSize)
	}
	if restart.RestartOpenCount != 12 {
		t.Errorf("expected RestartOpenCount 12, got %d", restart.RestartOpenCount)
	}
	if restart.LogPageDataOffset != testLogDataStart {
		t.Errorf("expected LogPageDataOffset 0x%X, got 0x%X",
			testLogDataStart, restart.LogPageDataOffset)
	}

	if len(restart.Clients) != 1 {
		t.Fatalf("expected 1 client, got %d: %+v", len(restart.Clients), restart.Clients)
	}
	if restart.Clients[0].Name != "NTFS" {
		t.Errorf("expected client name NTFS, got %q", restart.Clients[0].Name)
	}
	if restart.Clients[0].OldestLSN != 100 || restart.Clients[0].ClientRestartLSN != 200 {
		t.Errorf("unexpected client LSNs: %+v", restart.Clients[0])
	}
}

// TestParseLogRestartPageAcceptsChkdskMagic covers a restart page chkdsk has
// rewritten, whose contents are still a restart area.
func TestParseLogRestartPageAcceptsChkdskMagic(t *testing.T) {
	page := buildLogRestartPage(logRestartOpts{
		magic:      LogChkdskPageMagic,
		currentLSN: 7,
		clientName: "NTFS",
	})

	restart, err := ParseLogRestartPage(page)
	if err != nil {
		t.Fatalf("ParseLogRestartPage failed: %v", err)
	}
	if restart.CurrentLSN != 7 {
		t.Errorf("expected CurrentLSN 7, got %d", restart.CurrentLSN)
	}
}

func TestParseLogRestartPageRejectsBadInput(t *testing.T) {
	tests := []struct {
		name string
		page []byte
	}{
		{name: "short", page: make([]byte, 8)},
		{name: "wrong magic", page: buildLogRestartPage(logRestartOpts{magic: 0xDEADBEEF})},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := ParseLogRestartPage(tt.page); !errors.Is(err, ErrInvalidLogRecord) {
				t.Errorf("expected ErrInvalidLogRecord, got %v", err)
			}
		})
	}
}

func TestParseLogRecord(t *testing.T) {
	redo := []byte("redo payload")
	undo := []byte("undo payload")
	lcns := []uint64{0x20, 0x21, 0x40}

	clientData := buildNTFSLogData(LogOpUpdateResidentValue, LogOpUpdateResidentValue,
		0x1234, lcns, redo, undo)
	raw := buildLogRecord(0xABCD, LogRecordTypeClient, clientData)

	record, consumed, err := ParseLogRecord(raw)
	if err != nil {
		t.Fatalf("ParseLogRecord failed: %v", err)
	}

	if consumed != len(raw) {
		t.Errorf("expected to consume %d bytes, consumed %d", len(raw), consumed)
	}

	if record.LSN != 0xABCD {
		t.Errorf("expected LSN 0xABCD, got 0x%X", record.LSN)
	}
	if !record.IsClientRecord() {
		t.Error("expected a client record")
	}
	if record.TransactionID != 0x2A {
		t.Errorf("expected transaction 0x2A, got 0x%X", record.TransactionID)
	}
	if record.RedoOperationName() != "UpdateResidentValue" {
		t.Errorf("unexpected redo operation %q", record.RedoOperationName())
	}
	if record.TargetVCN != 0x1234 {
		t.Errorf("expected TargetVCN 0x1234, got 0x%X", record.TargetVCN)
	}
	if record.MFTClusterIndex != 2 {
		t.Errorf("expected MFTClusterIndex 2, got %d", record.MFTClusterIndex)
	}

	if !bytes.Equal(record.RedoData, redo) {
		t.Errorf("expected redo data %q, got %q", redo, record.RedoData)
	}
	if !bytes.Equal(record.UndoData, undo) {
		t.Errorf("expected undo data %q, got %q", undo, record.UndoData)
	}

	if len(record.LCNs) != len(lcns) {
		t.Fatalf("expected %d LCNs, got %d: %v", len(lcns), len(record.LCNs), record.LCNs)
	}
	for i, lcn := range lcns {
		if record.LCNs[i] != lcn {
			t.Errorf("LCN %d: expected 0x%X, got 0x%X", i, lcn, record.LCNs[i])
		}
	}
}

// TestParseLogRecordRestartCarriesNoOperation covers a client restart record,
// which has no NTFS half to decode.
func TestParseLogRecordRestartCarriesNoOperation(t *testing.T) {
	raw := buildLogRecord(9, LogRecordTypeRestart, make([]byte, 64))

	record, _, err := ParseLogRecord(raw)
	if err != nil {
		t.Fatalf("ParseLogRecord failed: %v", err)
	}

	if record.IsClientRecord() {
		t.Error("expected a restart record")
	}
	if record.RedoOperation != 0 || record.RedoData != nil || record.LCNs != nil {
		t.Errorf("expected no NTFS fields decoded, got %+v", record)
	}
	if record.String() != "LSN 9 restart" {
		t.Errorf("unexpected String() %q", record.String())
	}
}

func TestParseLogRecordRejectsBadInput(t *testing.T) {
	oversize := buildLogRecord(1, LogRecordTypeClient, nil)
	WriteUint32LE(oversize, 0x18, LogMaxRecordDataLength+1)

	badType := buildLogRecord(1, 99, nil)

	tests := []struct {
		name   string
		record []byte
	}{
		{name: "oversize client data", record: oversize},
		{name: "unknown record type", record: badType},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, _, err := ParseLogRecord(tt.record); !errors.Is(err, ErrInvalidLogRecord) {
				t.Errorf("expected ErrInvalidLogRecord, got %v", err)
			}
		})
	}
}

// TestParseLogRecordReportsTruncation covers the signal a page-spanning record
// depends on: a record whose data runs past the buffer must say how much it
// needed rather than returning a short record.
func TestParseLogRecordReportsTruncation(t *testing.T) {
	raw := buildLogRecord(1, LogRecordTypeClient, make([]byte, 256))
	truncated := raw[:len(raw)-64]

	_, needed, err := ParseLogRecord(truncated)
	if err != io.ErrUnexpectedEOF {
		t.Fatalf("expected io.ErrUnexpectedEOF, got %v", err)
	}
	if needed != len(raw) {
		t.Errorf("expected the full length %d reported, got %d", len(raw), needed)
	}

	if _, _, err := ParseLogRecord(raw[:8]); err != io.ErrUnexpectedEOF {
		t.Errorf("expected io.ErrUnexpectedEOF for a partial header, got %v", err)
	}
}

func TestEachLogRecordWalksPages(t *testing.T) {
	image, lsns := buildLogFileImage(t,
		buildNTFSLogData(LogOpCreateAttribute, LogOpDeleteAttribute, 1, nil, []byte("a"), nil),
		buildNTFSLogData(LogOpAddIndexEntryRoot, LogOpDeleteIndexEntryRoot, 2, nil, []byte("b"), nil))

	var seen []*LogRecord
	if err := EachLogRecord(image, func(r *LogRecord) error {
		seen = append(seen, r)
		return nil
	}); err != nil {
		t.Fatalf("EachLogRecord failed: %v", err)
	}

	if len(seen) != 2 {
		t.Fatalf("expected 2 records, got %d", len(seen))
	}
	if seen[0].LSN != lsns[0] || seen[1].LSN != lsns[1] {
		t.Errorf("LSNs 0x%X, 0x%X; want 0x%X, 0x%X", seen[0].LSN, seen[1].LSN, lsns[0], lsns[1])
	}
	if seen[0].RedoOperationName() != "CreateAttribute" {
		t.Errorf("unexpected redo operation %q", seen[0].RedoOperationName())
	}
	if seen[1].UndoOperationName() != "DeleteIndexEntryRoot" {
		t.Errorf("unexpected undo operation %q", seen[1].UndoOperationName())
	}
}

// TestEachLogRecordSpansPageBoundary is the case page-at-a-time parsing gets
// wrong: a record that starts near the end of one page and finishes in the next.
// The log's data area is one logical byte stream chopped into pages, each with
// its own header and update sequence, so the record must be reassembled across
// the two rather than reported as truncated or skipped.
func TestEachLogRecordSpansPageBoundary(t *testing.T) {
	perPage := testLogPageSize - testLogDataStart

	// Client data large enough that the record cannot fit in one page's data
	// area, forcing a split.
	redo := bytes.Repeat([]byte{0xAB}, perPage)
	clientData := buildNTFSLogData(LogOpUpdateNonResidentValue, LogOpNoop, 0x77, nil, redo, nil)

	if size := LogRecordHeaderSize + len(clientData); size <= perPage {
		t.Fatalf("fixture does not span a page: record is %d bytes, page holds %d", size, perPage)
	}

	image, lsns := buildLogFileImage(t, clientData)

	var seen []*LogRecord
	if err := EachLogRecord(image, func(r *LogRecord) error {
		seen = append(seen, r)
		return nil
	}); err != nil {
		t.Fatalf("EachLogRecord failed: %v", err)
	}

	if len(seen) != 1 {
		t.Fatalf("expected the spanning record reassembled into 1 record, got %d", len(seen))
	}
	if seen[0].LSN != lsns[0] {
		t.Errorf("expected LSN 0x%X, got 0x%X", lsns[0], seen[0].LSN)
	}
	if !bytes.Equal(seen[0].RedoData, redo) {
		t.Errorf("expected %d bytes of redo data reassembled, got %d",
			len(redo), len(seen[0].RedoData))
	}
}

// TestEachLogRecordSkipsDamagedPage covers a corrupt page between two good ones,
// which must not hide the records that follow it.
func TestEachLogRecordSkipsDamagedPage(t *testing.T) {
	commit := buildNTFSLogData(LogOpCommitTransaction, LogOpNoop, 0, nil, nil, nil)

	b := newRingLog(t, 4)
	b.session(1)
	var lsns []uint64
	for range 3 {
		lsns = append(lsns, b.add(commit))
		b.flush()
	}
	b.pages[ringTestFirstPage+1] = bytes.Repeat([]byte{0xFF, 0x00}, testLogPageSize/2) // Neither a record page nor unwritten

	var got []uint64
	if err := EachLogRecord(b.image(), func(r *LogRecord) error {
		got = append(got, r.LSN)
		return nil
	}); err != nil {
		t.Fatalf("EachLogRecord failed: %v", err)
	}

	if want := []uint64{lsns[0], lsns[2]}; !slices.Equal(got, want) {
		t.Fatalf("delivered %x; want the records either side of the damaged page, %x", got, want)
	}
}

// TestEachLogRecordStopsOnCallbackError covers a caller that has found what it
// wants and does not want the rest walked.
func TestEachLogRecordStopsOnCallbackError(t *testing.T) {
	noop := buildNTFSLogData(LogOpNoop, LogOpNoop, 0, nil, nil, nil)
	image, _ := buildLogFileImage(t, noop, noop)

	stop := errors.New("stop")
	seen := 0

	err := EachLogRecord(image, func(*LogRecord) error {
		seen++
		return stop
	})

	if !errors.Is(err, stop) {
		t.Errorf("expected the caller's error returned, got %v", err)
	}
	if seen != 1 {
		t.Errorf("expected the walk to stop after 1 record, saw %d", seen)
	}
}

func TestEachLogRecordEmpty(t *testing.T) {
	if err := EachLogRecord(nil, func(*LogRecord) error {
		t.Fatal("expected no records from an empty buffer")
		return nil
	}); err != nil {
		t.Fatalf("expected no error, got %v", err)
	}
}

func TestLogOperationName(t *testing.T) {
	if got := LogOperationName(LogOpForgetTransaction); got != "ForgetTransaction" {
		t.Errorf("expected ForgetTransaction, got %q", got)
	}
	if got := LogOperationName(0x9999); got != "0x9999" {
		t.Errorf("expected the raw value rendered, got %q", got)
	}
}

// buildLogRestartTable assembles a restart table with entryCount entries of
// entrySize bytes each, filled with the entry index so slicing can be checked.
func buildLogRestartTable(entrySize, entryCount uint16) []byte {
	buf := make([]byte, logRestartTableHeaderSize+int(entrySize)*int(entryCount))

	WriteUint16LE(buf, 0x00, entrySize)
	WriteUint16LE(buf, 0x02, entryCount)
	WriteUint16LE(buf, 0x04, entryCount)
	WriteUint32LE(buf, 0x0C, 8)  // Free goal
	WriteUint32LE(buf, 0x10, 12) // First free
	WriteUint32LE(buf, 0x14, 16) // Last free

	for i := 0; i < int(entryCount); i++ {
		start := logRestartTableHeaderSize + i*int(entrySize)
		WriteUint32LE(buf, start, uint32(i))
	}

	return buf
}

func TestParseLogRestartTable(t *testing.T) {
	table, err := ParseLogRestartTable(buildLogRestartTable(0x28, 4))
	if err != nil {
		t.Fatalf("ParseLogRestartTable failed: %v", err)
	}

	if table.EntrySize != 0x28 || table.EntryCount != 4 || table.AllocatedCount != 4 {
		t.Errorf("unexpected table header: %+v", table)
	}
	if table.FirstFree != 12 || table.LastFree != 16 || table.FreeGoal != 8 {
		t.Errorf("unexpected free-list fields: %+v", table)
	}

	if len(table.Entries) != 4 {
		t.Fatalf("expected 4 entries, got %d", len(table.Entries))
	}
	for i, entry := range table.Entries {
		if len(entry) != 0x28 {
			t.Fatalf("entry %d is %d bytes, expected %d", i, len(entry), 0x28)
		}
		if got := ReadUint32LE(entry, 0); got != uint32(i) {
			t.Errorf("entry %d holds %d, expected %d", i, got, i)
		}
	}
}

// TestParseLogRestartTableClampsToBuffer covers a header claiming more entries
// than the dump actually carries, which must yield those present rather than
// read past them.
func TestParseLogRestartTableClampsToBuffer(t *testing.T) {
	buf := buildLogRestartTable(0x10, 4)
	WriteUint16LE(buf, 0x04, 64) // Claim 64 allocated entries

	table, err := ParseLogRestartTable(buf)
	if err != nil {
		t.Fatalf("ParseLogRestartTable failed: %v", err)
	}

	if len(table.Entries) != 4 {
		t.Errorf("expected the 4 entries present, got %d", len(table.Entries))
	}
	if table.AllocatedCount != 64 {
		t.Errorf("expected the recorded count preserved, got %d", table.AllocatedCount)
	}
}

func TestParseLogRestartTableRejectsBadInput(t *testing.T) {
	zeroEntrySize := buildLogRestartTable(0x10, 1)
	WriteUint16LE(zeroEntrySize, 0, 0)

	tests := []struct {
		name string
		buf  []byte
	}{
		{name: "short", buf: make([]byte, 8)},
		{name: "zero entry size", buf: zeroEntrySize},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := ParseLogRestartTable(tt.buf); !errors.Is(err, ErrInvalidLogRecord) {
				t.Errorf("expected ErrInvalidLogRecord, got %v", err)
			}
		})
	}
}

func TestLogRecordRestartTable(t *testing.T) {
	dump := buildLogRestartTable(0x28, 2)

	raw := buildLogRecord(1, LogRecordTypeClient,
		buildNTFSLogData(LogOpOpenAttributeTableDump, LogOpNoop, 0, nil, dump, nil))

	record, _, err := ParseLogRecord(raw)
	if err != nil {
		t.Fatalf("ParseLogRecord failed: %v", err)
	}

	if !record.IsTableDump() {
		t.Fatal("expected a table dump record")
	}

	table, err := record.RestartTable()
	if err != nil {
		t.Fatalf("RestartTable failed: %v", err)
	}
	if table == nil || len(table.Entries) != 2 {
		t.Fatalf("expected 2 table entries, got %+v", table)
	}
}

func TestLogRecordRestartTableIgnoresOtherOperations(t *testing.T) {
	raw := buildLogRecord(1, LogRecordTypeClient,
		buildNTFSLogData(LogOpUpdateResidentValue, LogOpNoop, 0, nil, []byte("data"), nil))

	record, _, err := ParseLogRecord(raw)
	if err != nil {
		t.Fatalf("ParseLogRecord failed: %v", err)
	}

	if record.IsTableDump() {
		t.Error("expected an ordinary operation not to be a table dump")
	}

	table, err := record.RestartTable()
	if err != nil {
		t.Fatalf("RestartTable failed: %v", err)
	}
	if table != nil {
		t.Errorf("expected no table, got %+v", table)
	}
}

// logRecordWithTransaction builds a parsed record carrying a transaction ID and
// a redo operation, without going through the byte layout.
func logRecordWithTransaction(lsn uint64, transaction uint32, redoOp uint16) *LogRecord {
	return &LogRecord{
		LSN:           lsn,
		RecordType:    LogRecordTypeClient,
		TransactionID: transaction,
		RedoOperation: redoOp,
	}
}

func TestGroupLogTransactions(t *testing.T) {
	records := []*LogRecord{
		logRecordWithTransaction(30, 2, LogOpAddIndexEntryRoot),
		logRecordWithTransaction(10, 1, LogOpInitializeFileRecordSegment),
		logRecordWithTransaction(20, 1, LogOpCreateAttribute),
		logRecordWithTransaction(40, 1, LogOpCommitTransaction),
		logRecordWithTransaction(50, 2, LogOpForgetTransaction),
		{LSN: 60, RecordType: LogRecordTypeRestart},
	}

	transactions := GroupLogTransactions(records)

	if len(transactions) != 2 {
		t.Fatalf("expected 2 transactions, got %d: %+v", len(transactions), transactions)
	}

	// Ordered by the LSN each transaction began at, so transaction 1 comes first
	// even though transaction 2's record appeared earlier in the slice.
	first := transactions[0]
	if first.ID != 1 {
		t.Fatalf("expected transaction 1 first, got %d", first.ID)
	}
	if first.FirstLSN != 10 || first.LastLSN != 40 {
		t.Errorf("expected transaction 1 to span 10..40, got %d..%d",
			first.FirstLSN, first.LastLSN)
	}
	if len(first.Records) != 3 {
		t.Errorf("expected 3 records in transaction 1, got %d", len(first.Records))
	}
	if !first.Committed || first.Forgotten {
		t.Errorf("expected transaction 1 committed and not forgotten, got %+v", first)
	}

	second := transactions[1]
	if second.ID != 2 || !second.Forgotten || second.Committed {
		t.Errorf("expected transaction 2 forgotten and not committed, got %+v", second)
	}

	// Restart records carry no transaction and must not create one.
	for _, transaction := range transactions {
		for _, record := range transaction.Records {
			if !record.IsClientRecord() {
				t.Error("expected restart records excluded from transactions")
			}
		}
	}
}

// TestLogTransactionOperations covers the summary of what a transaction did,
// which is the point of grouping in the first place.
func TestLogTransactionOperations(t *testing.T) {
	transactions := GroupLogTransactions([]*LogRecord{
		logRecordWithTransaction(1, 7, LogOpInitializeFileRecordSegment),
		logRecordWithTransaction(2, 7, LogOpCreateAttribute),
		logRecordWithTransaction(3, 7, LogOpCreateAttribute),
		logRecordWithTransaction(4, 7, LogOpAddIndexEntryRoot),
	})

	if len(transactions) != 1 {
		t.Fatalf("expected 1 transaction, got %d", len(transactions))
	}

	ops := transactions[0].Operations()
	want := []string{"InitializeFileRecordSegment", "CreateAttribute", "AddIndexEntryRoot"}

	if len(ops) != len(want) {
		t.Fatalf("expected %v, got %v", want, ops)
	}
	for i := range want {
		if ops[i] != want[i] {
			t.Errorf("operation %d: expected %q, got %q", i, want[i], ops[i])
		}
	}
}

// TestGroupLogTransactionsIncompleteWindow covers the normal case for a circular
// log: a transaction whose end has already been overwritten.
func TestGroupLogTransactionsIncompleteWindow(t *testing.T) {
	transactions := GroupLogTransactions([]*LogRecord{
		logRecordWithTransaction(1, 9, LogOpCreateAttribute),
	})

	if len(transactions) != 1 {
		t.Fatalf("expected 1 transaction, got %d", len(transactions))
	}
	if transactions[0].Committed || transactions[0].Forgotten {
		t.Error("expected an unterminated transaction to report neither outcome")
	}
}

func TestGroupLogTransactionsEmpty(t *testing.T) {
	if got := GroupLogTransactions(nil); len(got) != 0 {
		t.Errorf("expected no transactions, got %+v", got)
	}
	if got := GroupLogTransactions([]*LogRecord{nil}); len(got) != 0 {
		t.Errorf("expected nil records skipped, got %+v", got)
	}
}

// newLogTestVolume builds an in-memory volume whose $LogFile at MFT entry 2 is
// backed by the supplied image.
func newLogTestVolume(t testing.TB, logImage []byte) *Volume {
	t.Helper()
	return newLogTestVolumeSized(t, logImage, uint64(len(logImage)))
}

// newLogTestVolumeSized is newLogTestVolume with $LogFile declaring declared
// bytes, which may be more than its runs map.
func newLogTestVolumeSized(t testing.TB, logImage []byte, declared uint64) *Volume {
	t.Helper()

	const (
		clusterSize = 4096
		recordSize  = DefaultMFTRecordSize
		mftCluster  = 2
		mftClusters = 4
		logCluster  = 8
	)

	clusters := (len(logImage) + clusterSize - 1) / clusterSize
	disk := make([]byte, (logCluster+clusters+1)*clusterSize)

	record := buildTestMFTRecord(t, testRecordOpts{
		flags:     MFTFlagInUse,
		name:      "$LogFile",
		namespace: NamespaceWin32,
		extraAttrs: [][]byte{
			buildNamedNonResidentDataAttr(t, 2, "", logCluster, uint64(clusters),
				clusterSize, declared),
		},
	})

	copy(disk[mftCluster*clusterSize+MFTEntryLogFile*recordSize:], record)
	copy(disk[logCluster*clusterSize:], logImage)

	return &Volume{
		reader:          &mockReaderAt{data: disk},
		bytesPerCluster: clusterSize,
		clusterCount:    uint64(len(disk)) / clusterSize,
		mftRecordSize:   recordSize,
		mftDataRuns:     []DataRun{{StartCluster: mftCluster, LengthClusters: mftClusters}},
		mftCache:        make(map[uint64]*MFTEntry, DefaultMFTCacheSize),
	}
}

func TestVolumeLogRestartArea(t *testing.T) {
	image, lsns := buildLogFileImage(t, buildNTFSLogData(LogOpNoop, LogOpNoop, 0, nil, nil, nil))
	vol := newLogTestVolume(t, image)

	restart, err := vol.LogRestartArea()
	if err != nil {
		t.Fatalf("LogRestartArea failed: %v", err)
	}

	if restart.CurrentLSN != lsns[0] {
		t.Errorf("expected CurrentLSN 0x%X, got 0x%X", lsns[0], restart.CurrentLSN)
	}
	if len(restart.Clients) != 1 || restart.Clients[0].Name != "NTFS" {
		t.Errorf("expected the NTFS client, got %+v", restart.Clients)
	}
}

// TestVolumeLogRestartAreaFallsBackToSecondCopy covers why NTFS writes two: the
// second must be used when the first cannot be read.
func TestVolumeLogRestartAreaFallsBackToSecondCopy(t *testing.T) {
	image, lsns := buildLogFileImage(t, buildNTFSLogData(LogOpNoop, LogOpNoop, 0, nil, nil, nil))
	WriteUint32LE(image, 0, 0xFFFFFFFF) // Tear the first copy

	vol := newLogTestVolume(t, image)

	restart, err := vol.LogRestartArea()
	if err != nil {
		t.Fatalf("expected the second restart copy used, got %v", err)
	}
	if restart.CurrentLSN != lsns[0] {
		t.Errorf("expected CurrentLSN 0x%X, got 0x%X", lsns[0], restart.CurrentLSN)
	}
}

func TestVolumeEachLogRecord(t *testing.T) {
	image, lsns := buildLogFileImage(t,
		buildNTFSLogData(LogOpInitializeFileRecordSegment, LogOpNoop, 5, nil, []byte("x"), nil),
		buildNTFSLogData(LogOpForgetTransaction, LogOpCompensationLogRecord, 6, nil, nil, nil))
	vol := newLogTestVolume(t, image)

	var seen []uint64
	if err := vol.EachLogRecord(func(r *LogRecord) error {
		seen = append(seen, r.LSN)
		return nil
	}); err != nil {
		t.Fatalf("EachLogRecord failed: %v", err)
	}

	if !slices.Equal(seen, lsns) {
		t.Fatalf("LSNs %x; want %x", seen, lsns)
	}
}

func TestVolumeEachLogRecordClosedVolume(t *testing.T) {
	image, _ := buildLogFileImage(t, buildNTFSLogData(LogOpNoop, LogOpNoop, 0, nil, nil, nil))
	vol := newLogTestVolume(t, image)

	if err := vol.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}

	if err := vol.EachLogRecord(func(*LogRecord) error { return nil }); err != ErrVolumeClosed {
		t.Errorf("expected ErrVolumeClosed, got %v", err)
	}
	if _, err := vol.LogRestartArea(); err != ErrVolumeClosed {
		t.Errorf("expected ErrVolumeClosed, got %v", err)
	}
}
