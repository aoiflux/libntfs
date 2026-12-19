package libntfs

import (
	"bytes"
	"reflect"
	"testing"
)

// A $LogFile walk that could not read a page, or whose run list ended before
// the log did, used to stop there and return nil (NTFS-W8): the records after
// it were gone and nothing said so. It now returns a *StreamError naming where,
// after delivering every record before it. What it does about damage inside
// pages is unchanged, since a circular log holds fragments a healthy volume
// leaves that cannot yet be told from damage.

// logTestCluster is where newLogTestVolumeSized places $LogFile.
const logTestCluster = 8

// threeRecordLog builds a $LogFile: two restart pages, then three record pages
// each holding one record, LSNs 0x100, 0x200 and 0x300.
func threeRecordLog(t *testing.T) []byte {
	t.Helper()

	restart := buildLogRestartPage(logRestartOpts{currentLSN: 0x5000, fileSize: 1 << 20, clientName: "NTFS"})
	pages := [][]byte{restart, restart}
	for _, lsn := range []uint64{0x100, 0x200, 0x300} {
		record := buildLogRecord(lsn, LogRecordTypeClient,
			buildNTFSLogData(LogOpNoop, LogOpNoop, 0, nil, nil, nil))
		pages = append(pages, buildLogRecordPage(t, lsn, record))
	}
	return bytes.Join(pages, nil)
}

// collectLSNs walks vol's $LogFile, returning the LSNs it delivered.
func collectLSNs(vol *Volume) ([]uint64, error) {
	var lsns []uint64
	err := vol.EachLogRecord(func(r *LogRecord) error {
		lsns = append(lsns, r.LSN)
		return nil
	})
	return lsns, err
}

func TestVolumeEachLogRecordFailsOnUnreadablePage(t *testing.T) {
	vol := newLogTestVolume(t, threeRecordLog(t))

	// The second record page, the log's fourth, will not read.
	disk := vol.reader.(*mockReaderAt).data
	badPage := int64(logTestCluster*4096 + 3*testLogPageSize)
	vol.reader = &faultyReaderAt{data: disk, bad: [][2]int64{{badPage, badPage + testLogPageSize}}}

	lsns, err := collectLSNs(vol)
	if err == nil {
		t.Fatalf("EachLogRecord = nil after delivering %v; want an error for the page that would not read", lsns)
	}

	want := usnStretch{3 * testLogPageSize, testLogPageSize, SkipReadError}
	checkStreamError(t, err, logStreamName, want, errUnreadableSector)
	if !reflect.DeepEqual(lsns, []uint64{0x100}) {
		t.Errorf("delivered %v before the failure, want the readable page's [0x100]", lsns)
	}
}

func TestVolumeEachLogRecordFailsOnShortRunList(t *testing.T) {
	image := threeRecordLog(t)[:3*testLogPageSize]

	// Runs for three pages under a log that declares five.
	vol := newLogTestVolumeSized(t, image, 5*testLogPageSize)

	lsns, err := collectLSNs(vol)
	if err == nil {
		t.Fatalf("EachLogRecord = nil after delivering %v; want an error for the pages past the runs", lsns)
	}

	want := usnStretch{3 * testLogPageSize, 2 * testLogPageSize, SkipUnaddressable}
	checkStreamError(t, err, logStreamName, want, ErrStreamUnaddressable)
	if !reflect.DeepEqual(lsns, []uint64{0x100}) {
		t.Errorf("delivered %v, want [0x100]", lsns)
	}
}

func TestVolumeEachLogRecordReadableLogIsUnchanged(t *testing.T) {
	vol := newLogTestVolume(t, threeRecordLog(t))

	lsns, err := collectLSNs(vol)
	if err != nil {
		t.Fatalf("EachLogRecord: %v", err)
	}
	if !reflect.DeepEqual(lsns, []uint64{0x100, 0x200, 0x300}) {
		t.Errorf("delivered %v, want [0x100 0x200 0x300]", lsns)
	}
}
