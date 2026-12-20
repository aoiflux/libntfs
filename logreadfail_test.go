package libntfs

import (
	"reflect"
	"testing"
)

// A $LogFile walk that could not read a page, or whose run list ended before
// the log did, used to stop there and return nil (NTFS-W8): the records after
// it were gone and nothing said so. It now returns a *StreamError naming where,
// after delivering every record before it. Damage inside pages the default walk
// still passes over; a walk given LogWalkConfig reports it (NTFS-W27).

// logTestCluster is where newLogTestVolumeSized places $LogFile.
const logTestCluster = 8

// threeRecordLog builds a $LogFile whose ring's first three pages each hold one
// record, returning it and the records' LSNs.
func threeRecordLog(t *testing.T) ([]byte, []uint64) {
	t.Helper()

	b := newRingLog(t, 5)
	b.session(1)
	var lsns []uint64
	for range 3 {
		lsns = append(lsns, b.add(buildNTFSLogData(LogOpNoop, LogOpNoop, 0, nil, nil, nil)))
		b.flush()
	}
	return b.image(), lsns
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
	image, lsns := threeRecordLog(t)
	vol := newLogTestVolume(t, image)

	// The ring's second page will not read.
	disk := vol.reader.(*mockReaderAt).data
	page := int64((ringTestFirstPage + 1) * testLogPageSize)
	badPage := logTestCluster*4096 + page
	vol.reader = &faultyReaderAt{data: disk, bad: [][2]int64{{badPage, badPage + testLogPageSize}}}

	got, err := collectLSNs(vol)
	if err == nil {
		t.Fatalf("EachLogRecord = nil after delivering %v; want an error for the page that would not read", got)
	}

	want := usnStretch{page, testLogPageSize, SkipReadError}
	checkStreamError(t, err, logStreamName, want, errUnreadableSector)
	if !reflect.DeepEqual(got, lsns[:1]) {
		t.Errorf("delivered %x before the failure, want the readable page's %x", got, lsns[:1])
	}
}

func TestVolumeEachLogRecordFailsOnShortRunList(t *testing.T) {
	full, lsns := threeRecordLog(t)
	end := int64((ringTestFirstPage + 1) * testLogPageSize)

	// Runs for the ring's first page under a log that declares all of it.
	vol := newLogTestVolumeSized(t, full[:end], uint64(len(full)))

	got, err := collectLSNs(vol)
	if err == nil {
		t.Fatalf("EachLogRecord = nil after delivering %v; want an error for the pages past the runs", got)
	}

	want := usnStretch{end, int64(len(full)) - end, SkipUnaddressable}
	checkStreamError(t, err, logStreamName, want, ErrStreamUnaddressable)
	if !reflect.DeepEqual(got, lsns[:1]) {
		t.Errorf("delivered %x, want %x", got, lsns[:1])
	}
}

func TestVolumeEachLogRecordReadableLogIsUnchanged(t *testing.T) {
	image, lsns := threeRecordLog(t)
	vol := newLogTestVolume(t, image)

	got, err := collectLSNs(vol)
	if err != nil {
		t.Fatalf("EachLogRecord: %v", err)
	}
	if !reflect.DeepEqual(got, lsns) {
		t.Errorf("delivered %x, want %x", got, lsns)
	}
}
