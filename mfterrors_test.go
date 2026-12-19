package libntfs

import (
	"errors"
	"io"
	"testing"
)

// A walk that reports a record it could not deliver has to say which record and
// why. Up to v0.3.6 a read failure came back as a bare *IOError with no record
// number, an offset the run list could not locate carried no sentinel at all,
// and a torn record did not match ErrInvalidMFTEntry, so a caller could not
// classify the failure without parsing its text.

// faultyReaderAt serves data like mockReaderAt, except that any read touching
// one of the bad ranges fails, as a disk with unreadable sectors does.
type faultyReaderAt struct {
	data []byte
	bad  [][2]int64 // half-open [start, end) byte ranges that fail to read
}

// errUnreadableSector is what faultyReaderAt returns for a bad range.
var errUnreadableSector = errors.New("unreadable sector")

func (f *faultyReaderAt) ReadAt(p []byte, off int64) (int, error) {
	end := off + int64(len(p))
	for _, r := range f.bad {
		if off < r[1] && end > r[0] {
			return 0, errUnreadableSector
		}
	}
	if off < 0 || off >= int64(len(f.data)) {
		return 0, io.EOF
	}
	n := copy(p, f.data[off:])
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

// tornRecord returns a copy of record whose first sector no longer ends in the
// update sequence number, which is what an interrupted write leaves behind.
func tornRecord(record []byte) []byte {
	torn := append([]byte(nil), record...)
	WriteUint16LE(torn, UpdateSequenceStride-2, 0xDEAD)
	return torn
}

// mftRecordOffset returns the byte offset of entryNum in an image built by
// buildTestNTFSImageGeometry with geometry g.
func mftRecordOffset(g testGeometry, entryNum uint64) int64 {
	return int64(g.mftCluster*g.clusterSize) + int64(entryNum)*DefaultMFTRecordSize
}

// TestMFTEntryErrorsNameTheRecord checks every way GetMFTEntry fails: each error
// is an *MFTError naming the record and matches a sentinel a caller can act on.
func TestMFTEntryErrorsNameTheRecord(t *testing.T) {
	good := func(name string) []byte {
		return buildTestMFTRecord(t, testRecordOpts{flags: MFTFlagInUse, name: name, namespace: NamespaceWin32})
	}
	baad := buildTestMFTRecord(t, testRecordOpts{magic: MFTMagicBAAD, flags: MFTFlagInUse, name: "baad", namespace: NamespaceWin32})
	badMagic := buildTestMFTRecord(t, testRecordOpts{magic: 0x21212121, flags: MFTFlagInUse, name: "odd", namespace: NamespaceWin32})

	const (
		entryGood     = 1
		entryBAAD     = 2
		entryBlank    = 3 // never placed, so it reads as zeros
		entryTorn     = 4
		entryBadMagic = 5
		entryUnread   = 6
		entryHighest  = 7
	)
	image := buildTestNTFSImageAt(t, map[uint64][]byte{
		entryGood:     good("good"),
		entryBAAD:     baad,
		entryTorn:     tornRecord(good("torn")),
		entryBadMagic: badMagic,
		entryUnread:   good("unread"),
		entryHighest:  good("last"),
	})

	unread := mftRecordOffset(defaultTestGeometry, entryUnread)
	vol, err := Open(&faultyReaderAt{data: image, bad: [][2]int64{{unread, unread + 1}}})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer vol.Close()

	count, err := vol.MFTEntryCount()
	if err != nil {
		t.Fatalf("MFTEntryCount: %v", err)
	}

	tests := []struct {
		name  string
		entry uint64
		want  error
	}{
		{"BAAD signature", entryBAAD, ErrMFTEntryBAAD},
		{"zero signature", entryBlank, ErrMFTEntryBlank},
		{"torn update sequence", entryTorn, ErrUpdateSequence},
		{"torn record is an invalid entry", entryTorn, ErrInvalidMFTEntry},
		{"unknown signature", entryBadMagic, ErrInvalidMFTEntry},
		{"unreadable bytes", entryUnread, errUnreadableSector},
		{"past the run list", count, ErrMFTEntryUnaddressable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := vol.GetMFTEntry(tt.entry)
			if !errors.Is(err, tt.want) {
				t.Fatalf("GetMFTEntry(%d) = %v, want an error matching %v", tt.entry, err, tt.want)
			}
			var mftErr *MFTError
			if !errors.As(err, &mftErr) || mftErr.Entry != tt.entry {
				t.Fatalf("GetMFTEntry(%d) = %v (%T), want an *MFTError naming record %d", tt.entry, err, err, tt.entry)
			}
		})
	}

	t.Run("unreadable bytes keep their IOError", func(t *testing.T) {
		_, err := vol.GetMFTEntry(entryUnread)
		var ioErr *IOError
		if !errors.As(err, &ioErr) || ioErr.Offset != unread {
			t.Fatalf("GetMFTEntry(%d) = %v, want an *IOError at offset %d", entryUnread, err, unread)
		}
	})

	if _, err := vol.GetMFTEntry(entryGood); err != nil {
		t.Fatalf("GetMFTEntry(%d) on a sound record: %v", entryGood, err)
	}
}

// TestMFTEntryInSparseRunIsUnaddressable covers the other way the run list can
// fail to locate a record: the $MFT does not store sparse runs, but a damaged
// run list can say so.
func TestMFTEntryInSparseRunIsUnaddressable(t *testing.T) {
	vol := newBoundedTestVolume([]DataRun{
		{StartCluster: 4, LengthClusters: 1},
		{IsSparse: true, LengthClusters: 1},
	})

	const inSparseRun = 5
	_, err := vol.GetMFTEntry(inSparseRun)
	if !errors.Is(err, ErrMFTEntryUnaddressable) {
		t.Fatalf("GetMFTEntry(%d) = %v, want ErrMFTEntryUnaddressable", inSparseRun, err)
	}
	var mftErr *MFTError
	if !errors.As(err, &mftErr) || mftErr.Entry != inSparseRun {
		t.Fatalf("GetMFTEntry(%d) = %v, want an *MFTError naming the record", inSparseRun, err)
	}
}
