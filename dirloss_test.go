package libntfs

import (
	"errors"
	"slices"
	"testing"
)

// ReadDir reports a listing it could not make whole with a *PartialDirError.
// Up to v0.3.6 two parts of it lost entries without saying so: the opt-in
// parent-link fallback, which adds the records whose $FILE_NAME names the
// directory, passed over every record it could not read (NTFS-W11); and an
// entry the index gives a size of 0 kept that 0 when its own record, which
// holds the real size, could not be read (NTFS-W12).

// The fixtures use the default geometry: records 0-15 in clusters 4-7, and a
// directory whose index lists its children from cluster 8.
const (
	dirLossDir     = 8  // the directory listed
	dirLossFirst   = 11 // a child
	dirLossSecond  = 12 // a child each case damages
	dirLossCluster = 8  // where the directory's INDX block lies
	dirLossSize    = 100
)

// dirLossDirRecord builds the directory: under the root, with seq 1, and an
// index that is root alone when indx is false, or a root pointing at one INDX
// block at dirLossCluster when it is true.
func dirLossDirRecord(t testing.TB, indx bool) []byte {
	t.Helper()
	attrs := [][]byte{testStandardInfoAttr(), testFileNameAttr(1, MFTEntryRoot, "dir", NamespaceWin32)}
	if !indx {
		root := testIndexRoot(AttrTypeFileName, CollationFileName, 4096, false, testIndexEnd(noSubNode))
		return testRawMFTRecord(t, 1, MFTFlagInUse|MFTFlagDirectory, 0,
			append(attrs, buildNamedResidentAttr(AttrTypeIndexRoot, 2, "$I30", root))...)
	}
	root := testIndexRoot(AttrTypeFileName, CollationFileName, 4096, true, testIndexEnd(0))
	return testRawMFTRecord(t, 1, MFTFlagInUse|MFTFlagDirectory, 0, append(attrs,
		buildNamedResidentAttr(AttrTypeIndexRoot, 2, "$I30", root),
		buildIndexAllocationAttr(t, 3, dirLossCluster, 1, 4096))...)
}

// dirLossChild builds a live file in the directory carrying size bytes of
// resident data.
func dirLossChild(t testing.TB, name string, size int) []byte {
	t.Helper()
	return testRawMFTRecord(t, 1, MFTFlagInUse, 0, testStandardInfoAttr(),
		testFileNameAttr(1, dirLossDir, name, NamespaceWin32),
		buildResidentAttr(AttrTypeData, 2, make([]byte, size)))
}

// markBAAD stamps a record with the signature NTFS writes over one whose
// multi-sector write failed.
func markBAAD(record []byte) []byte {
	WriteUint32LE(record, 0, MFTMagicBAAD)
	return record
}

// openDirLossVolume opens an image of records, the $MFT $BITMAP marking live in
// use (no bitmap when live is nil), and indx written at dirLossCluster.
func openDirLossVolume(t testing.TB, records map[uint64][]byte, live []uint64, indx []byte) *Volume {
	t.Helper()
	var mftAttrs [][]byte
	if live != nil {
		mftAttrs = append(mftAttrs, mftBitmapAttr(3, live...))
	}
	image := buildTestNTFSImageGeometryMFT(t, defaultTestGeometry, records, mftAttrs...)
	copy(image[dirLossCluster*4096:], indx)
	return openTestVolume(t, image, Options{})
}

// readDirLoss lists the directory, returning the names in order and the error.
func readDirLoss(t *testing.T, vol *Volume) (map[string]uint64, error) {
	t.Helper()
	dir, err := vol.Open(dirLossDir)
	if err != nil {
		t.Fatalf("Open(%d): %v", dirLossDir, err)
	}
	entries, err := dir.ReadDir()
	sizes := make(map[string]uint64, len(entries))
	for _, e := range entries {
		sizes[e.Name] = e.Size
	}
	return sizes, err
}

// requirePartialFor fails t unless err is a *PartialDirError recovering
// recovered entries, caused by record entryNum failing with match.
func requirePartialFor(t *testing.T, err error, recovered int, entryNum uint64, match error) {
	t.Helper()
	var partial *PartialDirError
	if !errors.As(err, &partial) {
		t.Fatalf("ReadDir = %v, want a *PartialDirError", err)
	}
	if partial.EntryNum != dirLossDir || partial.Recovered != recovered || partial.Skipped != 0 {
		t.Fatalf("PartialDirError = %+v, want directory %d, %d recovered, no index records skipped", partial, dirLossDir, recovered)
	}
	var me *MFTError
	if !errors.As(err, &me) || me.Entry != entryNum || !errors.Is(err, match) {
		t.Fatalf("ReadDir = %v, want it to name record %d and match %v", err, entryNum, match)
	}
}

func TestMFTParentFallbackReportsLostRecords(t *testing.T) {
	unparsableName := func() []byte {
		// The $FILE_NAME ends inside the 66 fixed bytes every one starts with.
		value := buildFileNameAttrValue(dirLossDir, 1, "lost.txt", NamespaceWin32, 0, 0, FileAttrArchive)
		return testRawMFTRecord(t, 1, MFTFlagInUse, 0, testStandardInfoAttr(),
			buildResidentAttr(AttrTypeFileName, 1, value[:40]))
	}
	records := func(second []byte) map[uint64][]byte {
		return map[uint64][]byte{
			dirLossDir:    dirLossDirRecord(t, false),
			dirLossFirst:  dirLossChild(t, "orphan.txt", dirLossSize),
			dirLossSecond: second,
		}
	}
	allLive := []uint64{MFTEntryMFT, dirLossDir, dirLossFirst, dirLossSecond}
	firstLive := []uint64{MFTEntryMFT, dirLossDir, dirLossFirst}

	tests := []struct {
		name    string
		second  []byte
		live    []uint64
		want    []string // names listed
		lost    bool     // the listing must say the second record was lost
		match   error
		bitmapX bool // the listing must say the $MFT $BITMAP is unusable
	}{
		{"healthy", dirLossChild(t, "second.txt", 0), allLive, []string{"orphan.txt", "second.txt"}, false, nil, false},
		{"live record BAAD", markBAAD(dirLossChild(t, "lost.txt", 0)), allLive, []string{"orphan.txt"}, true, ErrMFTEntryBAAD, false},
		{"live record's name unparsable", unparsableName(), allLive, []string{"orphan.txt"}, true, ErrInvalidAttribute, false},
		{"free record BAAD", markBAAD(dirLossChild(t, "free.txt", 0)), firstLive, []string{"orphan.txt"}, false, nil, false},
		// The fallback reads names only, so a lost $STANDARD_INFORMATION, which
		// a walk handing records to a caller reports (NTFS-W16), hides nothing.
		{"live record's $STANDARD_INFORMATION lost", testRawMFTRecord(t, 1, MFTFlagInUse, 0,
			testFileNameAttr(1, dirLossDir, "second.txt", NamespaceWin32)), allLive, []string{"orphan.txt", "second.txt"}, false, nil, false},
		{"no $MFT $BITMAP", markBAAD(dirLossChild(t, "lost.txt", 0)), nil, []string{"orphan.txt"}, false, nil, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			vol := openDirLossVolume(t, records(tt.second), tt.live, nil)
			vol.SetMFTParentFallback(true)

			sizes, err := readDirLoss(t, vol)
			names := slices.Sorted(func(yield func(string) bool) {
				for n := range sizes {
					if !yield(n) {
						return
					}
				}
			})
			if !slices.Equal(names, tt.want) {
				t.Fatalf("ReadDir listed %v (err %v), want %v", names, err, tt.want)
			}
			switch {
			case tt.lost:
				requirePartialFor(t, err, len(tt.want), dirLossSecond, tt.match)
			case tt.bitmapX:
				var partial *PartialDirError
				if !errors.As(err, &partial) || !errors.Is(err, ErrInvalidMFTBitmap) {
					t.Fatalf("ReadDir = %v, want a *PartialDirError matching ErrInvalidMFTBitmap", err)
				}
			case err != nil:
				t.Fatalf("ReadDir = %v, want nil", err)
			}
		})
	}
}

func TestReadDirReportsSizesItCouldNotResolve(t *testing.T) {
	// Both children are listed with size 0 in the index, as Windows leaves it
	// for some files, so ReadDir reads each one's own record for the real size.
	indx := buildIndexAllocationRecord(t, 4096, 0,
		buildIndexEntry(dirLossFirst, 1, buildFileNameAttrValue(dirLossDir, 1, "a.txt", NamespaceWin32, 0, 0, FileAttrArchive)),
		buildIndexEntry(dirLossSecond, 1, buildFileNameAttrValue(dirLossDir, 1, "b.txt", NamespaceWin32, 0, 0, FileAttrArchive)),
	)
	records := func(second []byte) map[uint64][]byte {
		return map[uint64][]byte{
			dirLossDir:    dirLossDirRecord(t, true),
			dirLossFirst:  dirLossChild(t, "a.txt", dirLossSize),
			dirLossSecond: second,
		}
	}

	t.Run("readable", func(t *testing.T) {
		vol := openDirLossVolume(t, records(dirLossChild(t, "b.txt", 0)), nil, indx)
		sizes, err := readDirLoss(t, vol)
		if err != nil || sizes["a.txt"] != dirLossSize || sizes["b.txt"] != 0 || len(sizes) != 2 {
			t.Fatalf("ReadDir = %v, %v; want a.txt %d bytes, b.txt empty, nil", sizes, err, dirLossSize)
		}
	})

	// A blank record is what a record never written looks like, and also one
	// a fault zeroed: the $MFT $BITMAP tells them apart, and without it the
	// record is presumed never written.
	withoutSecond := func() map[uint64][]byte {
		r := records(nil)
		delete(r, dirLossSecond)
		// A free record past it keeps the blank one inside the $MFT.
		r[dirLossSecond+3] = testRawMFTRecord(t, 1, 0, 0, testStandardInfoAttr())
		return r
	}
	t.Run("blank record the bitmap marks in use", func(t *testing.T) {
		vol := openDirLossVolume(t, withoutSecond(), []uint64{MFTEntryMFT, dirLossDir, dirLossFirst, dirLossSecond}, indx)
		_, err := readDirLoss(t, vol)
		requirePartialFor(t, err, 2, dirLossSecond, ErrMFTEntryBlank)
	})
	t.Run("blank record the bitmap marks free", func(t *testing.T) {
		vol := openDirLossVolume(t, withoutSecond(), []uint64{MFTEntryMFT, dirLossDir, dirLossFirst}, indx)
		if sizes, err := readDirLoss(t, vol); err != nil || len(sizes) != 2 {
			t.Fatalf("ReadDir = %v, %v; want both entries and nil", sizes, err)
		}
	})
	t.Run("blank record and no bitmap", func(t *testing.T) {
		vol := openDirLossVolume(t, withoutSecond(), nil, indx)
		if sizes, err := readDirLoss(t, vol); err != nil || len(sizes) != 2 {
			t.Fatalf("ReadDir = %v, %v; want both entries and nil", sizes, err)
		}
	})

	t.Run("record unreadable", func(t *testing.T) {
		vol := openDirLossVolume(t, records(markBAAD(dirLossChild(t, "b.txt", dirLossSize))), nil, indx)
		sizes, err := readDirLoss(t, vol)
		if sizes["a.txt"] != dirLossSize || len(sizes) != 2 {
			t.Fatalf("ReadDir listed %v, want both entries and a.txt at %d bytes", sizes, dirLossSize)
		}
		if err == nil {
			t.Fatalf("ReadDir = nil, with b.txt listed at %d bytes its record could not confirm", sizes["b.txt"])
		}
		requirePartialFor(t, err, 2, dirLossSecond, ErrMFTEntryBAAD)
	})

	// The record reads, but holds no unnamed $DATA to give the size, though
	// its own $FILE_NAME says the file has some; up to v0.3.6 the listing kept
	// the index's 0 and said nothing (NTFS-W24).
	t.Run("record without its $DATA stream", func(t *testing.T) {
		second := testRawMFTRecord(t, 1, MFTFlagInUse, 0, testStandardInfoAttr(),
			buildResidentAttr(AttrTypeFileName, 1, buildFileNameAttrValue(
				dirLossDir, 1, "b.txt", NamespaceWin32, dirLossSize, dirLossSize, FileAttrArchive)))
		vol := openDirLossVolume(t, records(second), nil, indx)
		_, err := readDirLoss(t, vol)
		requirePartialFor(t, err, 2, dirLossSecond, ErrDataStreamLost)
	})
}
