package libntfs

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"
)

// The $MFT describes itself. On a large or aged volume its $DATA run list
// outgrows record 0 and continues in extension records, which only the $MFT
// itself can locate. Up to v0.3.6 Open resolved $MFT's $ATTRIBUTE_LIST before it
// knew any runs at all, so every extension read failed, the failure was thrown
// away, and the volume opened with the first extent only: records past it were
// invisible to every walk and to GetMFTEntry, and MFTDataRunsError said nothing
// (NTFS-W1). Nothing compared the run list with the size the $MFT declares
// either, so a run list cut short for any reason went unreported (NTFS-W3).

// The fixtures below use the default geometry: 4 KiB clusters holding four
// 1 KiB records each. The split $MFT has two one-cluster extents, records 0-3
// at cluster 4 and records 4-7 at cluster 8.
const (
	mftFirstExtent  = 4
	mftSecondExtent = 8
	mftFarFile      = 6 // a user file in the second extent
)

// splitMFTRuns is the physical layout of the split $MFT.
func splitMFTRuns() []DataRun {
	return []DataRun{
		{StartCluster: mftFirstExtent, LengthClusters: 1},
		{StartCluster: mftSecondExtent, LengthClusters: 1},
	}
}

// buildMFTDataExtent builds one extent of an unnamed non-resident $DATA: the
// VCN range it covers, its own runs, and the sizes. NTFS stores the sizes in the
// extent starting at VCN 0 only, and zero in every later one.
func buildMFTDataExtent(t testing.TB, attrID uint16, startVCN, lastVCN uint64, runs []DataRun, allocated, real uint64) []byte {
	t.Helper()
	return buildNonResidentExtent(t, AttrTypeData, attrID, startVCN, lastVCN, runs, allocated, real)
}

// buildNonResidentExtent builds one extent of an unnamed non-resident attribute
// of attrType.
func buildNonResidentExtent(t testing.TB, attrType uint32, attrID uint16, startVCN, lastVCN uint64, runs []DataRun, allocated, real uint64) []byte {
	t.Helper()

	runlist := EncodeRunlist(runs)
	const dataRunOffset = NonResidentAttributeHeaderSize
	length := AlignUp(dataRunOffset+len(runlist), 8)
	attr := make([]byte, length)

	WriteUint32LE(attr, 0, attrType)
	WriteUint32LE(attr, 4, uint32(length))
	attr[8] = 1 // Non-resident
	WriteUint16LE(attr, 10, NonResidentAttributeHeaderSize)
	WriteUint16LE(attr, 14, attrID)
	WriteUint64LE(attr, 16, startVCN)
	WriteUint64LE(attr, 24, lastVCN)
	WriteUint16LE(attr, 32, dataRunOffset)
	WriteUint64LE(attr, 40, allocated)
	WriteUint64LE(attr, 48, real)
	WriteUint64LE(attr, 56, real)
	copy(attr[dataRunOffset:], runlist)

	return attr
}

// mftBitmapAttr builds the $MFT's resident $BITMAP marking entries in use. NTFS
// allocates the bitmap in whole eight-byte units.
func mftBitmapAttr(attrID uint16, entries ...uint64) []byte {
	var highest uint64
	for _, e := range entries {
		highest = max(highest, e)
	}
	bits := make([]byte, AlignUp(int(highest/8)+1, 8))
	for _, e := range entries {
		bits[e/8] |= 1 << (e % 8)
	}
	return buildResidentAttr(AttrTypeBitmap, attrID, bits)
}

// testStandardInfoAttr builds a $STANDARD_INFORMATION with a fixed stamp.
func testStandardInfoAttr() []byte {
	return buildResidentAttr(AttrTypeStandardInfo, 0, testStandardInfoValue())
}

// testStandardInfoValue is testStandardInfoAttr's value.
func testStandardInfoValue() []byte {
	stamp := time.Date(2024, 5, 6, 7, 8, 9, 0, time.UTC)
	return buildStandardInfoAttrValue(stamp, stamp, stamp, stamp, FileAttrArchive, 0)
}

// splitMFTRecord builds record 0 of a $MFT whose second $DATA extent sits in
// extension record ext, as Windows lays out a $MFT that has grown in pieces.
func splitMFTRecord(t testing.TB, ext uint64, inUse ...uint64) []byte {
	t.Helper()

	const clusterSize = 4096
	allocated := uint64(len(splitMFTRuns())) * clusterSize
	list := slices.Concat(
		testAttrListEntry(AttrTypeStandardInfo, "", 0, MakeFileReference(MFTEntryMFT, 1), 0),
		testAttrListEntry(AttrTypeFileName, "", 0, MakeFileReference(MFTEntryMFT, 1), 1),
		testAttrListEntry(AttrTypeData, "", 0, MakeFileReference(MFTEntryMFT, 1), 2),
		testAttrListEntry(AttrTypeData, "", 1, MakeFileReference(ext, 1), 0),
		testAttrListEntry(AttrTypeBitmap, "", 0, MakeFileReference(MFTEntryMFT, 1), 3),
	)
	return testRawMFTRecord(t, 1, MFTFlagInUse, 0,
		testStandardInfoAttr(),
		buildResidentAttr(AttrTypeAttributeList, 4, list),
		testFileNameAttr(1, MFTEntryRoot, "$MFT", NamespaceWin32),
		buildMFTDataExtent(t, 2, 0, 0, splitMFTRuns()[:1], allocated, allocated),
		mftBitmapAttr(3, inUse...),
	)
}

// splitMFTExtension builds the extension record holding the $MFT's second
// $DATA extent.
func splitMFTExtension(t testing.TB) []byte {
	t.Helper()
	return splitMFTExtensionOf(t, MakeFileReference(MFTEntryMFT, 1))
}

// splitMFTExtensionOf is splitMFTExtension naming baseRef as its base record.
func splitMFTExtensionOf(t testing.TB, baseRef uint64) []byte {
	t.Helper()
	return testRawMFTRecord(t, 1, MFTFlagInUse, baseRef,
		buildMFTDataExtent(t, 0, 1, 1, splitMFTRuns()[1:], 0, 0))
}

// testRootRecord builds the root directory's record.
func testRootRecord(t testing.TB) []byte {
	t.Helper()
	return buildTestMFTRecord(t, testRecordOpts{
		sequenceNum: MFTEntryRoot,
		flags:       MFTFlagInUse | MFTFlagDirectory,
		name:        ".",
		namespace:   NamespaceWin32,
	})
}

// testFileRecord builds an in-use file record directly under the root.
func testFileRecord(t testing.TB, name string) []byte {
	t.Helper()
	return buildTestMFTRecord(t, testRecordOpts{sequenceNum: 1, flags: MFTFlagInUse, name: name, namespace: NamespaceWin32})
}

// buildLaidOutMFTImage places record 0 and records in an image of the default
// geometry, at the offsets layout gives them. layout is where the $MFT really
// sits on the disk, which a damaged record 0 need not describe.
func buildLaidOutMFTImage(t testing.TB, layout []DataRun, mftRecord []byte, records map[uint64][]byte) []byte {
	t.Helper()

	g := defaultTestGeometry
	image := make([]byte, g.totalClusters*g.clusterSize)
	copy(image, buildTestBootSector(uint16(g.bytesPerSector), g.sectorsPerCluster,
		uint64(g.totalClusters*g.clusterSize/g.bytesPerSector), uint64(layout[0].StartCluster)))

	place := func(entryNum uint64, record []byte) {
		offset := int(entryNum) * DefaultMFTRecordSize
		for _, run := range layout {
			runBytes := int(run.LengthClusters) * g.clusterSize
			if offset < runBytes {
				if run.IsSparse {
					t.Fatalf("record %d lies in a sparse run of the test $MFT, which has no disk to hold it", entryNum)
				}
				copy(image[int(run.StartCluster)*g.clusterSize+offset:], record)
				return
			}
			offset -= runBytes
		}
		t.Fatalf("record %d lies past the test $MFT layout", entryNum)
	}

	place(MFTEntryMFT, mftRecord)
	for entryNum, record := range records {
		place(entryNum, record)
	}
	return image
}

// buildSplitMFTImage is a healthy volume whose $MFT continues in extension
// record 2, inside the first extent where Windows keeps such records.
func buildSplitMFTImage(t testing.TB) []byte {
	t.Helper()
	const ext = 2
	return buildLaidOutMFTImage(t, splitMFTRuns(),
		splitMFTRecord(t, ext, MFTEntryMFT, ext, MFTEntryRoot, mftFarFile),
		map[uint64][]byte{
			ext:          splitMFTExtension(t),
			MFTEntryRoot: testRootRecord(t),
			mftFarFile:   testFileRecord(t, "far.txt"),
		})
}

// TestSplitMFTRecordsPastFirstExtentAreVisible covers NTFS-W1 on a healthy
// volume: every record of a $MFT split across two extents is reachable.
func TestSplitMFTRecordsPastFirstExtentAreVisible(t *testing.T) {
	for _, strict := range []bool{false, true} {
		vol, err := OpenWithOptions(&mockReaderAt{data: buildSplitMFTImage(t)}, Options{Strict: strict})
		if err != nil {
			t.Fatalf("Open (strict %v): %v", strict, err)
		}
		defer vol.Close()

		if err := vol.MFTDataRunsError(); err != nil {
			t.Errorf("MFTDataRunsError = %v on a healthy split $MFT, want nil", err)
		}

		count, err := vol.MFTEntryCount()
		if err != nil {
			t.Fatalf("MFTEntryCount: %v", err)
		}
		if count != 8 {
			t.Errorf("MFTEntryCount = %d, want 8: both extents hold four records each", count)
		}

		entry, err := vol.GetMFTEntry(mftFarFile)
		if err != nil {
			t.Fatalf("GetMFTEntry(%d), in the second extent: %v", mftFarFile, err)
		}
		if fn, err := entry.GetFileName(); err != nil || fn.Name != "far.txt" {
			t.Errorf("record %d is named %v (%v), want far.txt", mftFarFile, fn, err)
		}

		var walked []uint64
		err = vol.WalkMFT(context.Background(), WalkConfig{}, func(entryNum uint64, _ *MFTEntry) error {
			walked = append(walked, entryNum)
			return nil
		})
		if err != nil {
			t.Fatalf("WalkMFT: %v", err)
		}
		if want := []uint64{MFTEntryMFT, 2, MFTEntryRoot, mftFarFile}; !slices.Equal(walked, want) {
			t.Errorf("WalkMFT delivered %v, want %v", walked, want)
		}
	}
}

// requireCoverageError checks that err reports the $MFT runs mapping records
// [addressable, declared) of a declared allocation.
func requireCoverageError(t *testing.T, err error, addressable, declared uint64) {
	t.Helper()

	if !errors.Is(err, ErrInvalidMFTRuns) {
		t.Fatalf("error = %v, want one matching ErrInvalidMFTRuns", err)
	}
	var cov *MFTRunCoverageError
	if !errors.As(err, &cov) {
		t.Fatalf("error = %v (%T), want an *MFTRunCoverageError", err, err)
	}
	if cov.Addressable != addressable || cov.Declared != declared {
		t.Fatalf("coverage = records [%d, %d), want [%d, %d)", cov.Addressable, cov.Declared, addressable, declared)
	}
}

// requireStrictRefusal checks that strict mode refuses image at open with check.
func requireStrictRefusal(t *testing.T, image []byte, check string) {
	t.Helper()

	vol, err := OpenWithOptions(&mockReaderAt{data: image}, Options{Strict: true})
	if err == nil {
		vol.Close()
		t.Fatalf("strict mode opened the volume, want a %s refusal", check)
	}
	var se *StrictError
	if !errors.As(err, &se) || se.Check != check || se.Record != MFTEntryMFT {
		t.Fatalf("strict open = %v, want a *StrictError with check %s on record 0", err, check)
	}
}

// TestSplitMFTUnreachableExtensionIsReported is NTFS-W1 where the bootstrap
// cannot succeed: the extension record holding the second extent sits inside
// that extent, so nothing can read it. The volume opens, but the records past
// the first extent are reported rather than silently missing.
func TestSplitMFTUnreachableExtensionIsReported(t *testing.T) {
	const ext = 4 // the first record of the second extent
	image := buildLaidOutMFTImage(t, splitMFTRuns(),
		splitMFTRecord(t, ext, MFTEntryMFT, ext, MFTEntryRoot, mftFarFile),
		map[uint64][]byte{
			ext:          splitMFTExtension(t),
			MFTEntryRoot: testRootRecord(t),
			mftFarFile:   testFileRecord(t, "far.txt"),
		})

	vol, err := Open(&mockReaderAt{data: image})
	if err != nil {
		t.Fatalf("tolerant Open refused the volume: %v", err)
	}
	defer vol.Close()

	requireCoverageError(t, vol.MFTDataRunsError(), 4, 8)
	// The shortfall names its cause: the extension record could not be read.
	if err := vol.MFTDataRunsError(); !errors.Is(err, ErrIncompleteAttributeList) || !errors.Is(err, ErrMFTEntryUnaddressable) {
		t.Errorf("MFTDataRunsError = %v, want it to carry the unreadable extension record", err)
	}
	if _, err := vol.GetMFTEntry(mftFarFile); !errors.Is(err, ErrMFTEntryUnaddressable) {
		t.Errorf("GetMFTEntry(%d) = %v, want ErrMFTEntryUnaddressable", mftFarFile, err)
	}

	requireStrictRefusal(t, image, "mft-coverage")
}

// TestSplitMFTForeignExtensionIsReported covers NTFS-W15 at the $MFT itself:
// record 0's $ATTRIBUTE_LIST places the second $DATA extent in a record whose
// header names another file as its base. Up to v0.3.6 its runs were merged all
// the same, so every record past the first extent was read from wherever
// another file's runs pointed, and nothing was reported.
func TestSplitMFTForeignExtensionIsReported(t *testing.T) {
	const ext = 2
	image := buildLaidOutMFTImage(t, splitMFTRuns(),
		splitMFTRecord(t, ext, MFTEntryMFT, ext, MFTEntryRoot, mftFarFile),
		map[uint64][]byte{
			ext:          splitMFTExtensionOf(t, MakeFileReference(MFTEntryRoot, MFTEntryRoot)),
			MFTEntryRoot: testRootRecord(t),
			mftFarFile:   testFileRecord(t, "far.txt"),
		})

	vol, err := Open(&mockReaderAt{data: image})
	if err != nil {
		t.Fatalf("tolerant Open refused the volume: %v", err)
	}
	defer vol.Close()

	requireCoverageError(t, vol.MFTDataRunsError(), 4, 8)
	if err := vol.MFTDataRunsError(); !errors.Is(err, ErrForeignExtensionRecord) {
		t.Errorf("MFTDataRunsError = %v, want it to say the extension record is another file's", err)
	}
	requireStrictRefusal(t, image, "mft-coverage")
}

// TestShortMFTRunListIsReported covers NTFS-W3: a $MFT whose single $DATA
// declares two clusters but whose run list maps one. Records 4 to 7 sit on the
// disk where the second cluster should be, and no read can reach them.
func TestShortMFTRunListIsReported(t *testing.T) {
	const clusterSize = 4096
	layout := []DataRun{{StartCluster: mftFirstExtent, LengthClusters: 2}}
	short := []DataRun{{StartCluster: mftFirstExtent, LengthClusters: 1}}
	mftRecord := testRawMFTRecord(t, 1, MFTFlagInUse, 0,
		testStandardInfoAttr(),
		testFileNameAttr(1, MFTEntryRoot, "$MFT", NamespaceWin32),
		buildMFTDataExtent(t, 2, 0, 1, short, 2*clusterSize, 2*clusterSize),
		mftBitmapAttr(3, MFTEntryMFT, MFTEntryRoot, mftFarFile),
	)
	image := buildLaidOutMFTImage(t, layout, mftRecord, map[uint64][]byte{
		MFTEntryRoot: testRootRecord(t),
		mftFarFile:   testFileRecord(t, "far.txt"),
	})

	vol, err := Open(&mockReaderAt{data: image})
	if err != nil {
		t.Fatalf("tolerant Open refused the volume: %v", err)
	}
	defer vol.Close()

	requireCoverageError(t, vol.MFTDataRunsError(), 4, 8)
	requireStrictRefusal(t, image, "mft-coverage")
}
