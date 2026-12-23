package libntfs

import (
	"context"
	"errors"
	"strconv"
	"testing"
)

const (
	openNameless      = 12 + iota // no $FILE_NAME, as Windows leaves records 12 to 15
	openEmptyName                 // a $FILE_NAME naming nothing
	openDamagedName               // a $FILE_NAME that does not parse
	openHalfDamaged               // one that does not parse beside one that does
	openLostNames                 // its $FILE_NAME was in an extension record now lost
	openNamelessExt               // an extension record with no $FILE_NAME
	openDamagedExt                // one whose $FILE_NAME does not parse
	openNamedExt                  // one with a $FILE_NAME
	openNamelessFree              // a deleted record with no $FILE_NAME
	openMissingExtNum = 60        // where openLostNames' extension record is not
)

// openNameImage holds one record for each way a record can have no usable name.
func openNameImage(t *testing.T) []byte {
	t.Helper()

	damaged := func(attrID uint16) []byte {
		value := buildFileNameAttrValue(MFTEntryRoot, 1, "damaged", NamespaceWin32, 0, 0, FileAttrArchive)
		return buildResidentAttr(AttrTypeFileName, attrID, value[:40])
	}
	data := buildResidentAttr(AttrTypeData, 5, []byte("content"))
	base := MakeFileReference(openNameless, 1)

	return buildTestNTFSImageAt(t, map[uint64][]byte{
		openNameless: testRawMFTRecord(t, 1, MFTFlagInUse, 0, testStandardInfoAttr(),
			buildResidentAttr(AttrTypeData, 5, nil)),
		openEmptyName: testRawMFTRecord(t, 1, MFTFlagInUse, 0, testStandardInfoAttr(),
			testFileNameAttr(1, MFTEntryRoot, "", NamespaceWin32), data),
		openDamagedName: testRawMFTRecord(t, 1, MFTFlagInUse, 0, testStandardInfoAttr(), damaged(1), data),
		openHalfDamaged: testRawMFTRecord(t, 1, MFTFlagInUse, 0, testStandardInfoAttr(),
			damaged(1), testFileNameAttr(2, MFTEntryRoot, "SHORT~1", NamespaceDOS), data),
		openLostNames: testRawMFTRecord(t, 1, MFTFlagInUse, 0, testStandardInfoAttr(),
			buildResidentAttr(AttrTypeAttributeList, 1,
				testAttrListEntry(AttrTypeFileName, "", 0, MakeFileReference(openMissingExtNum, 1), 1)),
			data),
		openNamelessExt:  testRawMFTRecord(t, 1, MFTFlagInUse, base, data),
		openDamagedExt:   testRawMFTRecord(t, 1, MFTFlagInUse, base, damaged(1), data),
		openNamedExt:     testRawMFTRecord(t, 1, MFTFlagInUse, base, testFileNameAttr(1, MFTEntryRoot, "named", NamespaceWin32), data),
		openNamelessFree: testRawMFTRecord(t, 1, 0, 0, testStandardInfoAttr(), data),
	})
}

// TestOpenRecordWithoutUsableName checks that a live base record opens under
// its record number when nothing names it, as WalkFiles delivers it, and that
// GetFileName still says the name is a stand-in.
func TestOpenRecordWithoutUsableName(t *testing.T) {
	vol, err := Open(&mockReaderAt{data: openNameImage(t)})
	if err != nil {
		t.Fatal(err)
	}
	defer vol.Close()

	walked := map[uint64]string{}
	err = vol.WalkFiles(context.Background(), WalkConfig{}, func(path string, _ uint64, _ uint16, e *MFTEntry) error {
		walked[uint64(e.RecordNumber)] = path
		return nil
	})
	if err != nil {
		t.Fatalf("WalkFiles: %v", err)
	}

	for _, tc := range []struct {
		name        string
		record      uint64
		content     string
		getNameFail bool
	}{
		{"no $FILE_NAME", openNameless, "", true},
		{"empty name", openEmptyName, "content", false},
		{"damaged $FILE_NAME", openDamagedName, "content", true},
		{"names lost with the attribute list", openLostNames, "content", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, err := vol.Open(tc.record)
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			want := strconv.FormatUint(tc.record, 10)
			if f.Name() != want {
				t.Errorf("Name = %q, want %q", f.Name(), want)
			}
			if got := walked[tc.record]; got != OrphanDir+"/"+want {
				t.Errorf("WalkFiles path = %q, want one ending in the name", got)
			}
			if _, err := f.GetFileName(); tc.getNameFail != errors.Is(err, ErrAttributeNotFound) {
				t.Errorf("GetFileName error = %v, want ErrAttributeNotFound: %v", err, tc.getNameFail)
			}
			got, err := f.ReadAll()
			if err != nil || string(got) != tc.content {
				t.Errorf("ReadAll = %q, %v; want %q", got, err, tc.content)
			}
		})
	}
}

// TestOpenStillRefusesNonFiles covers what the missing name used to refuse by
// accident, and the deleted record it never reached.
func TestOpenStillRefusesNonFiles(t *testing.T) {
	image := openNameImage(t)
	for _, strict := range []bool{false, true} {
		vol, err := OpenWithOptions(&mockReaderAt{data: image}, Options{Strict: strict})
		if err != nil {
			t.Fatalf("strict %v: %v", strict, err)
		}
		defer vol.Close()

		for _, record := range []uint64{openNamelessExt, openDamagedExt} {
			if _, err := vol.Open(record); !errors.Is(err, ErrExtensionRecord) {
				t.Errorf("strict %v: Open(%d) = %v, want ErrExtensionRecord", strict, record, err)
			}
		}
		if _, err := vol.Open(openNamelessFree); err == nil || errors.Is(err, ErrExtensionRecord) {
			t.Errorf("strict %v: Open of a deleted record = %v, want it refused as not in use", strict, err)
		}
		// A named one opens as it always has.
		if f, err := vol.Open(openNamedExt); err != nil || f.Name() != "named" {
			t.Errorf("strict %v: Open of a named extension record: %v", strict, err)
		}
	}
}

// TestOpenStrictRefusesDamagedName checks that only a name that is there and
// damaged is a strict failure: a record with none is what Windows writes.
func TestOpenStrictRefusesDamagedName(t *testing.T) {
	vol, err := OpenWithOptions(&mockReaderAt{data: openNameImage(t)}, Options{Strict: true})
	if err != nil {
		t.Fatal(err)
	}
	defer vol.Close()

	_, err = vol.Open(openDamagedName)
	var strictErr *StrictError
	if !errors.As(err, &strictErr) || strictErr.Check != "file-name" || strictErr.Record != openDamagedName {
		t.Fatalf("Open = %v, want a *StrictError with check file-name on record %d", err, openDamagedName)
	}
	for _, record := range []uint64{openNameless, openEmptyName, openHalfDamaged} {
		if _, err := vol.Open(record); err != nil {
			t.Errorf("Open(%d) = %v, want it to open", record, err)
		}
	}
}

// TestCorpusOpensEveryLiveRecord checks on a real volume that no live file
// WalkFiles delivers is refused by Open.
func TestCorpusOpensEveryLiveRecord(t *testing.T) {
	vol := openCorpus(t)

	opened, failed := 0, 0
	var nameless []uint64
	err := vol.WalkFiles(context.Background(), WalkConfig{Workers: WorkersAuto}, func(path string, _ uint64, _ uint16, e *MFTEntry) error {
		record := uint64(e.RecordNumber)
		if !e.IsInUse() {
			return nil
		}
		f, err := vol.Open(record)
		if e.BaseRecordRef != 0 {
			if _, nameErr := e.GetFileName(); nameErr != nil && !errors.Is(err, ErrExtensionRecord) {
				t.Errorf("Open of nameless extension record %d = %v, want ErrExtensionRecord", record, err)
			}
			return nil
		}
		if err != nil {
			if failed++; failed <= 10 {
				t.Errorf("%s: Open(%d): %v", path, record, err)
			}
			return nil
		}
		opened++
		if f.Name() == strconv.FormatUint(record, 10) && path == orphanPath(record) {
			nameless = append(nameless, record)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("WalkFiles: %v", err)
	}
	t.Logf("opened %d live records, %d refused, nameless: %v", opened, failed, nameless)
}
