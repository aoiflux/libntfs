package libntfs

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"
)

// An entry is cached with its AttributeListError, and up to v0.5.0 that error
// joined one failure for every list entry that could not be merged. Records
// sharing the clusters of one forged list each held over a megabyte.

// listTestCluster is where openListVolume keeps the $ATTRIBUTE_LIST, clear of
// the $MFT, and listTestClusters how long a run maps it: 256 KiB, the longest
// list NTFS allows.
const (
	listTestCluster  = 40
	listTestClusters = 64
	listTestLimit    = 256 << 10
)

// listTestGeometry leaves room for the $MFT ahead of the list.
func listTestGeometry() testGeometry {
	g := defaultTestGeometry
	g.totalClusters = listTestCluster + listTestClusters + 4
	return g
}

// openListVolume opens an image whose hard-linked file keeps list in a
// non-resident $ATTRIBUTE_LIST declaring size bytes. records are placed beside
// it, and the byte ranges in bad fail to read.
func openListVolume(t testing.TB, list []byte, size uint64, records map[uint64][]byte, bad ...[2]int64) *Volume {
	t.Helper()
	g := listTestGeometry()
	all := map[uint64][]byte{hardLinkExt: hardLinkedExt(t)}
	for n, record := range records {
		all[n] = record
	}
	all[hardLinkBase] = hardLinkedBase(t, buildNonResidentExtent(t, AttrTypeAttributeList, 2, 0, listTestClusters-1,
		[]DataRun{{StartCluster: listTestCluster, LengthClusters: listTestClusters}}, listTestLimit, size))
	image := buildTestNTFSImageGeometry(t, g, all)
	copy(image[listTestCluster*g.clusterSize:], list)

	v, err := Open(&faultyReaderAt{data: image, bad: bad})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { v.Close() })
	return v
}

// listErrorOf returns the hard-linked file's entry and AttributeListError.
func listErrorOf(t testing.TB, v *Volume) (*MFTEntry, error) {
	t.Helper()
	entry, err := v.GetMFTEntry(hardLinkBase)
	if err != nil {
		t.Fatalf("GetMFTEntry(%d): %v", hardLinkBase, err)
	}
	return entry, entry.AttributeListError()
}

// joinedFailures returns the errors an AttributeListError joins.
func joinedFailures(t testing.TB, err error) []error {
	t.Helper()
	type multi interface{ Unwrap() []error }
	var me *MFTError
	if errors.As(err, &me) {
		if outer, ok := me.Err.(multi); ok && len(outer.Unwrap()) == 2 {
			if joined, ok := outer.Unwrap()[1].(multi); ok {
				return joined.Unwrap()
			}
		}
	}
	t.Fatalf("AttributeListError = %v, want an *MFTError joining each failure", err)
	return nil
}

// strayListEntry names record 0, which can hold no other file's attribute.
func strayListEntry() []byte {
	return testAttrListEntry(AttrTypeData, "", 0, MakeFileReference(MFTEntryMFT, 1), 3)
}

// TestAttributeListFailuresAreBounded: the first failures are described and the
// rest counted.
func TestAttributeListFailuresAreBounded(t *testing.T) {
	missing := testAttrListEntry(AttrTypeData, "gone", 0, MakeFileReference(hardLinkExt, 1), 9)
	for _, tt := range []struct {
		name    string
		entry   []byte
		entries int
		kept    int
		more    string // the text saying how many were left out; empty when none were
	}{
		{"record 0 named 50 times", strayListEntry(), 50, 8, "and 42 more"},
		{"attribute missing 50 times", missing, 50, 8, "and 42 more"},
		{"as many as are described", strayListEntry(), 8, 8, ""},
		{"one more than are described", strayListEntry(), 9, 8, "and 1 more"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			list := bytes.Repeat(tt.entry, tt.entries)
			_, err := listErrorOf(t, openListVolume(t, list, uint64(len(list)), nil))
			requireIncompleteAttributeList(t, err, hardLinkBase, nil)

			want := tt.kept
			if tt.more != "" {
				want++ // the count
			}
			if got := len(joinedFailures(t, err)); got != want {
				t.Errorf("%d errors joined, want %d", got, want)
			}
			if tt.more != "" && !strings.HasSuffix(err.Error(), "\n"+tt.more) {
				t.Errorf("error does not end in %q: %.300s", tt.more, err)
			}
			if tt.more == "" && strings.Contains(err.Error(), "more") {
				t.Errorf("error counts failures it left out, and there are none: %v", err)
			}
		})
	}
}

// listFailureCase is one way an extension record cannot be merged, and how a
// caller tests for it.
type listFailureCase struct {
	name   string
	number uint64 // the record the list names
	record []byte // nil when the $MFT does not reach it
	unread bool   // its bytes fail to read
	is     func(error) bool
}

func listFailureCases(t testing.TB) []listFailureCase {
	t.Helper()
	is := func(target error) func(error) bool {
		return func(err error) bool { return errors.Is(err, target) }
	}
	isIOError := func(err error) bool {
		var ioErr *IOError
		return errors.As(err, &ioErr)
	}
	withMagic := func(magic uint32) []byte {
		record := hardLinkedExt(t)
		WriteUint32LE(record, 0, magic)
		return record
	}
	shortAttr := testFileNameAttr(0, MFTEntryRoot, "two", NamespaceWin32)
	WriteUint32LE(shortAttr, 4, 8)
	badRuns := buildNonResidentExtent(t, AttrTypeData, 0, 0, 0, []DataRun{{StartCluster: 2, LengthClusters: 1}}, 4096, 4096)
	badRuns[NonResidentAttributeHeaderSize] = 0xF1 // a 15-byte cluster offset
	extension := func(attr []byte) []byte {
		return testRawMFTRecord(t, 1, MFTFlagInUse, MakeFileReference(hardLinkBase, 1), attr)
	}

	return []listFailureCase{
		{"foreign", 32, reusedHardLinkExt(t, 0), false, is(ErrForeignExtensionRecord)},
		{"unreadable", 33, hardLinkedExt(t), true, isIOError},
		{"unaddressable", 5000, nil, false, is(ErrMFTEntryUnaddressable)},
		{"blank", 34, make([]byte, DefaultMFTRecordSize), false, is(ErrMFTEntryBlank)},
		{"BAAD", 35, withMagic(MFTMagicBAAD), false, is(ErrMFTEntryBAAD)},
		{"bad signature", 36, withMagic(0x4B4E554A), false, is(ErrInvalidMFTEntry)},
		{"torn", 37, tornRecord(hardLinkedExt(t)), false, is(ErrUpdateSequence)},
		{"bad attribute", 38, extension(shortAttr), false, is(ErrInvalidAttribute)},
		{"bad run list", 39, extension(badRuns), false, is(ErrInvalidDataRun)},
	}
}

// listFailureVolume returns the records and unreadable ranges cases need.
func listFailureVolume(cases []listFailureCase) (records map[uint64][]byte, bad [][2]int64) {
	records = make(map[uint64][]byte)
	for _, c := range cases {
		if c.record == nil {
			continue
		}
		records[c.number] = c.record
		if c.unread {
			at := mftRecordOffset(listTestGeometry(), c.number)
			bad = append(bad, [2]int64{at, at + DefaultMFTRecordSize})
		}
	}
	return records, bad
}

// TestAttributeListKeepsEveryKindOfFailure: a caller can test for each kind of
// failure wherever it falls in the list.
func TestAttributeListKeepsEveryKindOfFailure(t *testing.T) {
	cases := listFailureCases(t)
	records, bad := listFailureVolume(cases)
	naming := func(c listFailureCase) []byte {
		return testAttrListEntry(AttrTypeFileName, "", 0, MakeFileReference(c.number, 1), 0)
	}
	full := bytes.Repeat(strayListEntry(), 8)

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			list := slices.Concat(full, naming(c), strayListEntry())
			_, err := listErrorOf(t, openListVolume(t, list, uint64(len(list)), records, bad...))
			requireIncompleteAttributeList(t, err, hardLinkBase, nil)
			if !c.is(err) {
				t.Errorf("the %s record after 8 other failures cannot be tested for: %v", c.name, err)
			}
			if !strings.HasSuffix(err.Error(), "\nand 1 more") {
				t.Errorf("only the last failure should be counted: %v", err)
			}
		})
	}

	t.Run("all at once", func(t *testing.T) {
		list := slices.Clone(full)
		for _, c := range cases {
			list = append(list, naming(c)...)
		}
		_, err := listErrorOf(t, openListVolume(t, list, uint64(len(list)), records, bad...))
		for _, c := range cases {
			if !c.is(err) {
				t.Errorf("the %s record cannot be tested for: %v", c.name, err)
			}
		}
	})
}

// TestAttributeListErrorSizeIsBounded fills the longest list with failures: the
// error's size must not follow from the list's.
func TestAttributeListErrorSizeIsBounded(t *testing.T) {
	const maxErrors, maxText = 18, 64 << 10
	for name, attrName := range map[string]string{
		"most entries":  "",
		"longest names": strings.Repeat("\uFFFF", 255), // each quoted as six bytes
	} {
		t.Run(name, func(t *testing.T) {
			entry := testAttrListEntry(AttrTypeData, attrName, 0, MakeFileReference(MFTEntryMFT, 1), 3)
			list := bytes.Repeat(entry, listTestLimit/len(entry))
			_, err := listErrorOf(t, openListVolume(t, list, uint64(len(list)), nil))
			if got := len(joinedFailures(t, err)); got > maxErrors {
				t.Errorf("%d errors joined, want at most %d", got, maxErrors)
			}
			if got := len(err.Error()); got > maxText {
				t.Errorf("error text is %d bytes, want at most %d", got, maxText)
			}
		})
	}
}

// TestAttributeListSizeLimit: NTFS allows a list of 256 KiB, and a longer one
// is refused without being read.
func TestAttributeListSizeLimit(t *testing.T) {
	names := hardLinkedList()
	list := append(bytes.Repeat(strayListEntry(), (listTestLimit-len(names))/len(strayListEntry())), names...)
	if len(list) != listTestLimit {
		t.Fatalf("the list is %d bytes, want %d", len(list), listTestLimit)
	}
	t.Run("at the limit", func(t *testing.T) {
		entry, _ := listErrorOf(t, openListVolume(t, list, listTestLimit, nil))
		if got, want := entryFileNames(t, entry), []string{"one", "two", "three"}; !slices.Equal(got, want) {
			t.Errorf("$FILE_NAMEs = %q, want %q", got, want)
		}
	})

	t.Run("one byte over", func(t *testing.T) {
		unread := [2]int64{listTestCluster * 4096, (listTestCluster + listTestClusters) * 4096}
		_, err := listErrorOf(t, openListVolume(t, list, listTestLimit+1, nil, unread))
		requireIncompleteAttributeList(t, err, hardLinkBase, ErrInvalidAttribute)
		if errors.Is(err, errUnreadableSector) {
			t.Errorf("the list was read before it was refused: %v", err)
		}
	})
}

// TestAttributeListMergesAroundFailures: what a damaged list still names
// correctly is merged, however many failures lie before, between and after.
func TestAttributeListMergesAroundFailures(t *testing.T) {
	stray := bytes.Repeat(strayListEntry(), 20)
	name := func(id uint16) []byte {
		return testAttrListEntry(AttrTypeFileName, "", 0, MakeFileReference(hardLinkExt, 1), id)
	}
	list := slices.Concat(name(0), stray, name(1), stray)
	entry, err := listErrorOf(t, openListVolume(t, list, uint64(len(list)), nil))
	requireIncompleteAttributeList(t, err, hardLinkBase, nil)
	if got, want := entryFileNames(t, entry), []string{"one", "two", "three"}; !slices.Equal(got, want) {
		t.Errorf("$FILE_NAMEs = %q, want %q", got, want)
	}
}

// FuzzAttributeListErrors resolves an arbitrary list against a volume holding a
// good extension record and one failing in each way it can. Whatever the list
// names, the error stays small and hides no kind of failure.
func FuzzAttributeListErrors(f *testing.F) {
	const maxErrors, maxText = 18, 64 << 10

	cases := listFailureCases(f)
	naming := func(number uint64) []byte {
		return testAttrListEntry(AttrTypeFileName, "", 0, MakeFileReference(number, 1), 0)
	}
	var every []byte
	for _, c := range cases {
		every = append(every, naming(c.number)...)
		f.Add(slices.Concat(bytes.Repeat(strayListEntry(), 8), naming(c.number)))
	}
	f.Add(hardLinkedList())
	f.Add(slices.Concat(bytes.Repeat(strayListEntry(), 12), every, hardLinkedList()))
	f.Add(slices.Concat(every, bytes.Repeat(naming(hardLinkExt), 12)))

	records, bad := listFailureVolume(cases)
	v := openListVolume(f, nil, 0, records, bad...)

	f.Fuzz(func(t *testing.T, list []byte) {
		if len(list) > listTestLimit {
			return
		}
		base := &MFTEntry{
			SequenceNum: 1,
			Flags:       MFTFlagInUse,
			Attributes: []*Attribute{{
				Header:   AttributeHeader{Type: AttrTypeAttributeList},
				Resident: &ResidentAttribute{Value: list},
			}},
		}
		err := v.resolveAttributeList(base, hardLinkBase)
		if err != nil {
			requireIncompleteAttributeList(t, err, hardLinkBase, nil)
			if got := len(joinedFailures(t, err)); got > maxErrors {
				t.Fatalf("%d errors joined, want at most %d", got, maxErrors)
			}
			if got := len(err.Error()); got > maxText {
				t.Fatalf("error text is %d bytes, want at most %d", got, maxText)
			}
		}

		entries, parseErr := parseAttributeListEntries(list)
		if parseErr != nil {
			if err == nil {
				t.Fatalf("a list that does not parse is reported whole: %v", parseErr)
			}
			return
		}
		named := make(map[uint64]bool)
		for _, e := range entries {
			named[e.BaseFileRef] = true
		}
		for _, c := range cases {
			if named[c.number] && !c.is(err) {
				t.Fatalf("the list names the %s record, and the error does not say so: %v", c.name, err)
			}
		}
	})
}
