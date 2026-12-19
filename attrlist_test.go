package libntfs

import (
	"errors"
	"slices"
	"testing"
	"time"
)

// testRawMFTRecord builds a fixup-stamped MFT record holding exactly attrs,
// with baseRef in the header (0 for a base record).
func testRawMFTRecord(t testing.TB, seq, flags uint16, baseRef uint64, attrs ...[]byte) []byte {
	t.Helper()

	const (
		recordSize = DefaultMFTRecordSize
		usaOffset  = MFTEntryHeaderSize
		usaCount   = recordSize/UpdateSequenceStride + 1
	)
	firstAttr := AlignUp(usaOffset+usaCount*2, 8)

	buf := make([]byte, recordSize)
	offset := firstAttr
	for _, attr := range attrs {
		if offset+len(attr)+8 > recordSize {
			t.Fatalf("attributes do not fit in a %d byte record", recordSize)
		}
		copy(buf[offset:], attr)
		offset += len(attr)
	}
	WriteUint32LE(buf, offset, AttrTypeEnd)

	WriteUint32LE(buf, 0, MFTMagicFILE)
	WriteUint16LE(buf, 4, usaOffset)
	WriteUint16LE(buf, 6, usaCount)
	WriteUint16LE(buf, 16, seq)
	WriteUint16LE(buf, 18, 1)
	WriteUint16LE(buf, 20, uint16(firstAttr))
	WriteUint16LE(buf, 22, flags)
	WriteUint32LE(buf, 24, uint32(AlignUp(offset+4, 8)))
	WriteUint32LE(buf, 28, recordSize)
	WriteUint64LE(buf, 32, baseRef)
	WriteUint16LE(buf, 40, uint16(len(attrs)))

	const usn = 0x0A0B
	WriteUint16LE(buf, usaOffset, usn)
	for i := 0; i < usaCount-1; i++ {
		sectorEnd := (i+1)*UpdateSequenceStride - 2
		WriteUint16LE(buf, usaOffset+2+i*2, ReadUint16LE(buf, sectorEnd))
		WriteUint16LE(buf, sectorEnd, usn)
	}
	return buf
}

// testAttrListEntry builds one $ATTRIBUTE_LIST entry.
func testAttrListEntry(attrType uint32, name string, startVCN, recordRef uint64, attrID uint16) []byte {
	nameBytes := utf16LEFromString(name)
	length := AlignUp(26+len(nameBytes), 8)
	buf := make([]byte, length)
	WriteUint32LE(buf, 0, attrType)
	WriteUint16LE(buf, 4, uint16(length))
	buf[6] = uint8(len([]rune(name)))
	buf[7] = 26
	WriteUint64LE(buf, 8, startVCN)
	WriteUint64LE(buf, 16, recordRef)
	WriteUint16LE(buf, 24, attrID)
	copy(buf[26:], nameBytes)
	return buf
}

// testFileNameAttr builds a resident $FILE_NAME attribute naming parent.
func testFileNameAttr(attrID uint16, parent uint64, name string, namespace uint8) []byte {
	return buildResidentAttr(AttrTypeFileName, attrID,
		buildFileNameAttrValue(parent, 1, name, namespace, 0, 0, FileAttrArchive))
}

// The hard-linked file: base record 30 and the extension record 31 holding its
// second and third $FILE_NAME.
const hardLinkBase, hardLinkExt = 30, 31

// hardLinkedList is the hard-linked file's $ATTRIBUTE_LIST value.
func hardLinkedList() []byte {
	return slices.Concat(
		testAttrListEntry(AttrTypeStandardInfo, "", 0, MakeFileReference(hardLinkBase, 1), 0),
		testAttrListEntry(AttrTypeFileName, "", 0, MakeFileReference(hardLinkBase, 1), 1),
		testAttrListEntry(AttrTypeFileName, "", 0, MakeFileReference(hardLinkExt, 1), 0),
		testAttrListEntry(AttrTypeFileName, "", 0, MakeFileReference(hardLinkExt, 1), 1),
	)
}

// hardLinkedBase builds the hard-linked file's base record around listAttr, its
// $ATTRIBUTE_LIST attribute.
func hardLinkedBase(t testing.TB, listAttr []byte) []byte {
	t.Helper()
	return hardLinkedBaseAs(t, 1, MFTFlagInUse, listAttr)
}

// hardLinkedBaseAs is hardLinkedBase with the record's sequence number and
// header flags.
func hardLinkedBaseAs(t testing.TB, seq, flags uint16, listAttr []byte) []byte {
	t.Helper()
	stamp := time.Date(2024, 5, 6, 7, 8, 9, 0, time.UTC)
	return testRawMFTRecord(t, seq, flags, 0,
		buildResidentAttr(AttrTypeStandardInfo, 0, buildStandardInfoAttrValue(
			stamp, stamp, stamp, stamp, FileAttrArchive, 0)),
		testFileNameAttr(1, MFTEntryRoot, "one", NamespaceWin32),
		listAttr,
	)
}

// hardLinkedExt builds the extension record holding $FILE_NAMEs "two" and
// "three".
func hardLinkedExt(t testing.TB) []byte {
	t.Helper()
	return hardLinkedExtAs(t, 1, MFTFlagInUse, MakeFileReference(hardLinkBase, 1))
}

// hardLinkedExtAs is hardLinkedExt with the record's sequence number, header
// flags and base record reference.
func hardLinkedExtAs(t testing.TB, seq, flags uint16, baseRef uint64) []byte {
	t.Helper()
	return testRawMFTRecord(t, seq, flags, baseRef,
		testFileNameAttr(0, MFTEntryRoot, "two", NamespaceWin32),
		testFileNameAttr(1, MFTEntryRoot, "three", NamespacePOSIX),
	)
}

// reusedHardLinkExt is record 31 after another file has taken it over, here as
// a record of its own (baseRef 0) or as an extension of another file. It holds
// that file's attributes, among them a $FILE_NAME a merge that does not check
// the header would take for one of the hard-linked file's names.
func reusedHardLinkExt(t testing.TB, baseRef uint64) []byte {
	t.Helper()
	return testRawMFTRecord(t, 2, MFTFlagInUse, baseRef,
		testStandardInfoAttr(),
		testFileNameAttr(1, MFTEntryRoot, "newcomer.txt", NamespaceWin32),
	)
}

// hardLinkedImage builds a file (entry 30) with three hard links whose second
// and third $FILE_NAME sit in an extension record (entry 31), as Windows lays
// out a file whose names outgrow its base record.
func hardLinkedImage(t testing.TB) []byte {
	t.Helper()
	return buildTestNTFSImageAt(t, map[uint64][]byte{
		hardLinkBase: hardLinkedBase(t, buildResidentAttr(AttrTypeAttributeList, 2, hardLinkedList())),
		hardLinkExt:  hardLinkedExt(t),
	})
}

// TestAttributeListKeepsEveryExtensionFileName covers NTFS-5: two $FILE_NAMEs
// in one extension record both matched the first by type and name, and an
// extension $FILE_NAME was dropped outright when the base record held one.
func TestAttributeListKeepsEveryExtensionFileName(t *testing.T) {
	v, err := Open(&mockReaderAt{data: hardLinkedImage(t)})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer v.Close()

	entry, err := v.GetMFTEntry(30)
	if err != nil {
		t.Fatalf("GetMFTEntry: %v", err)
	}
	if names, want := entryFileNames(t, entry), []string{"one", "two", "three"}; !slices.Equal(names, want) {
		t.Fatalf("$FILE_NAMEs = %q, want %q", names, want)
	}
}

// entryFileNames returns the names of entry's $FILE_NAMEs, in attribute order.
func entryFileNames(t *testing.T, entry *MFTEntry) []string {
	t.Helper()
	var names []string
	for _, attr := range entry.FindAllAttributes(AttrTypeFileName) {
		fn, err := residentFileName(attr)
		if err != nil {
			t.Fatalf("parse $FILE_NAME: %v", err)
		}
		names = append(names, fn.Name)
	}
	return names
}

// residentFileName parses a resident $FILE_NAME attribute.
func residentFileName(attr *Attribute) (*FileName, error) {
	if attr.Resident == nil {
		return nil, ErrInvalidAttribute
	}
	return ParseFileName(attr.Resident.Value)
}

// Up to v0.3.6 the merge was best effort. An extension record that could not
// be read, an attribute the list named but the record did not hold, and a list
// that could not be read or parsed were all passed over, and the entry came
// back as if whole. A caller listing the file's names or mapping its extents
// worked from part of the file and was not told (NTFS-W4).

// hardLinkListCluster is a cluster the default test image leaves free, where
// the cases below keep a non-resident $ATTRIBUTE_LIST.
const hardLinkListCluster = 14

// TestAttributeListErrorReportsIncompleteMerge covers NTFS-W4: every way the
// merge can come up short is reported on the entry, which still holds what
// could be read, and strict Open refuses it.
func TestAttributeListErrorReportsIncompleteMerge(t *testing.T) {
	const clusterSize = 4096
	extOffset := mftRecordOffset(defaultTestGeometry, hardLinkExt)
	listOffset := int64(hardLinkListCluster * clusterSize)
	listRuns := []DataRun{{StartCluster: hardLinkListCluster, LengthClusters: 1}}
	listSize := uint64(len(hardLinkedList()))

	// withExt is the hard-linked image with ext in place of record 31.
	withExt := func(ext []byte) func(t testing.TB) []byte {
		return func(t testing.TB) []byte {
			image := hardLinkedImage(t)
			copy(image[extOffset:], ext)
			return image
		}
	}
	// withList is the hard-linked image with listAttr as the base record's
	// $ATTRIBUTE_LIST, and the list's value in the free cluster.
	withList := func(listAttr []byte) func(t testing.TB) []byte {
		return func(t testing.TB) []byte {
			image := buildTestNTFSImageAt(t, map[uint64][]byte{
				hardLinkBase: hardLinkedBase(t, listAttr),
				hardLinkExt:  hardLinkedExt(t),
			})
			copy(image[listOffset:], hardLinkedList())
			return image
		}
	}

	overlongList := hardLinkedList()
	WriteUint16LE(overlongList, 4, 0x400) // The first entry claims more than the list holds
	strayList := slices.Concat(hardLinkedList(),
		testAttrListEntry(AttrTypeData, "", 0, MakeFileReference(MFTEntryMFT, 1), 3))

	tests := []struct {
		name  string
		image func(t testing.TB) []byte
		bad   [][2]int64 // byte ranges that fail to read
		names []string   // the $FILE_NAMEs the entry still holds
		whole bool       // the merge is complete, and nothing is reported
		cause error      // what the report carries beyond ErrIncompleteAttributeList
	}{
		{
			name:  "healthy resident list",
			image: hardLinkedImage,
			names: []string{"one", "two", "three"},
			whole: true,
		},
		{
			name:  "healthy non-resident list",
			image: withList(buildNonResidentExtent(t, AttrTypeAttributeList, 2, 0, 0, listRuns, clusterSize, listSize)),
			names: []string{"one", "two", "three"},
			whole: true,
		},
		{
			name:  "torn extension record",
			image: withExt(tornRecord(hardLinkedExt(t))),
			names: []string{"one"},
			cause: ErrUpdateSequence,
		},
		{
			name:  "blank extension record",
			image: withExt(make([]byte, DefaultMFTRecordSize)),
			names: []string{"one"},
			cause: ErrMFTEntryBlank,
		},
		{
			name:  "unreadable extension record",
			image: hardLinkedImage,
			bad:   [][2]int64{{extOffset, extOffset + DefaultMFTRecordSize}},
			names: []string{"one"},
			cause: errUnreadableSector,
		},
		{
			name: "attribute missing from extension record",
			image: withExt(testRawMFTRecord(t, 1, MFTFlagInUse, MakeFileReference(hardLinkBase, 1),
				testFileNameAttr(0, MFTEntryRoot, "two", NamespaceWin32))),
			names: []string{"one", "two"},
		},
		// Nothing checked that an extension record names the file whose list
		// points at it, so whatever the record held was merged (NTFS-W15).
		{
			name:  "extension record taken over as another file's base record",
			image: withExt(reusedHardLinkExt(t, 0)),
			names: []string{"one"},
			cause: ErrForeignExtensionRecord,
		},
		{
			name:  "extension record taken over by another file",
			image: withExt(reusedHardLinkExt(t, MakeFileReference(hardLinkExt+1, 1))),
			names: []string{"one"},
			cause: ErrForeignExtensionRecord,
		},
		{
			name:  "extension record of an earlier file in the base's record",
			image: withExt(hardLinkedExtAs(t, 1, MFTFlagInUse, MakeFileReference(hardLinkBase, 7))),
			names: []string{"one"},
			cause: ErrForeignExtensionRecord,
		},
		{
			name:  "list entry names the $MFT's record",
			image: withList(buildResidentAttr(AttrTypeAttributeList, 2, strayList)),
			names: []string{"one", "two", "three"},
		},
		{
			name:  "list does not parse",
			image: withList(buildResidentAttr(AttrTypeAttributeList, 2, overlongList)),
			names: []string{"one"},
			cause: ErrInvalidAttribute,
		},
		{
			name:  "non-resident list unreadable",
			image: withList(buildNonResidentExtent(t, AttrTypeAttributeList, 2, 0, 0, listRuns, clusterSize, listSize)),
			bad:   [][2]int64{{listOffset, listOffset + clusterSize}},
			names: []string{"one"},
			cause: errUnreadableSector,
		},
		{
			name:  "non-resident list with no runs",
			image: withList(buildNonResidentExtent(t, AttrTypeAttributeList, 2, 0, 0, nil, clusterSize, listSize)),
			names: []string{"one"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			image := tt.image(t)

			v, err := Open(&faultyReaderAt{data: image, bad: tt.bad})
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			defer v.Close()

			entry, err := v.GetMFTEntry(hardLinkBase)
			if err != nil {
				t.Fatalf("GetMFTEntry(%d) = %v, want the entry with what could be read", hardLinkBase, err)
			}
			if names := entryFileNames(t, entry); !slices.Equal(names, tt.names) {
				t.Errorf("$FILE_NAMEs = %q, want %q", names, tt.names)
			}

			listErr := entry.AttributeListError()
			if tt.whole {
				if listErr != nil {
					t.Fatalf("AttributeListError = %v on a whole merge, want nil", listErr)
				}
			} else {
				requireIncompleteAttributeList(t, listErr, hardLinkBase, tt.cause)
			}

			strict, err := OpenWithOptions(&faultyReaderAt{data: image, bad: tt.bad}, Options{Strict: true})
			if err != nil {
				t.Fatalf("strict Open: %v", err)
			}
			defer strict.Close()

			_, err = strict.Open(hardLinkBase)
			var se *StrictError
			switch {
			case tt.whole && err != nil:
				t.Fatalf("strict Open(%d) = %v, want success", hardLinkBase, err)
			case !tt.whole && (!errors.As(err, &se) || se.Check != "attribute-list" || se.Record != hardLinkBase):
				t.Fatalf("strict Open(%d) = %v, want a *StrictError with check attribute-list", hardLinkBase, err)
			case !tt.whole && !errors.Is(err, ErrIncompleteAttributeList):
				t.Fatalf("strict Open(%d) = %v, want it to match ErrIncompleteAttributeList", hardLinkBase, err)
			}
		})
	}
}

// requireIncompleteAttributeList checks that err reports an incomplete merge of
// record base's $ATTRIBUTE_LIST, carrying cause when it is not nil.
func requireIncompleteAttributeList(t *testing.T, err error, base uint64, cause error) {
	t.Helper()

	if !errors.Is(err, ErrIncompleteAttributeList) {
		t.Fatalf("AttributeListError = %v, want one matching ErrIncompleteAttributeList", err)
	}
	var me *MFTError
	if !errors.As(err, &me) || me.Entry != base {
		t.Fatalf("AttributeListError = %v, want an *MFTError on record %d", err, base)
	}
	if cause != nil && !errors.Is(err, cause) {
		t.Fatalf("AttributeListError = %v, want it to carry %v", err, cause)
	}
}

// TestAttributeListOfDeletedFile covers NTFS-W15 where a healthy volume meets
// it. Deleting a file frees its extension records, and a later file may take
// one over; up to v0.3.6 the deleted file then merged what the record held,
// and was listed under the newcomer's name. An extension record not yet reused
// still names the file and is merged, even though the file's own sequence
// number has moved on since it was written.
func TestAttributeListOfDeletedFile(t *testing.T) {
	const deletedSeq = 2 // one past the sequence number the extension record names
	tests := []struct {
		name  string
		ext   []byte
		names []string
		cause error // nil when the merge is whole
	}{
		{
			name:  "extension record not reused",
			ext:   hardLinkedExtAs(t, deletedSeq, 0, MakeFileReference(hardLinkBase, 1)),
			names: []string{"one", "two", "three"},
		},
		{
			name:  "extension record reused as a base record",
			ext:   reusedHardLinkExt(t, 0),
			names: []string{"one"},
			cause: ErrForeignExtensionRecord,
		},
		{
			name:  "extension record reused by another file",
			ext:   reusedHardLinkExt(t, MakeFileReference(hardLinkExt+1, 1)),
			names: []string{"one"},
			cause: ErrForeignExtensionRecord,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			image := buildTestNTFSImageAt(t, map[uint64][]byte{
				hardLinkBase: hardLinkedBaseAs(t, deletedSeq, 0, buildResidentAttr(AttrTypeAttributeList, 2, hardLinkedList())),
				hardLinkExt:  tt.ext,
			})
			entry, err := openTestVolume(t, image, Options{}).GetMFTEntry(hardLinkBase)
			if err != nil {
				t.Fatalf("GetMFTEntry(%d): %v", hardLinkBase, err)
			}
			if names := entryFileNames(t, entry); !slices.Equal(names, tt.names) {
				t.Errorf("$FILE_NAMEs = %q, want %q", names, tt.names)
			}

			listErr := entry.AttributeListError()
			if tt.cause == nil {
				if listErr != nil {
					t.Fatalf("AttributeListError = %v, want nil", listErr)
				}
				return
			}
			requireIncompleteAttributeList(t, listErr, hardLinkBase, tt.cause)
		})
	}
}
