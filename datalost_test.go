package libntfs

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"
)

// Every file Windows creates has an unnamed $DATA stream, even an empty one.
// Up to this release a file record without one was read as if the file were
// empty: ReadAll returned no bytes and no error, Fragments no fragments and
// Streams no unnamed stream, though the record's $FILE_NAME said the file held
// data. A file that kept an alternate stream was read, and written, through
// that stream instead, and so was one whose unnamed stream sat in an extension
// record that could not be read (NTFS-W24).

const (
	lostDataSize    = 2 * testClusterSize // the size the file's $FILE_NAME gives
	lostDataZone    = "Zone.Identifier"   // the alternate stream a downloaded file carries
	lostDataCluster = runMapFirstFree + 2 // where the alternate stream's bytes lie
)

// lostDataImage builds a file record holding attrs, whose $FILE_NAME gives
// nameSize bytes, on an image laid out as runMapImage lays one out.
func lostDataImage(t testing.TB, nameSize uint64, attrs ...[]byte) []byte {
	t.Helper()
	record := buildTestMFTRecord(t, testRecordOpts{
		flags:        MFTFlagInUse,
		name:         "lost.bin",
		namespace:    NamespaceWin32,
		fileNameSize: nameSize,
		extraAttrs:   attrs,
	})
	image := buildTestNTFSImageAt(t, map[uint64][]byte{runMapEntry: record})
	numberClusters(image)
	return image
}

// lostDataZoneAttr is the alternate stream, one cluster at lostDataCluster.
func lostDataZoneAttr(t testing.TB) []byte {
	t.Helper()
	return buildNamedNonResidentDataAttr(t, 4, lostDataZone, lostDataCluster, 1, testClusterSize, testClusterSize)
}

// requireDataStreamLost checks every way libntfs says a file's content can be
// had: a read, ReadSupport and Streams refuse it, Fragments says its map is
// not whole, and Size gives what the $FILE_NAME gives.
func requireDataStreamLost(t *testing.T, f *File, size uint64) {
	t.Helper()
	requireUnreadable(t, f, ErrDataStreamLost, false)

	if streams := f.Streams(); streams[0].Size != size || streams[0].Support.HasData {
		t.Fatalf("Streams()[0] = %+v, want the unnamed stream at %d bytes and no data", streams[0], size)
	}
	if frags, err := f.Fragments(); len(frags) != 0 || !errors.Is(err, ErrIncompleteFragments) || !errors.Is(err, ErrDataStreamLost) {
		t.Fatalf("Fragments = %v, %v; want none and an error matching ErrIncompleteFragments and ErrDataStreamLost", frags, err)
	}
	if got := f.Size(); got != int64(size) {
		t.Fatalf("Size = %d, want the %d bytes its $FILE_NAME gives", got, size)
	}
}

// TestFileWithoutItsDataStreamIsRefused covers NTFS-W24 for a record that has
// no unnamed $DATA while its $FILE_NAME gives it a size.
func TestFileWithoutItsDataStreamIsRefused(t *testing.T) {
	zone := bytes.Repeat([]byte{lostDataCluster}, testClusterSize)

	for _, tt := range []struct {
		name  string
		attrs [][]byte
	}{
		{"no $DATA at all", nil},
		{"only an alternate stream", [][]byte{lostDataZoneAttr(t)}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			image := lostDataImage(t, lostDataSize, tt.attrs...)
			f := runMapFile(t, image)
			requireDataStreamLost(t, f, lostDataSize)

			if tt.attrs == nil {
				return
			}
			// The alternate stream is its own content, and still reads.
			streams := f.Streams()
			if len(streams) != 2 || streams[1].Name != lostDataZone || !streams[1].Support.Readable {
				t.Fatalf("Streams = %+v, want the lost unnamed stream and a readable %s", streams, lostDataZone)
			}
			stream, err := f.OpenStream(lostDataZone)
			if err != nil {
				t.Fatalf("OpenStream(%q): %v", lostDataZone, err)
			}
			if data, err := stream.ReadAll(); err != nil || !bytes.Equal(data, zone) {
				t.Fatalf("reading %s = %d bytes, %v; want cluster %d and no error", lostDataZone, len(data), err, lostDataCluster)
			}
		})
	}
}

// TestReportListsTheLostDataStream checks that a report, which lists a file's
// streams and fragments, lists the lost stream as unreadable rather than
// listing none, or the alternate stream's layout as the file's.
func TestReportListsTheLostDataStream(t *testing.T) {
	for _, tt := range []struct {
		name  string
		attrs [][]byte
	}{
		{"no $DATA at all", nil},
		{"only an alternate stream", [][]byte{lostDataZoneAttr(t)}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			vol := openTestVolume(t, lostDataImage(t, lostDataSize, tt.attrs...), Options{})
			report, err := vol.ReportWithConfig(context.Background(), WalkConfig{})
			if err != nil {
				t.Fatalf("ReportWithConfig: %v", err)
			}
			i := slices.IndexFunc(report.Files, func(f NTFSFile) bool { return f.EntryNumber == runMapEntry })
			if i < 0 {
				t.Fatalf("report lists no record %d", runMapEntry)
			}
			file := report.Files[i]
			if len(file.Streams) == 0 || file.Streams[0].Name != "" || file.Streams[0].Support.Readable ||
				!errors.Is(file.Streams[0].Support.BlockingError, ErrDataStreamLost) {
				t.Fatalf("report streams = %+v, want the unnamed stream first, unreadable", file.Streams)
			}
			if file.Size != 0 || len(file.Fragments) != 0 {
				t.Fatalf("report lists size %d and fragments %+v, want neither: the file's stream is not on the record",
					file.Size, file.Fragments)
			}
		})
	}
}

// TestFileWithoutItsDataStreamRefusesWrites checks that a write to such a file
// is refused before anything is written. Up to this release a file that kept
// an alternate stream took the write into that stream.
func TestFileWithoutItsDataStreamRefusesWrites(t *testing.T) {
	for _, tt := range []struct {
		name  string
		attrs [][]byte
	}{
		{"no $DATA at all", nil},
		{"only an alternate stream", [][]byte{lostDataZoneAttr(t)}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			backend := &mockReadWriterAt{data: lostDataImage(t, lostDataSize, tt.attrs...)}
			before := bytes.Clone(backend.data)
			vol, err := OpenWithOptions(backend, Options{})
			if err != nil {
				t.Fatalf("OpenWithOptions: %v", err)
			}
			t.Cleanup(func() { vol.Close() })
			f, err := vol.Open(runMapEntry)
			if err != nil {
				t.Fatalf("Open(%d): %v", runMapEntry, err)
			}

			n, err := f.WriteAt([]byte("WXYZ"), 0)
			if n != 0 || !errors.Is(err, ErrWriteUnsupported) || !errors.Is(err, ErrDataStreamLost) {
				t.Fatalf("WriteAt = %d bytes, %v; want 0 bytes and an error matching ErrWriteUnsupported and ErrDataStreamLost", n, err)
			}
			if !bytes.Equal(backend.data, before) {
				t.Fatal("a refused write changed the image")
			}
		})
	}
}

// The split file: base record 30 holds its names and an alternate stream, and
// its $ATTRIBUTE_LIST puts its unnamed $DATA in extension record 31, as Windows
// lays out a file whose attributes outgrow its base record. Its $FILE_NAME
// gives no size, as Windows often leaves it, so only the list says a stream is
// missing when record 31 is lost.
const splitDataBase, splitDataExt = 30, 31

var (
	splitDataContent = []byte("the file's own content")
	splitDataZone    = []byte("[ZoneTransfer]\r\nZoneId=3\r\n")
)

// splitDataImage builds the split file, with ext as record 31.
func splitDataImage(t testing.TB, ext []byte) []byte {
	t.Helper()
	list := slices.Concat(
		testAttrListEntry(AttrTypeStandardInfo, "", 0, MakeFileReference(splitDataBase, 1), 0),
		testAttrListEntry(AttrTypeFileName, "", 0, MakeFileReference(splitDataBase, 1), 1),
		testAttrListEntry(AttrTypeData, "", 0, MakeFileReference(splitDataExt, 1), 0),
		testAttrListEntry(AttrTypeData, lostDataZone, 0, MakeFileReference(splitDataBase, 1), 3),
	)
	base := testRawMFTRecord(t, 1, MFTFlagInUse, 0,
		testStandardInfoAttr(),
		testFileNameAttr(1, MFTEntryRoot, "split.bin", NamespaceWin32),
		buildResidentAttr(AttrTypeAttributeList, 2, list),
		buildNamedResidentAttr(AttrTypeData, 3, lostDataZone, splitDataZone),
	)
	return buildTestNTFSImageAt(t, map[uint64][]byte{splitDataBase: base, splitDataExt: ext})
}

// splitDataExtRecord builds record 31, holding the split file's unnamed $DATA.
func splitDataExtRecord(t testing.TB) []byte {
	t.Helper()
	return testRawMFTRecord(t, 1, MFTFlagInUse, MakeFileReference(splitDataBase, 1),
		buildResidentAttr(AttrTypeData, 0, splitDataContent))
}

// TestDataStreamInALostExtensionRecordIsRefused covers NTFS-W24 for a file
// whose unnamed $DATA was in an extension record that could not be read. Up to
// this release the file read as its alternate stream.
func TestDataStreamInALostExtensionRecordIsRefused(t *testing.T) {
	t.Run("healthy", func(t *testing.T) {
		f, err := openTestVolume(t, splitDataImage(t, splitDataExtRecord(t)), Options{}).Open(splitDataBase)
		if err != nil {
			t.Fatalf("Open(%d): %v", splitDataBase, err)
		}
		if data, err := f.ReadAll(); err != nil || !bytes.Equal(data, splitDataContent) {
			t.Fatalf("ReadAll = %q, %v; want %q and no error", data, err, splitDataContent)
		}
	})

	t.Run("extension record torn", func(t *testing.T) {
		f, err := openTestVolume(t, splitDataImage(t, tornRecord(splitDataExtRecord(t))), Options{}).Open(splitDataBase)
		if err != nil {
			t.Fatalf("Open(%d): %v", splitDataBase, err)
		}
		requireDataStreamLost(t, f, 0)
		if _, err := f.ReadAll(); !errors.Is(err, ErrIncompleteAttributeList) || !errors.Is(err, ErrUpdateSequence) {
			t.Fatalf("ReadAll = %v, want it to say why: the list is incomplete, its extension record torn", err)
		}

		stream, err := f.OpenStream(lostDataZone)
		if err != nil {
			t.Fatalf("OpenStream(%q): %v", lostDataZone, err)
		}
		if data, err := stream.ReadAll(); err != nil || !bytes.Equal(data, splitDataZone) {
			t.Fatalf("reading %s = %q, %v; want %q and no error", lostDataZone, data, err, splitDataZone)
		}
	})
}

// TestFileWithNoDataStreamAndNothingSayingSoStillReads pins what NTFS-W24 must
// leave alone: a record with no unnamed stream whose $FILE_NAME gives no size
// and whose $ATTRIBUTE_LIST, if any, was merged whole. Metadata files such as
// $Secure are such records.
func TestFileWithNoDataStreamAndNothingSayingSoStillReads(t *testing.T) {
	for _, tt := range []struct {
		name  string
		image func(t testing.TB) []byte
		entry uint64
	}{
		{"no $DATA and a $FILE_NAME giving no size", func(t testing.TB) []byte { return lostDataImage(t, 0) }, runMapEntry},
		{"no $DATA and a whole $ATTRIBUTE_LIST", hardLinkedImage, hardLinkBase},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f, err := openTestVolume(t, tt.image(t), Options{}).Open(tt.entry)
			if err != nil {
				t.Fatalf("Open(%d): %v", tt.entry, err)
			}
			if data, err := f.ReadAll(); err != nil || len(data) != 0 {
				t.Fatalf("ReadAll = %d bytes, %v; want an empty file", len(data), err)
			}
			if support := f.ReadSupport(); !support.Readable || support.BlockingError != nil {
				t.Fatalf("ReadSupport = %+v, want readable", support)
			}
			if streams := f.Streams(); len(streams) != 0 {
				t.Fatalf("Streams = %+v, want none", streams)
			}
			if frags, err := f.Fragments(); err != nil || len(frags) != 0 {
				t.Fatalf("Fragments = %v, %v; want none and no error", frags, err)
			}
		})
	}
}

// TestFileWithOnlyNamedStreamsReadsTheFirst pins what the README promises for
// a record with no unnamed stream and nothing saying it had one, as $UsnJrnl's
// is: Open reads the first named stream the record holds as the file, and
// OpenStream reads each by its name. The first stream's name sorts after the
// second's, so the test tells record order from name order.
func TestFileWithOnlyNamedStreamsReadsTheFirst(t *testing.T) {
	const (
		notes        = "Notes" // sorts before lostDataZone, byte by byte or case-folded
		notesCluster = lostDataCluster + 1
	)
	f := runMapFile(t, lostDataImage(t, 0, lostDataZoneAttr(t),
		buildNamedNonResidentDataAttr(t, 5, notes, notesCluster, 1, testClusterSize, testClusterSize)))
	clusterBytes := func(cluster int) []byte { return bytes.Repeat([]byte{byte(cluster)}, testClusterSize) }

	if data, err := f.ReadAll(); err != nil || !bytes.Equal(data, clusterBytes(lostDataCluster)) {
		t.Fatalf("ReadAll = %d bytes, %v; want %s, the first stream the record holds, and no error", len(data), err, lostDataZone)
	}
	for name, cluster := range map[string]int{notes: notesCluster, lostDataZone: lostDataCluster} {
		stream, err := f.OpenStream(name)
		if err != nil {
			t.Fatalf("OpenStream(%q): %v", name, err)
		}
		if data, err := stream.ReadAll(); err != nil || !bytes.Equal(data, clusterBytes(cluster)) {
			t.Fatalf("reading %s = %d bytes, %v; want cluster %d and no error", name, len(data), err, cluster)
		}
	}
}
