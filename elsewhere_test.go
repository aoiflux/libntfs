package libntfs

import (
	"bytes"
	"errors"
	"testing"
)

// Some files keep their content somewhere other than their unnamed $DATA, and
// a reparse point says so. Up to this release libntfs refused only
// WOF-compacted files; every other such file read its $DATA as the content:
//
//   - A deduplicated file, an HSM or SIS file, and a cloud, ProjFS, container
//     or Azure File Sync placeholder whose content is not all present read as
//     zeros, or part zeros, with no error (NTFS-W22).
//   - A file whose $REPARSE_POINT could not be read or parsed was read as an
//     ordinary file, though the reparse point it lost might have said the
//     content was elsewhere (NTFS-W23).

// elsewhereCloudData is the opaque buffer the cloud filter keeps in its
// reparse points. Its layout is undocumented and libntfs does not read it.
var elsewhereCloudData = []byte{1, 0, 0, 0, 'p', 'l', 'a', 'c', 'e', 'h', 'l', 'd'}

// elsewhereFile opens a file record holding attrs whose $STANDARD_INFORMATION
// carries fileAttrs (0 for archive only), on an image laid out as runMapImage
// lays one out: each cluster from runMapFirstFree on holds its own number.
func elsewhereFile(t testing.TB, fileAttrs uint32, attrs ...[]byte) (*File, []byte) {
	t.Helper()
	record := buildTestMFTRecord(t, testRecordOpts{
		flags:      MFTFlagInUse,
		name:       "elsewhere.bin",
		namespace:  NamespaceWin32,
		fileAttrs:  fileAttrs,
		extraAttrs: attrs,
	})
	image := buildTestNTFSImageAt(t, map[uint64][]byte{runMapEntry: record})
	numberClusters(image)
	return runMapFile(t, image), image
}

// localData is a two-cluster $DATA wholly on disk, over clusters 12 and 13.
func localData(t testing.TB) []byte {
	t.Helper()
	return runMapData(t, 2*testClusterSize, DataRun{StartCluster: runMapFirstFree, LengthClusters: 2})
}

// sparseData is a two-cluster $DATA flagged sparse whose runs are runs: what a
// placeholder's stream looks like before all of its content is fetched.
func sparseData(t testing.TB, runs ...DataRun) []byte {
	t.Helper()
	attr := runMapData(t, 2*testClusterSize, runs...)
	WriteUint16LE(attr, 12, AttrFlagSparse)
	return attr
}

// reparseAttr is a resident $REPARSE_POINT carrying a Microsoft tag.
func reparseAttr(tag uint32, data []byte) []byte {
	return buildResidentAttr(AttrTypeReparsePoint, 3, buildReparseValue(tag, data))
}

// requireUnreadable checks every way libntfs says whether the unnamed stream is
// the content: ReadSupport, Streams and a read all refuse it with an error
// matching match.
func requireUnreadable(t *testing.T, f *File, match error, elsewhere bool) {
	t.Helper()

	if data, err := f.ReadAll(); !errors.Is(err, match) {
		t.Fatalf("ReadAll = %d bytes, %v; want an error matching %v", len(data), err, match)
	}

	support := f.ReadSupport()
	if support.Readable || !errors.Is(support.BlockingError, match) || support.ContentElsewhere != elsewhere {
		t.Fatalf("ReadSupport = Readable %v, ContentElsewhere %v, BlockingError %v; want unreadable, ContentElsewhere %v, an error matching %v",
			support.Readable, support.ContentElsewhere, support.BlockingError, elsewhere, match)
	}

	streams := f.Streams()
	if len(streams) == 0 || streams[0].Name != "" {
		t.Fatalf("Streams = %+v, want the unnamed stream first", streams)
	}
	if got := streams[0].Support; got.Readable || got.ContentElsewhere != elsewhere || !errors.Is(got.BlockingError, match) {
		t.Fatalf("Streams()[0].Support = %+v, want it to agree with ReadSupport", got)
	}
}

// TestContentHeldElsewhereIsRefused covers NTFS-W22: each kind of file whose
// unnamed $DATA is not, or not all, its content.
func TestContentHeldElsewhereIsRefused(t *testing.T) {
	hole := DataRun{IsSparse: true, LengthClusters: 2}
	partial := []DataRun{{StartCluster: runMapFirstFree, LengthClusters: 1}, {IsSparse: true, LengthClusters: 1}}

	for _, tt := range []struct {
		name      string
		fileAttrs uint32
		attrs     [][]byte
	}{
		{"deduplicated", 0, [][]byte{sparseData(t, hole), reparseAttr(ReparsePointDedup, make([]byte, 16))}},
		{"deduplicated, part recalled", 0, [][]byte{sparseData(t, partial...), reparseAttr(ReparsePointDedup, make([]byte, 16))}},
		{"HSM", 0, [][]byte{sparseData(t, hole), reparseAttr(ReparsePointHSM, make([]byte, 16))}},
		{"HSM2", 0, [][]byte{sparseData(t, hole), reparseAttr(ReparsePointHSM2, make([]byte, 16))}},
		{"single instance storage", 0, [][]byte{sparseData(t, hole), reparseAttr(ReparsePointSIS, make([]byte, 16))}},
		{"cloud placeholder, no content fetched", 0, [][]byte{sparseData(t, hole), reparseAttr(ReparsePointCloud, elsewhereCloudData)}},
		{"cloud placeholder of another provider, part fetched", 0, [][]byte{sparseData(t, partial...), reparseAttr(ReparsePointCloud|0x3000, elsewhereCloudData)}},
		{"cloud placeholder Windows marks recall on data access", FileAttrArchive | FileAttrRecallOnDataAccess, [][]byte{localData(t), reparseAttr(ReparsePointCloud, elsewhereCloudData)}},
		{"ProjFS placeholder", 0, [][]byte{sparseData(t, hole), reparseAttr(ReparsePointProjFS, make([]byte, 16))}},
		{"container placeholder", 0, [][]byte{sparseData(t, hole), reparseAttr(ReparsePointWCI, make([]byte, 16))}},
		{"container placeholder with a stream of its own", 0, [][]byte{localData(t), reparseAttr(ReparsePointWCI1, make([]byte, 16))}},
		{"Azure File Sync tiered file", FileAttrArchive | FileAttrOffline | FileAttrRecallOnDataAccess, [][]byte{sparseData(t, hole), reparseAttr(ReparsePointStorageSync, make([]byte, 16))}},
		{"OneDrive placeholder", 0, [][]byte{sparseData(t, hole), reparseAttr(ReparsePointOneDrive, make([]byte, 16))}},
		{"third-party HSM marked offline", FileAttrArchive | FileAttrOffline, [][]byte{localData(t),
			buildResidentAttr(AttrTypeReparsePoint, 3, buildReparseGUIDValue(0x00000123, [16]byte{1}, make([]byte, 8)))}},
		// With no unnamed stream on the record, the file read as empty, or as
		// its first alternate stream (NTFS-W24).
		{"cloud placeholder with no $DATA", 0, [][]byte{reparseAttr(ReparsePointCloud, elsewhereCloudData)}},
		{"cloud placeholder with only an alternate stream", 0, [][]byte{reparseAttr(ReparsePointCloud, elsewhereCloudData),
			lostDataZoneAttr(t)}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f, _ := elsewhereFile(t, tt.fileAttrs, tt.attrs...)
			requireUnreadable(t, f, ErrContentElsewhere, true)
		})
	}
}

// TestContentHeldLocallyStillReads pins the files NTFS-W22 must leave alone: a
// placeholder whose content is all present, and a file Windows marks offline
// that has no reparse point to put its content anywhere else.
func TestContentHeldLocallyStillReads(t *testing.T) {
	want := append(bytes.Repeat([]byte{runMapFirstFree}, testClusterSize),
		bytes.Repeat([]byte{runMapFirstFree + 1}, testClusterSize)...)

	for _, tt := range []struct {
		name      string
		fileAttrs uint32
		attrs     [][]byte
	}{
		{"cloud placeholder with all of its content", 0, [][]byte{localData(t), reparseAttr(ReparsePointCloud, elsewhereCloudData)}},
		{"cloud placeholder with all of it, flagged sparse", 0, [][]byte{sparseData(t, DataRun{StartCluster: runMapFirstFree, LengthClusters: 2}), reparseAttr(ReparsePointCloud, elsewhereCloudData)}},
		{"offline, no reparse point", FileAttrArchive | FileAttrOffline, [][]byte{localData(t)}},
		{"symbolic link", 0, [][]byte{localData(t), reparseAttr(ReparsePointSymlink, buildSymlinkData(`\??\C:\t`, `C:\t`, false))}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f, _ := elsewhereFile(t, tt.fileAttrs, tt.attrs...)
			if support := f.ReadSupport(); !support.Readable || support.ContentElsewhere {
				t.Fatalf("ReadSupport = %+v, want readable", support)
			}
			if data, err := f.ReadAll(); err != nil || !bytes.Equal(data, want) {
				t.Fatalf("ReadAll = %d bytes, %v; want the two clusters and no error", len(data), err)
			}
		})
	}
}

// TestContentHeldElsewhereKeepsNamedStreams checks that NTFS-W22 refuses only
// the unnamed stream: a named stream on a deduplicated file is its own content.
func TestContentHeldElsewhereKeepsNamedStreams(t *testing.T) {
	f, _ := elsewhereFile(t, 0,
		sparseData(t, DataRun{IsSparse: true, LengthClusters: 2}),
		reparseAttr(ReparsePointDedup, make([]byte, 16)),
		buildNamedNonResidentDataAttr(t, 4, "notes", runMapFirstFree+2, 1, testClusterSize, testClusterSize))

	stream, err := f.OpenStream("notes")
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	data, err := stream.ReadAll()
	if err != nil || !bytes.Equal(data, bytes.Repeat([]byte{runMapFirstFree + 2}, testClusterSize)) {
		t.Fatalf("reading the named stream = %d bytes, %v; want cluster %d and no error", len(data), err, runMapFirstFree+2)
	}
}

// TestContentHeldElsewhereRefusesWrites checks that a write to the unnamed
// stream of such a file is refused, before anything is written: its bytes would
// land in a stream that is not the content.
func TestContentHeldElsewhereRefusesWrites(t *testing.T) {
	_, image := elsewhereFile(t, FileAttrArchive|FileAttrRecallOnDataAccess,
		localData(t), reparseAttr(ReparsePointCloud, elsewhereCloudData))
	backend := &mockReadWriterAt{data: image}
	before := bytes.Clone(image)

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
	if n != 0 || !errors.Is(err, ErrWriteUnsupported) || !errors.Is(err, ErrContentElsewhere) {
		t.Fatalf("WriteAt = %d bytes, %v; want 0 bytes and an error matching ErrWriteUnsupported and ErrContentElsewhere", n, err)
	}
	if !bytes.Equal(backend.data, before) {
		t.Fatal("a refused write changed the image")
	}
}

// TestUnreadableReparsePointIsRefused covers NTFS-W23: a reparse point that
// cannot be read, or read as one, cannot say where the content lives, so the
// unnamed stream is not taken for it.
func TestUnreadableReparsePointIsRefused(t *testing.T) {
	const reparseBytes = 24

	for _, tt := range []struct {
		name    string
		reparse []byte
		match   error
	}{
		{"non-resident, its run past the volume",
			buildNonResidentExtent(t, AttrTypeReparsePoint, 3, 0, 0,
				[]DataRun{{StartCluster: runMapClusters + 2, LengthClusters: 1}}, testClusterSize, reparseBytes),
			ErrInvalidCluster},
		{"non-resident, no runs behind it",
			buildNonResidentExtent(t, AttrTypeReparsePoint, 3, 0, 0, nil, testClusterSize, reparseBytes),
			ErrStreamUnaddressable},
		{"resident, shorter than a reparse header",
			buildResidentAttr(AttrTypeReparsePoint, 3, []byte{0x13, 0, 0}),
			ErrInvalidReparsePoint},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f, _ := elsewhereFile(t, 0, localData(t), tt.reparse)
			requireUnreadable(t, f, tt.match, false)
		})
	}
}
