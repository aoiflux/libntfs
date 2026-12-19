package libntfs

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"testing"
)

// A run list is the only thing that says where a stream's bytes are, and a
// damaged one can say too little, or point somewhere that is not this volume.
// Up to v0.3.6 every path that follows one took it on trust:
//
//   - File.ReadAt took runs that end before the stream does for its end, so
//     ReadAll returned a file cut short and no error, and so did a
//     non-resident $SECURITY_DESCRIPTOR (NTFS-W18).
//   - ReadDataRuns, ReadClusters and the $MFT record lookup read clusters past
//     the volume's last, which on a partitioned disk belong to the next
//     partition, and handed them back as this volume's (NTFS-W19).
//   - Fragments returned a map that covered part of the stream, or placed it
//     outside the volume, with no error, and a report listed it as the file's
//     layout (NTFS-W17).

const (
	runMapEntry     = 30   // the file record runMapImage builds
	runMapFirstFree = 12   // the first cluster past the $MFT; 12 to 15 hold file data
	runMapClusters  = 16   // the volume's clusters, as defaultTestGeometry lays them out
	foreignByte     = 0xEE // what the image holds past the volume, as the next partition would
)

// runMapImage builds a defaultTestGeometry volume holding file record
// runMapEntry with attrs, followed in the image by beyond clusters that are not
// the volume's. Each cluster from runMapFirstFree to the volume's end holds its
// own number in every byte, so a read shows where its bytes came from.
func runMapImage(t testing.TB, beyond int, attrs ...[]byte) []byte {
	t.Helper()
	record := buildTestMFTRecord(t, testRecordOpts{
		flags:      MFTFlagInUse,
		name:       "map.bin",
		namespace:  NamespaceWin32,
		extraAttrs: attrs,
	})
	image := buildTestNTFSImageAt(t, map[uint64][]byte{runMapEntry: record})
	numberClusters(image)
	return append(image, bytes.Repeat([]byte{foreignByte}, beyond*testClusterSize)...)
}

// numberClusters fills each cluster of image from runMapFirstFree to the
// volume's end with its own number, so a read shows where its bytes came from.
func numberClusters(image []byte) {
	for c := runMapFirstFree; c < runMapClusters; c++ {
		copy(image[c*testClusterSize:], bytes.Repeat([]byte{byte(c)}, testClusterSize))
	}
}

// runMapFile opens record runMapEntry of image.
func runMapFile(t testing.TB, image []byte) *File {
	t.Helper()
	f, err := openTestVolume(t, image, Options{}).Open(runMapEntry)
	if err != nil {
		t.Fatalf("Open(%d): %v", runMapEntry, err)
	}
	return f
}

// runMapData builds an unnamed non-resident $DATA declaring real bytes, with
// its allocation rounded up to whole clusters, whatever runs maps.
func runMapData(t testing.TB, real uint64, runs ...DataRun) []byte {
	t.Helper()
	var clusters uint64
	for _, run := range runs {
		clusters += run.LengthClusters
	}
	allocated := (real + testClusterSize - 1) / testClusterSize * testClusterSize
	return buildNonResidentExtent(t, AttrTypeData, 2, 0, max(clusters, 1)-1, runs, allocated, real)
}

// requireRunsEndError checks that a read of a stream whose runs end early
// failed for that reason, and not with io.EOF, which a reader takes for the end
// of the file.
func requireRunsEndError(t *testing.T, what string, n int, err error) {
	t.Helper()
	if !errors.Is(err, ErrStreamUnaddressable) {
		t.Fatalf("%s = %d bytes, %v; want an error matching ErrStreamUnaddressable, since the stream goes on past its runs", what, n, err)
	}
	if errors.Is(err, io.EOF) {
		t.Fatalf("%s error %v matches io.EOF, which a reader takes for the end of the file", what, err)
	}
}

// TestReadsFailWhenRunsEndBeforeTheStream covers NTFS-W18: a stream whose runs
// map less than it declares cannot be read past them, and every way of reading
// it says so rather than ending the file there.
func TestReadsFailWhenRunsEndBeforeTheStream(t *testing.T) {
	const size = 2 * testClusterSize
	f := runMapFile(t, runMapImage(t, 0,
		runMapData(t, size, DataRun{StartCluster: runMapFirstFree, LengthClusters: 1})))

	data, err := f.ReadAll()
	requireRunsEndError(t, "ReadAll", len(data), err)

	buf := make([]byte, size)
	n, err := f.ReadAt(buf, 0)
	requireRunsEndError(t, "ReadAt over the whole stream", n, err)
	if n != testClusterSize || bytes.Count(buf[:n], []byte{runMapFirstFree}) != n {
		t.Fatalf("ReadAt read %d bytes before failing, want the %d bytes of cluster %d the runs map", n, testClusterSize, runMapFirstFree)
	}

	n, err = f.ReadAt(buf[:16], testClusterSize)
	requireRunsEndError(t, "ReadAt past the runs", n, err)
	if n != 0 {
		t.Fatalf("ReadAt past the runs read %d bytes, want none", n)
	}

	data, err = io.ReadAll(f)
	requireRunsEndError(t, "io.ReadAll", len(data), err)
}

// TestCompressedReadFailsWhenRunsEndBeforeTheStream covers NTFS-W18 for a
// compressed stream, which is read a compression unit at a time: a unit its runs
// do not reach ended the read as if the file stopped there.
func TestCompressedReadFailsWhenRunsEndBeforeTheStream(t *testing.T) {
	const (
		clusterSize = uint32(512)
		unitShift   = uint16(4)
		unitBytes   = 8192
		runsPerUnit = 2 // a compressed unit is its clusters, then the hole that marks it compressed
	)
	vol, attr, want := buildCompressedStream(t, clusterSize, unitShift, []compressedUnit{
		{plain: repeating(unitBytes)},
		{plain: repeating(unitBytes)},
	})
	attr.NonResident.DataRuns = attr.NonResident.DataRuns[:runsPerUnit]
	file := &File{volume: vol, size: uint64(len(want)), dataAttr: attr}

	data, err := file.ReadAll()
	requireRunsEndError(t, "ReadAll", len(data), err)

	// The unit the runs do map still reads.
	got := make([]byte, unitBytes)
	n, err := file.ReadAt(got, 0)
	if err != nil || !bytes.Equal(got[:n], want[:unitBytes]) || n != unitBytes {
		t.Fatalf("ReadAt of the first unit = %d bytes, %v; want the whole unit and no error", n, err)
	}
}

// TestNonResidentSecurityDescriptorIsReadWhole covers NTFS-W18 for a
// $SECURITY_DESCRIPTOR stored outside its record, as NTFS 1.x volumes keep one:
// runs that map less than it declares left the rest zero, and the part that did
// read parsed as the whole descriptor.
func TestNonResidentSecurityDescriptorIsReadWhole(t *testing.T) {
	descriptor := buildSecurityDescriptor(buildSID(5, 32, 544), buildSID(5, 18), nil)
	const size = 2 * testClusterSize

	for _, tt := range []struct {
		name     string
		clusters uint64
		match    error // nil when the descriptor reads
	}{
		{"runs map all of it", 2, nil},
		{"runs end part way", 1, ErrStreamUnaddressable},
	} {
		t.Run(tt.name, func(t *testing.T) {
			attr := buildNonResidentExtent(t, AttrTypeSecurityDesc, 2, 0, tt.clusters-1,
				[]DataRun{{StartCluster: runMapFirstFree, LengthClusters: tt.clusters}}, size, size)
			image := runMapImage(t, 0, attr)
			copy(image[runMapFirstFree*testClusterSize:], descriptor)

			sd, err := runMapFile(t, image).SecurityDescriptor()
			if tt.match == nil {
				if err != nil {
					t.Fatalf("SecurityDescriptor: %v", err)
				}
				return
			}
			if !errors.Is(err, tt.match) {
				t.Fatalf("SecurityDescriptor returned a descriptor %v and %v; want an error matching %v", sd != nil, err, tt.match)
			}
		})
	}
}

// requireOutsideVolumeError checks that a read refused clusters outside the
// volume, without matching io.EOF.
func requireOutsideVolumeError(t *testing.T, what string, n int, err error) {
	t.Helper()
	if !errors.Is(err, ErrInvalidCluster) {
		t.Fatalf("%s = %d bytes, %v; want an error matching ErrInvalidCluster for the clusters past the volume", what, n, err)
	}
	if errors.Is(err, io.EOF) {
		t.Fatalf("%s error %v matches io.EOF, which a reader takes for the end of the file", what, err)
	}
}

// TestReadsStopAtTheVolumeEnd covers NTFS-W19 for a file: a run naming clusters
// past the volume's last read whatever the image held there, which on a
// partitioned disk is the next partition, as the file's content.
func TestReadsStopAtTheVolumeEnd(t *testing.T) {
	const size = 2 * testClusterSize
	f := runMapFile(t, runMapImage(t, 2,
		runMapData(t, size, DataRun{StartCluster: runMapClusters - 1, LengthClusters: 2})))

	data, err := f.ReadAll()
	requireOutsideVolumeError(t, "ReadAll", len(data), err)

	buf := make([]byte, size)
	n, err := f.ReadAt(buf, 0)
	requireOutsideVolumeError(t, "ReadAt", n, err)
	if n != testClusterSize || bytes.Count(buf[:n], []byte{runMapClusters - 1}) != n {
		t.Fatalf("ReadAt read %d bytes before failing, want the %d of the volume's last cluster", n, testClusterSize)
	}
	if bytes.IndexByte(buf, foreignByte) >= 0 {
		t.Fatalf("ReadAt returned bytes from past the volume")
	}
}

// TestReadDataRunsStaysInTheVolume covers NTFS-W19 for ReadDataRuns itself,
// and a run whose length overflows, which placed every run after it at the
// wrong stream offset.
func TestReadDataRunsStaysInTheVolume(t *testing.T) {
	vol := openTestVolume(t, runMapImage(t, 2), Options{})

	tests := []struct {
		name  string
		runs  []DataRun
		read  int   // bytes read before the error
		match error // what the error matches
	}{
		{"run starts past the volume", []DataRun{{StartCluster: runMapClusters, LengthClusters: 1}}, 0, ErrInvalidCluster},
		{"run crosses the volume's end", []DataRun{{StartCluster: runMapClusters - 1, LengthClusters: 2}}, testClusterSize, ErrInvalidCluster},
		{"run starts before the volume", []DataRun{{StartCluster: -1, LengthClusters: 2}}, 0, ErrInvalidCluster},
		{"run length overflows", []DataRun{
			{IsSparse: true, LengthClusters: 1 << 62},
			{StartCluster: runMapFirstFree, LengthClusters: 1},
		}, 0, ErrInvalidDataRun},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			buf := make([]byte, 2*testClusterSize)
			n, err := vol.ReadDataRuns(tt.runs, 0, buf)
			if n != tt.read || !errors.Is(err, tt.match) {
				t.Fatalf("ReadDataRuns = %d bytes, %v; want %d bytes and an error matching %v", n, err, tt.read, tt.match)
			}
			if bytes.IndexByte(buf[:n], foreignByte) >= 0 {
				t.Fatalf("ReadDataRuns returned bytes from past the volume")
			}
		})
	}
}

// TestReadClustersStaysInTheVolume covers NTFS-W19 for ReadClusters, which
// checked the first cluster it read and not the last.
func TestReadClustersStaysInTheVolume(t *testing.T) {
	vol := openTestVolume(t, runMapImage(t, 2), Options{})

	data, err := vol.ReadClusters(runMapClusters-1, 2)
	if !errors.Is(err, ErrInvalidCluster) {
		t.Fatalf("ReadClusters across the volume's end = %d bytes, %v; want ErrInvalidCluster", len(data), err)
	}

	data, err = vol.ReadClusters(runMapClusters-1, 1)
	if err != nil || len(data) != testClusterSize || bytes.Count(data, []byte{runMapClusters - 1}) != len(data) {
		t.Fatalf("ReadClusters of the volume's last cluster = %d bytes, %v; want the cluster", len(data), err)
	}
}

// TestMFTRecordsPastTheVolumeAreNotRead covers NTFS-W19 for the $MFT's own run
// list. MFTDataRunsError already said it reaches past the volume, but every
// record there was still read from the image and delivered as this volume's.
func TestMFTRecordsPastTheVolumeAreNotRead(t *testing.T) {
	const (
		inside         = 20 // in cluster 9, the volume's last
		outside        = 26 // in cluster 10, the first past it
		volumeClusters = 10
	)
	file := func(name string) []byte {
		return buildTestMFTRecord(t, testRecordOpts{sequenceNum: 1, flags: MFTFlagInUse, name: name, namespace: NamespaceWin32})
	}
	image := buildTestNTFSImageGeometryMFT(t, defaultTestGeometry,
		map[uint64][]byte{inside: file("inside.txt"), outside: file("elsewhere.txt")},
		mftBitmapAttr(3, MFTEntryMFT, inside, outside))
	// The $MFT runs over clusters 4 to 10; the volume now ends after cluster 9.
	const bootTotalSectors = 40
	WriteUint64LE(image, bootTotalSectors, volumeClusters*testClusterSize/512)
	vol := openTestVolume(t, image, Options{})

	if vol.MFTDataRunsError() == nil {
		t.Fatalf("MFTDataRunsError = nil for a $MFT run past the volume")
	}
	if _, err := vol.GetMFTEntry(inside); err != nil {
		t.Fatalf("GetMFTEntry(%d) inside the volume: %v", inside, err)
	}
	if e, err := vol.GetMFTEntry(outside); !errors.Is(err, ErrMFTEntryUnaddressable) {
		t.Fatalf("GetMFTEntry(%d) = %v, %v; want ErrMFTEntryUnaddressable, since its bytes are not this volume's",
			outside, e != nil, err)
	}

	var walked []uint64
	if err := vol.WalkMFT(context.Background(), WalkConfig{}, func(n uint64, _ *MFTEntry) error {
		walked = append(walked, n)
		return nil
	}); err != nil {
		t.Fatalf("WalkMFT: %v", err)
	}
	if slices.Contains(walked, outside) || !slices.Contains(walked, inside) {
		t.Fatalf("WalkMFT delivered %v, want record %d and not %d", walked, inside, outside)
	}

	var skips []skipCall
	err := vol.WalkMFT(context.Background(), WalkConfig{OnSkip: func(path string, n uint64, reason SkipReason, err error) error {
		skips = append(skips, skipCall{path, n, reason, err})
		return nil
	}}, func(uint64, *MFTEntry) error { return nil })
	if err != nil || len(skips) != 1 || skips[0].entryNum != outside || skips[0].reason != SkipUnaddressable {
		t.Fatalf("OnSkip walk = %v reporting %+v, want record %d reported unaddressable", err, skips, outside)
	}
}

// TestFragmentsReportAnIncompleteMap covers NTFS-W17 for File.Fragments. A map
// that leaves part of the stream unplaced, or places it outside the volume,
// comes back with the fragments the run list gives and an error matching
// ErrIncompleteFragments; a whole map comes back as it always did.
func TestFragmentsReportAnIncompleteMap(t *testing.T) {
	const cs = testClusterSize
	at := func(cluster int64) int64 { return cluster * cs }

	tests := []struct {
		name  string
		data  []byte
		frags []FileFragment // checked when not nil
		match error          // nil for a whole map
	}{
		{
			name:  "whole, with slack",
			data:  runMapData(t, 5000, DataRun{StartCluster: runMapFirstFree, LengthClusters: 2}),
			frags: []FileFragment{{StartOffset: at(runMapFirstFree), EndOffset: at(runMapFirstFree) + 5000, Length: 5000}},
		},
		{
			name: "whole, with a hole",
			data: runMapData(t, 2*cs, DataRun{IsSparse: true, LengthClusters: 1}, DataRun{StartCluster: runMapFirstFree, LengthClusters: 1}),
			frags: []FileFragment{
				{Length: cs, Sparse: true},
				{StartOffset: at(runMapFirstFree), EndOffset: at(runMapFirstFree) + cs, FileOffset: cs, Length: cs},
			},
		},
		{
			name:  "runs end before the stream",
			data:  runMapData(t, 2*cs, DataRun{StartCluster: runMapFirstFree, LengthClusters: 1}),
			frags: []FileFragment{{StartOffset: at(runMapFirstFree), EndOffset: at(runMapFirstFree) + cs, Length: cs}},
			match: ErrStreamUnaddressable,
		},
		{
			name:  "run past the volume",
			data:  runMapData(t, 2*cs, DataRun{StartCluster: runMapClusters - 1, LengthClusters: 2}),
			frags: []FileFragment{{StartOffset: at(runMapClusters - 1), EndOffset: at(runMapClusters + 1), Length: 2 * cs}},
			match: ErrInvalidCluster,
		},
		{
			name:  "run before the volume",
			data:  runMapData(t, cs, DataRun{StartCluster: -1, LengthClusters: 1}),
			match: ErrInvalidCluster,
		},
		{
			name:  "run length overflows",
			data:  runMapData(t, cs, DataRun{IsSparse: true, LengthClusters: 1 << 62}, DataRun{StartCluster: runMapFirstFree, LengthClusters: 1}),
			match: ErrInvalidDataRun,
		},
		{
			name:  "size past what a stream can hold",
			data:  runMapData(t, 1<<63, DataRun{StartCluster: runMapFirstFree, LengthClusters: 1}),
			match: ErrInvalidDataRun,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			frags, err := runMapFile(t, runMapImage(t, 2, tt.data)).Fragments()
			if tt.match == nil {
				if err != nil {
					t.Fatalf("Fragments of a whole map: %v", err)
				}
			} else if !errors.Is(err, ErrIncompleteFragments) || !errors.Is(err, tt.match) {
				t.Fatalf("Fragments = %+v, %v; want an error matching ErrIncompleteFragments and %v", frags, err, tt.match)
			}
			if tt.frags != nil && !slices.Equal(frags, tt.frags) {
				t.Fatalf("Fragments = %+v, want %+v", frags, tt.frags)
			}
		})
	}
}

// walkSkipFreeCluster is the first cluster past the walk fixture's $MFT.
const walkSkipFreeCluster = 4 + walkSkipRecords/4

// walkSkipFileWithData builds in-use file record entryNum, named after its
// number, holding data as its unnamed $DATA, and si as its
// $STANDARD_INFORMATION, or none when si is nil.
func walkSkipFileWithData(t testing.TB, entryNum uint64, si, data []byte) []byte {
	t.Helper()
	var attrs [][]byte
	if si != nil {
		attrs = append(attrs, si)
	}
	attrs = append(attrs, testFileNameAttr(1, MFTEntryRoot, fmt.Sprintf("f%d", entryNum), NamespaceWin32), data)
	return testRawMFTRecord(t, 1, MFTFlagInUse, 0, attrs...)
}

// reportFragmentsOf returns the fragments a report lists for entryNum.
func reportFragmentsOf(t *testing.T, r *NTFSReport, entryNum uint64) []FileFragment {
	t.Helper()
	for _, f := range r.Files {
		if f.EntryNumber == entryNum {
			return f.Fragments
		}
	}
	t.Fatalf("the report does not list record %d", entryNum)
	return nil
}

// TestReportReportsAnIncompleteFragmentMap covers NTFS-W17 in a report, the one
// walk that builds each file's fragment map itself. A file whose map is
// incomplete is reported as SkipPartialRecord, or refused, and still listed
// with the fragments the run list gives, as the default report lists it. The
// other walks hand the record over, and a caller mapping it gets the error from
// Fragments, so they report nothing.
func TestReportReportsAnIncompleteFragmentMap(t *testing.T) {
	const cs = testClusterSize
	tests := []struct {
		name   string
		runs   []DataRun
		noSI   bool  // the file has lost its $STANDARD_INFORMATION too
		match  error // nil for a whole map
		others error // what the walks that map no fragments report, if anything
	}{
		{name: "whole", runs: []DataRun{{StartCluster: walkSkipFreeCluster, LengthClusters: 2}}},
		{name: "runs end before the stream", runs: []DataRun{{StartCluster: walkSkipFreeCluster, LengthClusters: 1}}, match: ErrStreamUnaddressable},
		{name: "run past the volume", runs: []DataRun{{StartCluster: int64(walkSkipGeometry.totalClusters) - 1, LengthClusters: 2}}, match: ErrInvalidCluster},
		{
			name:   "runs end early and no $STANDARD_INFORMATION",
			runs:   []DataRun{{StartCluster: walkSkipFreeCluster, LengthClusters: 1}},
			noSI:   true,
			match:  ErrInvalidStandardInformation,
			others: ErrInvalidStandardInformation,
		},
	}

	for _, tt := range tests {
		si := testStandardInfoAttr()
		if tt.noSI {
			si = nil
		}
		records := walkSkipRecordSet(t)
		records[walkSkipTarget] = walkSkipFileWithData(t, walkSkipTarget, si,
			buildNonResidentExtent(t, AttrTypeData, 2, 0, 1, tt.runs, 2*cs, 2*cs))
		image := buildWalkSkipImage(t, records)

		for _, w := range walkSkipWalkers() {
			t.Run(tt.name+"/"+w.name, func(t *testing.T) {
				v, err := Open(&mockReaderAt{data: image})
				if err != nil {
					t.Fatalf("Open: %v", err)
				}
				defer v.Close()
				want := w.expect(walkSkipParsable())

				expect := tt.others
				if w.named {
					expect = tt.match
				}

				res := runWalk(v, w, WalkConfig{}, true, nil)
				if res.err != nil || !slices.Equal(res.delivered, want) {
					t.Fatalf("OnSkip walk = %v delivering %v, want nil delivering %v", res.err, res.delivered, want)
				}
				if expect == nil {
					if len(res.skips) != 0 {
						t.Fatalf("OnSkip called %+v, want no calls", res.skips)
					}
					strict := runWalk(v, w, WalkConfig{StopOnReadError: true}, false, nil)
					if strict.err != nil {
						t.Fatalf("StopOnReadError walk: %v", strict.err)
					}
					return
				}
				if len(res.skips) != 1 || res.skips[0].reason != SkipPartialRecord || res.skips[0].entryNum != walkSkipTarget {
					t.Fatalf("OnSkip called %+v, want one partial-record report for record %d", res.skips, walkSkipTarget)
				}
				requireSkipError(t, res.skips[0].err, walkSkipTarget, expect)
				if w.named {
					requireSkipError(t, res.skips[0].err, walkSkipTarget, ErrIncompleteFragments)
					if tt.noSI {
						requireSkipError(t, res.skips[0].err, walkSkipTarget, ErrStreamUnaddressable)
					}
				} else if errors.Is(res.skips[0].err, ErrIncompleteFragments) {
					t.Fatalf("%s reported %v; it maps no fragments", w.name, res.skips[0].err)
				}

				strict := runWalk(v, w, WalkConfig{StopOnReadError: true}, false, nil)
				requireSkipError(t, strict.err, walkSkipTarget, expect)
				requirePrefixBefore(t, strict.delivered, want, walkSkipTarget)
			})
		}

		// The report lists the file with the same fragments either way.
		t.Run(tt.name+"/report content", func(t *testing.T) {
			v, err := Open(&mockReaderAt{data: image})
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			defer v.Close()
			plain, err := v.ReportWithConfig(context.Background(), WalkConfig{})
			if err != nil {
				t.Fatalf("default report: %v", err)
			}
			reported, err := v.ReportWithConfig(context.Background(), WalkConfig{
				OnSkip: func(string, uint64, SkipReason, error) error { return nil },
			})
			if err != nil {
				t.Fatalf("OnSkip report: %v", err)
			}
			got, want := reportFragmentsOf(t, reported, walkSkipTarget), reportFragmentsOf(t, plain, walkSkipTarget)
			if !slices.Equal(got, want) || len(want) == 0 {
				t.Fatalf("OnSkip report lists fragments %+v, the default report %+v; want the same, and some", got, want)
			}
		})
	}
}
