package libntfs

import (
	"errors"
	"testing"
)

// The attributes small enough to read whole, such as an index's $BITMAP, $EA,
// a reparse point and $UpCase, are read by readAttributeValue. Up to v0.3.6 it
// returned whatever it got: a read that failed part-way, or a run list that
// ended before the size the attribute declares, came back as a shorter value
// and no error (NTFS-W14). A $BITMAP read short marks every block past its end
// free.

const (
	attrValueDir    = 8
	attrValueFirst  = 9  // the image cluster holding the $BITMAP's first half
	attrValueSecond = 10 // the image cluster holding its second half
)

// openAttrValueVolume builds a directory whose $BITMAP:$I30 is non-resident,
// mapped by runs and declaring two clusters, every bit set. Reads of the image
// clusters in bad fail.
func openAttrValueVolume(t *testing.T, runs []DataRun, bad ...int) *Volume {
	t.Helper()
	root := testIndexRoot(AttrTypeFileName, CollationFileName, 4096, false, testIndexEnd(noSubNode))
	dir := testRawMFTRecord(t, 1, MFTFlagInUse|MFTFlagDirectory, 0, testStandardInfoAttr(),
		testFileNameAttr(1, MFTEntryRoot, "dir", NamespaceWin32),
		buildNamedResidentAttr(AttrTypeIndexRoot, 2, "$I30", root),
		buildNamedRunsAttr(t, AttrTypeBitmap, 3, "$I30", runs, 2*sdsTestCluster))

	image := buildTestNTFSImageAt(t, map[uint64][]byte{attrValueDir: dir})
	for _, c := range []int{attrValueFirst, attrValueSecond} {
		for i := range sdsTestCluster {
			image[c*sdsTestCluster+i] = 0xFF
		}
	}

	reader := &faultyReaderAt{data: image}
	for _, c := range bad {
		reader.bad = append(reader.bad, [2]int64{int64(c) * sdsTestCluster, int64(c+1) * sdsTestCluster})
	}
	vol, err := Open(reader)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { vol.Close() })
	return vol
}

func TestIndexBitmapIsReadWholeOrNotAtAll(t *testing.T) {
	whole := []DataRun{{StartCluster: attrValueFirst, LengthClusters: 2}}
	// Two runs, so the first is read before the second fails.
	split := []DataRun{{StartCluster: attrValueFirst, LengthClusters: 1}, {StartCluster: attrValueSecond, LengthClusters: 1}}

	tests := []struct {
		name  string
		runs  []DataRun
		bad   []int
		match error // nil when the bitmap must read whole
	}{
		{"healthy", whole, nil, nil},
		{"healthy in two runs", split, nil, nil},
		{"second run unreadable", split, []int{attrValueSecond}, errUnreadableSector},
		{"runs end at the first cluster", []DataRun{{StartCluster: attrValueFirst, LengthClusters: 1}}, nil, ErrStreamUnaddressable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir, err := openAttrValueVolume(t, tt.runs, tt.bad...).Open(attrValueDir)
			if err != nil {
				t.Fatalf("Open(%d): %v", attrValueDir, err)
			}

			bits, err := dir.IndexBitmap("$I30")
			if tt.match == nil {
				if err != nil || len(bits) != 2*sdsTestCluster {
					t.Fatalf("IndexBitmap = %d bytes, %v; want %d bytes", len(bits), err, 2*sdsTestCluster)
				}
				return
			}
			if err == nil {
				t.Fatalf("IndexBitmap = %d bytes and no error, of the %d it declares", len(bits), 2*sdsTestCluster)
			}
			if !errors.Is(err, tt.match) || !errors.Is(err, ErrCorruptIndex) {
				t.Fatalf("IndexBitmap = %v, want it to match %v and ErrCorruptIndex", err, tt.match)
			}
		})
	}
}
