package libntfs

import (
	"errors"
	"io"
	"testing"
)

// A data run can name clusters the image does not hold: a truncated
// acquisition, or a run list that is simply wrong. Up to v0.3.6
// ReadDataRuns handed the reader's io.EOF straight back, File.ReadAt passed it
// on, and File.ReadAll took it for the end of the file, so the caller got a
// file cut short and no error. A stream walk reading through File.ReadAt could
// not tell that from the end of its stream either.

// pastEndTestImage builds the default 16-cluster volume holding file record
// pastEndEntry, whose unnamed $DATA starts at cluster startCluster and runs for
// clusters clusters, over an image cut short after imageClusters, as a
// truncated acquisition is. The runs stay inside the volume: one that leaves it
// is refused before the image is read (NTFS-W19).
func pastEndTestImage(t *testing.T, startCluster, clusters uint64, imageClusters int) *Volume {
	t.Helper()

	const clusterSize = 4096

	record := buildTestMFTRecord(t, testRecordOpts{
		flags:     MFTFlagInUse,
		name:      "cut.bin",
		namespace: NamespaceWin32,
		extraAttrs: [][]byte{
			buildNamedNonResidentDataAttr(t, 2, "", startCluster, clusters, clusterSize, clusters*clusterSize),
		},
	})

	image := buildTestNTFSImageAt(t, map[uint64][]byte{pastEndEntry: record})[:imageClusters*clusterSize]
	vol, err := Open(&mockReaderAt{data: image})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { vol.Close() })

	return vol
}

// pastEndEntry is the file record pastEndTestImage builds.
const pastEndEntry = 30

// pastEndImageClusters is where pastEndTestImage cuts the image of a 16-cluster
// volume, so cluster 15 is the volume's but not the image's.
const pastEndImageClusters = 15

func TestReadAllFailsForRunPastImageEnd(t *testing.T) {
	vol := pastEndTestImage(t, 13, 3, pastEndImageClusters)

	f, err := vol.Open(pastEndEntry)
	if err != nil {
		t.Fatalf("Open(%d): %v", pastEndEntry, err)
	}

	data, err := f.ReadAll()
	if err == nil {
		t.Fatalf("ReadAll = %d of %d bytes and no error, want an error for the clusters past the image",
			len(data), f.Size())
	}

	var ioErr *IOError
	if !errors.As(err, &ioErr) {
		t.Fatalf("ReadAll error = %v, want an *IOError naming where the read fell short", err)
	}
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("ReadAll error = %v, want it to match io.ErrUnexpectedEOF", err)
	}
	if errors.Is(err, io.EOF) {
		t.Errorf("ReadAll error = %v still matches io.EOF, which a reader takes for the end of the file", err)
	}
}

func TestReadAtPastImageEndIsNotEndOfFile(t *testing.T) {
	vol := pastEndTestImage(t, 13, 3, pastEndImageClusters)

	f, err := vol.Open(pastEndEntry)
	if err != nil {
		t.Fatalf("Open(%d): %v", pastEndEntry, err)
	}

	// The first two clusters are in the image; the read runs off its end.
	buf := make([]byte, 3*4096)
	n, err := f.ReadAt(buf, 0)
	if errors.Is(err, io.EOF) || err == nil {
		t.Fatalf("ReadAt = %d bytes, %v; want an error that is not io.EOF, since the file goes on", n, err)
	}
	if n != 2*4096 {
		t.Errorf("ReadAt read %d bytes before failing, want the %d the image holds", n, 2*4096)
	}
}

func TestReadAllWithinImageIsUnchanged(t *testing.T) {
	vol := pastEndTestImage(t, 12, 4, runMapClusters)

	f, err := vol.Open(pastEndEntry)
	if err != nil {
		t.Fatalf("Open(%d): %v", pastEndEntry, err)
	}

	data, err := f.ReadAll()
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if int64(len(data)) != f.Size() {
		t.Fatalf("ReadAll = %d bytes, want %d", len(data), f.Size())
	}
}
