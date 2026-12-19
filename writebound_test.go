package libntfs

import (
	"bytes"
	"errors"
	"math"
	"testing"
)

// An in-place write follows a run list as a read does. Up to this release
// nothing bounded it by the volume: a damaged run list sent a write past the
// volume's last cluster, which on a partitioned disk is the next partition. A
// write that failed part way had also already written its first runs, so a
// refused write still changed the volume (NTFS-W20).

const (
	writeBoundClusterSize = 8 // bytes; small, so a test sees every byte
	writeBoundClusters    = 4 // the volume's clusters
	writeBoundBeyond      = 4 // clusters the backend holds past the volume
)

// writeBoundVolume is a writable volume of writeBoundClusters clusters over a
// backend that goes on for writeBoundBeyond clusters more, as a disk goes on
// past a partition. Every byte of the volume is zero and every byte past it is
// foreignByte.
func writeBoundVolume() (*Volume, *mockReadWriterAt) {
	backend := &mockReadWriterAt{data: make([]byte, (writeBoundClusters+writeBoundBeyond)*writeBoundClusterSize)}
	copy(backend.data[writeBoundClusters*writeBoundClusterSize:],
		bytes.Repeat([]byte{foreignByte}, writeBoundBeyond*writeBoundClusterSize))
	return &Volume{
		reader:          backend,
		writer:          backend,
		bytesPerCluster: writeBoundClusterSize,
		clusterCount:    writeBoundClusters,
	}, backend
}

// TestWriteDataRunsStaysInTheVolume covers NTFS-W20: a write whose runs cannot
// all be written is refused before any byte is written, and no write reaches
// past the volume.
func TestWriteDataRunsStaysInTheVolume(t *testing.T) {
	const size = 2 * writeBoundClusterSize

	for _, tt := range []struct {
		name  string
		runs  []DataRun
		match error
	}{
		{"a run reaching past the volume", []DataRun{{StartCluster: 3, LengthClusters: 2}}, ErrInvalidCluster},
		{"a run wholly past the volume", []DataRun{{StartCluster: 1, LengthClusters: 1}, {StartCluster: 5, LengthClusters: 1}}, ErrInvalidCluster},
		{"a negative start cluster", []DataRun{{StartCluster: 1, LengthClusters: 1}, {StartCluster: -1, LengthClusters: 1}}, ErrInvalidDataRun},
		{"a run length that overflows", []DataRun{{StartCluster: 1, LengthClusters: 1}, {StartCluster: 2, LengthClusters: math.MaxUint64}}, ErrInvalidDataRun},
		{"runs ending before the write does", []DataRun{{StartCluster: 1, LengthClusters: 1}}, ErrStreamUnaddressable},
		{"a sparse run part way", []DataRun{{StartCluster: 1, LengthClusters: 1}, {IsSparse: true, LengthClusters: 1}}, ErrWriteUnsupported},
	} {
		t.Run(tt.name, func(t *testing.T) {
			vol, backend := writeBoundVolume()
			before := bytes.Clone(backend.data)

			n, err := vol.WriteDataRuns(tt.runs, 0, bytes.Repeat([]byte{'W'}, size))
			if n != 0 || !errors.Is(err, tt.match) {
				t.Fatalf("WriteDataRuns = %d bytes, %v; want 0 bytes and an error matching %v", n, err, tt.match)
			}
			if !bytes.Equal(backend.data, before) {
				t.Fatalf("a refused write changed the disk:\n got %x\nwant %x", backend.data, before)
			}
		})
	}
}

// TestWriteDataRunsInsideTheVolumeIsUnchanged pins the healthy case NTFS-W20
// must leave alone: runs inside the volume are written in order.
func TestWriteDataRunsInsideTheVolumeIsUnchanged(t *testing.T) {
	vol, backend := writeBoundVolume()

	runs := []DataRun{{StartCluster: 3, LengthClusters: 1}, {StartCluster: 0, LengthClusters: 1}}
	n, err := vol.WriteDataRuns(runs, 4, []byte("ABCDEFGH"))
	if n != 8 || err != nil {
		t.Fatalf("WriteDataRuns = %d bytes, %v; want 8 and no error", n, err)
	}
	if got := string(backend.data[3*writeBoundClusterSize+4 : 4*writeBoundClusterSize]); got != "ABCD" {
		t.Fatalf("the end of cluster 3 holds %q, want %q", got, "ABCD")
	}
	if got := string(backend.data[:4]); got != "EFGH" {
		t.Fatalf("the start of cluster 0 holds %q, want %q", got, "EFGH")
	}
}

// TestFileWriteAtStaysInTheVolume covers NTFS-W20 through File.WriteAt on an
// opened image: a $DATA whose second cluster lies past the volume is refused,
// and neither the cluster inside the volume nor the one past it changes.
func TestFileWriteAtStaysInTheVolume(t *testing.T) {
	const lastCluster = runMapClusters - 1
	image := runMapImage(t, 1,
		runMapData(t, 2*testClusterSize, DataRun{StartCluster: lastCluster, LengthClusters: 2}))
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

	n, err := f.WriteAt(bytes.Repeat([]byte{'W'}, 2*testClusterSize), 0)
	if n != 0 || !errors.Is(err, ErrInvalidCluster) {
		t.Fatalf("WriteAt = %d bytes, %v; want 0 bytes and an error matching ErrInvalidCluster", n, err)
	}
	if !bytes.Equal(backend.data, before) {
		t.Fatal("a refused write changed the image")
	}
}
