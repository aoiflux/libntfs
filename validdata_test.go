package libntfs

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

// A non-resident attribute records a valid data length, InitializedSize,
// alongside its size. Windows reads every byte past it as zero without looking
// at the disk: the clusters there were allocated but never written, so they
// still hold whatever was there before, possibly another file's data. Up to
// this release libntfs read those clusters and returned their old bytes as the
// file's content. A write there was no better: it reported success, but the
// bytes it wrote lie past the valid data length, where Windows does not read
// them (NTFS-W21).

// validDataLength is how many bytes of a validDataFile stream are valid: all of
// its first cluster and a little of the second, so a read can straddle the
// boundary inside a cluster.
const validDataLength = testClusterSize + 100

// validDataExtent is runMapData with a valid data length of initialized.
func validDataExtent(t testing.TB, real, initialized uint64, runs ...DataRun) []byte {
	t.Helper()
	attr := runMapData(t, real, runs...)
	WriteUint64LE(attr, 56, initialized)
	return attr
}

// validDataImage holds a two-cluster file over clusters 12 and 13 whose valid
// data ends validDataLength bytes in.
func validDataImage(t testing.TB) []byte {
	t.Helper()
	return runMapImage(t, 0, validDataExtent(t, 2*testClusterSize, validDataLength,
		DataRun{StartCluster: runMapFirstFree, LengthClusters: 2}))
}

// wantValidData is what Windows reads from validDataImage's file: cluster 12's
// bytes, then cluster 13's up to the valid data length, then zeros.
func wantValidData() []byte {
	want := make([]byte, 2*testClusterSize)
	copy(want, bytes.Repeat([]byte{runMapFirstFree}, testClusterSize))
	copy(want[testClusterSize:validDataLength], bytes.Repeat([]byte{runMapFirstFree + 1}, validDataLength-testClusterSize))
	return want
}

// TestReadsPastValidDataLengthAreZeros covers NTFS-W21 for File reads.
func TestReadsPastValidDataLengthAreZeros(t *testing.T) {
	f := runMapFile(t, validDataImage(t))
	want := wantValidData()

	data, err := f.ReadAll()
	if err != nil || !bytes.Equal(data, want) {
		t.Fatalf("ReadAll = %d bytes, %v; want %d bytes, zero past the valid data length at %d, and no error",
			len(data), err, len(want), validDataLength)
	}

	for _, tt := range []struct {
		name   string
		offset int64
		length int
	}{
		{"straddling the valid data length", validDataLength - 8, 16},
		{"wholly past it", validDataLength + 8, 16},
		{"to the end of the file", testClusterSize, testClusterSize},
	} {
		got := make([]byte, tt.length)
		n, err := f.ReadAt(got, tt.offset)
		if err != nil && !errors.Is(err, io.EOF) {
			t.Fatalf("ReadAt %s: %v", tt.name, err)
		}
		if !bytes.Equal(got[:n], want[tt.offset:tt.offset+int64(n)]) || n != tt.length {
			t.Fatalf("ReadAt %s = %d bytes %x; want %x", tt.name, n, got[:n], want[tt.offset:tt.offset+int64(tt.length)])
		}
	}
}

// TestCompressedReadsPastValidDataLengthAreZeros covers NTFS-W21 for a
// compressed stream, which is read a compression unit at a time: a unit past
// the valid data length decompressed its old clusters into the content.
func TestCompressedReadsPastValidDataLengthAreZeros(t *testing.T) {
	const (
		clusterSize = uint32(512)
		unitShift   = uint16(4)
		unitBytes   = 8192
		valid       = unitBytes + 100 // into the second unit
	)
	vol, attr, plain := buildCompressedStream(t, clusterSize, unitShift, []compressedUnit{
		{plain: repeating(unitBytes)},
		{plain: repeating(unitBytes)},
	})
	attr.NonResident.InitializedSize = valid
	file := &File{volume: vol, size: uint64(len(plain)), dataAttr: attr}

	want := bytes.Clone(plain)
	clear(want[valid:])
	data, err := file.ReadAll()
	if err != nil || !bytes.Equal(data, want) {
		t.Fatalf("ReadAll = %d bytes, %v; want %d bytes, zero past the valid data length at %d", len(data), err, len(want), valid)
	}
}

// TestValidDataLengthKeepsTheRunsCheck checks that NTFS-W21 does not hide
// NTFS-W18: runs that end before the stream does are damage whatever the valid
// data length, so reading past them still fails rather than reading zeros.
func TestValidDataLengthKeepsTheRunsCheck(t *testing.T) {
	f := runMapFile(t, runMapImage(t, 0, validDataExtent(t, 2*testClusterSize, 100,
		DataRun{StartCluster: runMapFirstFree, LengthClusters: 1})))

	data, err := f.ReadAll()
	requireRunsEndError(t, "ReadAll", len(data), err)
}

// TestAttributeValuePastValidDataLengthIsZeros covers NTFS-W21 for the reader
// behind every non-resident attribute value: a $BITMAP or $ATTRIBUTE_LIST read
// past its valid data length took stale clusters for its content.
func TestAttributeValuePastValidDataLengthIsZeros(t *testing.T) {
	vol := openTestVolume(t, validDataImage(t), Options{})
	attr := &Attribute{NonResident: &NonResidentAttribute{
		RealSize:        2 * testClusterSize,
		AllocatedSize:   2 * testClusterSize,
		InitializedSize: validDataLength,
		DataRuns:        []DataRun{{StartCluster: runMapFirstFree, LengthClusters: 2}},
	}}

	got, err := vol.readAttributeValue(attr, 2*testClusterSize)
	if err != nil || !bytes.Equal(got, wantValidData()) {
		t.Fatalf("readAttributeValue = %d bytes, %v; want %d bytes, zero past %d", len(got), err, 2*testClusterSize, validDataLength)
	}
}

// TestWritePastValidDataLengthIsRefused covers NTFS-W21 for writes. A write
// past the valid data length would need that length raised, which an in-place
// write does not do, so its bytes would never read back; it is refused whole,
// before anything is written. A write below it still goes through.
func TestWritePastValidDataLengthIsRefused(t *testing.T) {
	backend := &mockReadWriterAt{data: validDataImage(t)}
	vol, err := OpenWithOptions(backend, Options{})
	if err != nil {
		t.Fatalf("OpenWithOptions: %v", err)
	}
	t.Cleanup(func() { vol.Close() })
	f, err := vol.Open(runMapEntry)
	if err != nil {
		t.Fatalf("Open(%d): %v", runMapEntry, err)
	}

	for _, tt := range []struct {
		name   string
		offset int64
	}{
		{"straddling the valid data length", validDataLength - 2},
		{"wholly past it", validDataLength + 8},
	} {
		before := bytes.Clone(backend.data)
		n, err := f.WriteAt([]byte("WXYZ"), tt.offset)
		if n != 0 || !errors.Is(err, ErrWriteUnsupported) {
			t.Fatalf("WriteAt %s = %d bytes, %v; want 0 bytes and an error matching ErrWriteUnsupported", tt.name, n, err)
		}
		if !bytes.Equal(backend.data, before) {
			t.Fatalf("WriteAt %s changed the image", tt.name)
		}
	}

	if n, err := f.WriteAt([]byte("WXYZ"), validDataLength-4); n != 4 || err != nil {
		t.Fatalf("WriteAt below the valid data length = %d bytes, %v; want 4 and no error", n, err)
	}
	got := make([]byte, 4)
	if _, err := f.ReadAt(got, validDataLength-4); err != nil || string(got) != "WXYZ" {
		t.Fatalf("reading the write back = %q, %v; want %q", got, err, "WXYZ")
	}
}
