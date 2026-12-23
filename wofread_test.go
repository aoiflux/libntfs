package libntfs

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"slices"
	"strings"
	"sync"
	"testing"
)

var wofAlgorithms = []WOFAlgorithm{WOFXpress4K, WOFXpress8K, WOFXpress16K, WOFLZX}

const wofTestStreamCluster = 8 // Where a test volume's compressed stream starts

// wofTestFile describes a WOF-compacted file, record 1 of its volume.
type wofTestFile struct {
	algorithm WOFAlgorithm
	size      uint64
	stream    []byte
}

// image builds the volume, with edit changing the file's attributes if not nil.
func (f wofTestFile) image(t testing.TB, edit func(attrs [][]byte) [][]byte) []byte {
	t.Helper()

	const clusterSize = 4096
	clusters := len(f.stream)/clusterSize + 1
	attrs := [][]byte{
		buildSparseDataAttr(t, 2, 0x7F, clusterSize, f.size),
		buildNamedNonResidentDataAttr(t, 3, WOFCompressedDataStream, wofTestStreamCluster,
			uint64(clusters), clusterSize, uint64(len(f.stream))),
		buildResidentAttr(AttrTypeReparsePoint, 4, buildReparseValue(ReparsePointWOF,
			buildWOFExternalInfo(WOFCurrentVersion, WOFProviderFile, WOFFileProviderCurrentVersion, uint32(f.algorithm)))),
	}
	if edit != nil {
		attrs = edit(attrs)
	}
	geometry := defaultTestGeometry
	geometry.totalClusters = wofTestStreamCluster + clusters + 1
	image := buildTestNTFSImageGeometry(t, geometry, map[uint64][]byte{1: buildTestMFTRecord(t, testRecordOpts{
		flags: MFTFlagInUse, name: "compacted.bin", namespace: NamespaceWin32, extraAttrs: attrs,
	})})
	copy(image[wofTestStreamCluster*clusterSize:], f.stream)
	return image
}

func openWOFTestFile(t testing.TB, r io.ReaderAt, opts Options) *File {
	t.Helper()
	vol, err := OpenWithOptions(r, opts)
	if err != nil {
		t.Fatalf("OpenWithOptions: %v", err)
	}
	t.Cleanup(func() { vol.Close() })
	file, err := vol.Open(1)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	return file
}

func (f wofTestFile) open(t testing.TB) *File {
	t.Helper()
	return openWOFTestFile(t, &mockReaderAt{data: f.image(t, nil)}, Options{})
}

func wofTestFileOf(algorithm WOFAlgorithm, plain []byte) wofTestFile {
	return wofTestFile{algorithm: algorithm, size: uint64(len(plain)), stream: wofStream(algorithm, plain)}
}

// TestWOFReadsContent reads files whose sizes fall on and around chunk
// boundaries, where the offset table and the last chunk's length go wrong.
func TestWOFReadsContent(t *testing.T) {
	for _, algorithm := range wofAlgorithms {
		chunk := algorithm.ChunkSize()
		for _, size := range []int{0, 1, 2, 11, chunk - 1, chunk, chunk + 1, 3*chunk - 1, 3 * chunk, 5*chunk + 777} {
			t.Run(fmt.Sprintf("%v/%d", algorithm, size), func(t *testing.T) {
				want := wofContentBytes(size)
				file := wofTestFileOf(algorithm, want).open(t)

				if got := file.Size(); got != int64(size) {
					t.Fatalf("Size = %d, want %d", got, size)
				}
				got, err := file.ReadAll()
				if err != nil || !bytes.Equal(got, want) {
					t.Fatalf("ReadAll = %d bytes, %v; differs from the content at %d", len(got), err, firstDifference(got, want))
				}
				got, err = io.ReadAll(struct{ io.Reader }{file})
				if err != nil || !bytes.Equal(got, want) {
					t.Fatalf("Read to the end = %d bytes, %v", len(got), err)
				}
				if n, err := file.ReadAt(make([]byte, 8), int64(size)); n != 0 || err != io.EOF {
					t.Errorf("ReadAt at the end = %d, %v; want 0, io.EOF", n, err)
				}
				past := make([]byte, size+10)
				if n, err := file.ReadAt(past, 0); n != size || err != io.EOF || !bytes.Equal(past[:n], want) {
					t.Errorf("ReadAt past the end = %d, %v; want %d, io.EOF", n, err, size)
				}
			})
		}
	}
}

// TestWOFRawChunks reads chunks stored uncompressed, the last one included, and
// between compressed ones.
func TestWOFRawChunks(t *testing.T) {
	for _, algorithm := range wofAlgorithms {
		chunk := algorithm.ChunkSize()
		want := slices.Concat(noise(t, chunk), repeating(chunk), noise(t, chunk/3))
		f := wofTestFileOf(algorithm, want)
		if len(f.stream) < chunk+chunk/3 {
			t.Fatalf("%v: the stream is %d bytes, too few to hold two raw chunks", algorithm, len(f.stream))
		}
		if got, err := f.open(t).ReadAll(); err != nil || !bytes.Equal(got, want) {
			t.Errorf("%v: ReadAll = %d bytes, %v", algorithm, len(got), err)
		}
	}
}

// TestWOFReadAtAnywhere reads random pieces from many goroutines on one File.
func TestWOFReadAtAnywhere(t *testing.T) {
	for _, algorithm := range wofAlgorithms {
		t.Run(algorithm.String(), func(t *testing.T) {
			t.Parallel()
			want := wofContentBytes(5*algorithm.ChunkSize() + 1234)
			file := wofTestFileOf(algorithm, want).open(t)

			var wg sync.WaitGroup
			for worker := range 8 {
				wg.Go(func() {
					rng := rand.New(rand.NewSource(int64(worker)))
					for range 60 {
						offset := rng.Intn(len(want))
						piece := make([]byte, rng.Intn(len(want)-offset)+1)
						if rng.Intn(2) == 0 {
							piece = piece[:min(len(piece), 1+rng.Intn(100))]
						}
						n, err := file.ReadAt(piece, int64(offset))
						if err != nil || n != len(piece) || !bytes.Equal(piece, want[offset:offset+n]) {
							t.Errorf("ReadAt(%d bytes at %d) = %d, %v, or wrong bytes", len(piece), offset, n, err)
							return
						}
					}
				})
			}
			wg.Wait()
		})
	}
}

// countingReaderAt counts the bytes read from offset from on.
type countingReaderAt struct {
	io.ReaderAt
	from int64
	read int64
}

func (r *countingReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if off >= r.from {
		r.read += int64(len(p))
	}
	return r.ReaderAt.ReadAt(p, off)
}

// TestWOFReadsOnlyTheChunksItNeeds checks that a small read costs one chunk.
func TestWOFReadsOnlyTheChunksItNeeds(t *testing.T) {
	const chunk = 8192
	f := wofTestFileOf(WOFXpress8K, noise(t, 40*chunk))
	counter := &countingReaderAt{ReaderAt: &mockReaderAt{data: f.image(t, nil)}, from: wofTestStreamCluster * 4096}
	file := openWOFTestFile(t, counter, Options{})

	counter.read = 0
	if _, err := file.ReadAt(make([]byte, 10), 20*chunk+5); err != nil {
		t.Fatal(err)
	}
	if limit := int64(2 * chunk); counter.read > limit {
		t.Errorf("a 10 byte read took %d bytes of the compressed stream, want at most %d", counter.read, limit)
	}
}

// TestWOFSupportAndWrites checks what a readable WOF file says of itself, and
// that being readable does not make it writable: its unnamed stream is empty,
// and a write there would change nothing a reader sees.
func TestWOFSupportAndWrites(t *testing.T) {
	f := wofTestFileOf(WOFXpress8K, wofContentBytes(20000))
	disk := f.image(t, nil)
	before := slices.Clone(disk)
	file := openWOFTestFile(t, &mockReadWriterAt{data: disk}, Options{})

	support := file.ReadSupport()
	if !support.Readable || !support.WOFCompressed || support.BlockingError != nil {
		t.Errorf("ReadSupport = %+v, want readable and WOF-compressed", support)
	}
	streams := file.Streams()
	if len(streams) != 2 || streams[0].Support != support {
		t.Errorf("Streams = %+v, want the unnamed stream first with the support ReadSupport gives", streams)
	}
	for _, offset := range []int64{0, 9000} {
		n, err := file.WriteAt([]byte("overwrite"), offset)
		if n != 0 || !errors.Is(err, ErrWriteUnsupported) || !errors.Is(err, ErrWOFCompressed) {
			t.Errorf("WriteAt(%d) = %d, %v; want ErrWriteUnsupported and ErrWOFCompressed", offset, n, err)
		}
	}
	if !bytes.Equal(disk, before) {
		t.Error("a refused write changed the volume")
	}

	fragments, err := file.Fragments()
	if err != nil || len(fragments) != 1 || !fragments[0].Sparse {
		t.Errorf("Fragments = %+v, %v; want the unnamed stream's one hole", fragments, err)
	}
	stream, err := file.OpenStream(WOFCompressedDataStream)
	if err != nil {
		t.Fatal(err)
	}
	fragments, err = stream.Fragments()
	if err != nil || len(fragments) != 1 || fragments[0].StartOffset != wofTestStreamCluster*4096 {
		t.Errorf("the compressed stream's Fragments = %+v, %v", fragments, err)
	}
}

// TestWOFStillRefused covers the files whose content cannot be had from the
// volume. They were refused before there was a decoder and must stay so.
func TestWOFStillRefused(t *testing.T) {
	info := func(provider, fileVersion, algorithm uint32) func([][]byte) [][]byte {
		return func(attrs [][]byte) [][]byte {
			attrs[2] = buildResidentAttr(AttrTypeReparsePoint, 4, buildReparseValue(ReparsePointWOF,
				buildWOFExternalInfo(WOFCurrentVersion, provider, fileVersion, algorithm)))
			return attrs
		}
	}
	for _, tc := range []struct {
		name string
		edit func([][]byte) [][]byte
	}{
		{"WIM provider", info(WOFProviderWIM, 1, 0)},
		{"unknown algorithm", info(WOFProviderFile, WOFFileProviderCurrentVersion, 9)},
		{"unknown version", info(WOFProviderFile, 7, 0)},
		{"no compressed stream", func(a [][]byte) [][]byte { return slices.Delete(a, 1, 2) }},
		{"no unnamed stream", func(a [][]byte) [][]byte { return slices.Delete(a, 0, 1) }},
		{"encrypted compressed stream", func(a [][]byte) [][]byte {
			WriteUint16LE(a[1], 12, AttrFlagEncrypted)
			return a
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := wofTestFileOf(WOFXpress4K, wofContentBytes(20000))
			file := openWOFTestFile(t, &mockReadWriterAt{data: f.image(t, tc.edit)}, Options{})
			requireUnreadable(t, file, ErrWOFCompressed, false)
			if support := file.ReadSupport(); !support.WOFCompressed {
				t.Errorf("ReadSupport = %+v, want WOFCompressed", support)
			}
			if _, err := file.WriteAt([]byte("x"), 0); !errors.Is(err, ErrWriteUnsupported) {
				t.Errorf("WriteAt = %v, want ErrWriteUnsupported", err)
			}
		})
	}
}

// TestWOFLostUnnamedStream checks that a WOF file whose record lost its unnamed
// stream is still reported as such a loss, and as a WOF file too.
func TestWOFLostUnnamedStream(t *testing.T) {
	record := buildTestMFTRecord(t, testRecordOpts{
		flags: MFTFlagInUse, name: "lost.bin", namespace: NamespaceWin32, fileNameSize: 20000,
		extraAttrs: [][]byte{buildResidentAttr(AttrTypeReparsePoint, 4, buildReparseValue(ReparsePointWOF,
			buildWOFExternalInfo(WOFCurrentVersion, WOFProviderFile, WOFFileProviderCurrentVersion, 0)))},
	})
	file := openWOFTestFile(t, &mockReaderAt{data: buildTestNTFSImage(t, [][]byte{record})}, Options{})
	requireUnreadable(t, file, ErrWOFCompressed, false)
	requireUnreadable(t, file, ErrDataStreamLost, false)
}

// TestWOFDamageIsNeverContent damages a stream of five chunks at the third, and
// checks that a read gives the two chunks before it and says why it stopped.
func TestWOFDamageIsNeverContent(t *testing.T) {
	const chunks, bad = 5, 2
	for _, algorithm := range wofAlgorithms {
		size := algorithm.ChunkSize()
		want := repeating(chunks * size)
		table := func(s []byte, i int) []byte { return s[4*(i-1):] } // The offset of chunk i
		chunkAt := func(s []byte, i int) int { return 4*(chunks-1) + int(binary.LittleEndian.Uint32(table(s, i))) }

		for _, tc := range []struct {
			name   string
			damage func(s []byte) []byte
		}{
			{"offset going backwards", func(s []byte) []byte {
				binary.LittleEndian.PutUint32(table(s, bad+1), 1)
				return s
			}},
			{"empty chunk", func(s []byte) []byte {
				copy(table(s, bad+1)[:4], table(s, bad)[:4])
				return s
			}},
			{"offset past the stream", func(s []byte) []byte {
				binary.LittleEndian.PutUint32(table(s, bad+1), uint32(len(s)))
				return s
			}},
			{"chunk larger than its content", func(s []byte) []byte {
				at, extra := chunkAt(s, bad+1), make([]byte, size+1)
				for i := bad + 1; i < chunks; i++ {
					binary.LittleEndian.PutUint32(table(s, i), binary.LittleEndian.Uint32(table(s, i))+uint32(len(extra)))
				}
				return slices.Insert(s, at, extra...)
			}},
			{"zeroed chunk", func(s []byte) []byte {
				clear(s[chunkAt(s, bad):chunkAt(s, bad+1)])
				return s
			}},
			{"chunk of ones", func(s []byte) []byte {
				for i := chunkAt(s, bad); i < chunkAt(s, bad+1); i++ {
					s[i] = 0xFF
				}
				return s
			}},
		} {
			t.Run(fmt.Sprintf("%v/%s", algorithm, tc.name), func(t *testing.T) {
				f := wofTestFile{algorithm, uint64(len(want)), tc.damage(wofStream(algorithm, want))}
				file := f.open(t)

				buf := make([]byte, len(want))
				n, err := file.ReadAt(buf, 0)
				if !errors.Is(err, ErrInvalidWOFStream) || !errors.Is(err, ErrWOFCompressed) {
					t.Fatalf("ReadAt = %d, %v; want ErrInvalidWOFStream", n, err)
				}
				if n != bad*size || !bytes.Equal(buf[:n], want[:n]) {
					t.Errorf("ReadAt gave %d bytes, want the %d before the bad chunk", n, bad*size)
				}
				if got, err := file.ReadAll(); got != nil || !errors.Is(err, ErrInvalidWOFStream) {
					t.Errorf("ReadAll = %d bytes, %v; want none and ErrInvalidWOFStream", len(got), err)
				}
				last := make([]byte, 100)
				if n, err := file.ReadAt(last, int64(len(want)-100)); err != nil || !bytes.Equal(last[:n], want[len(want)-100:]) {
					t.Errorf("reading past the damage = %d, %v; want the last chunk's content", n, err)
				}
			})
		}
	}
}

// TestWOFImpossibleSizeRefused checks that a size whose offset table could not
// fit in the stream is refused before anything is allocated for it.
func TestWOFImpossibleSizeRefused(t *testing.T) {
	for _, size := range []uint64{1 << 29, 1 << 40, 1<<63 - 1, 1 << 63, 1<<64 - 1} {
		f := wofTestFile{WOFXpress4K, size, wofStream(WOFXpress4K, repeating(20000))}
		file := f.open(t)
		requireUnreadable(t, file, ErrInvalidWOFStream, false)
	}
}

// TestWOFRandomStreamRefused is the fixture this package had before it could
// decode one: a stream of noise.
func TestWOFRandomStreamRefused(t *testing.T) {
	for _, algorithm := range wofAlgorithms {
		file := wofTestFile{algorithm, 200000, noise(t, 4096)}.open(t)
		if n, err := file.ReadAt(make([]byte, 64), 0); n != 0 || !errors.Is(err, ErrInvalidWOFStream) {
			t.Errorf("%v: ReadAt = %d, %v; want 0, ErrInvalidWOFStream", algorithm, n, err)
		}
	}
}

// TestWOFDiskErrorsKeepTheirType checks that a bad sector is not taken for a
// damaged stream, and that the bytes before it are still delivered.
func TestWOFDiskErrorsKeepTheirType(t *testing.T) {
	const chunk = 4096
	want := noise(t, 6*chunk) // Every chunk is stored raw
	f := wofTestFileOf(WOFXpress4K, want)
	// The table puts chunk 3 across two clusters; the bad one is its alone so far.
	badByte := int64(wofTestStreamCluster*4096 + 4*chunk)
	file := openWOFTestFile(t, &failingReaderAt{data: f.image(t, nil), at: badByte}, Options{})

	buf := make([]byte, len(want))
	n, err := file.ReadAt(buf, 0)
	if !errors.Is(err, errTestDisk) || errors.Is(err, ErrWOFCompressed) {
		t.Fatalf("ReadAt = %d, %v; want the disk's error alone", n, err)
	}
	if n != 3*chunk || !bytes.Equal(buf[:n], want[:n]) {
		t.Errorf("ReadAt gave %d bytes, want the %d before the bad sector", n, 3*chunk)
	}
}

var errTestDisk = errors.New("unreadable sector")

// failingReaderAt fails every read that covers byte at.
type failingReaderAt struct {
	data []byte
	at   int64
}

func (r *failingReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if off <= r.at && r.at < off+int64(len(p)) {
		return copy(p, r.data[off:r.at]), errTestDisk
	}
	return (&mockReaderAt{data: r.data}).ReadAt(p, off)
}

// TestWOFWideOffsets reads near the end of files just below and at 4 GiB, where
// the offset table's entries grow from 4 bytes to 8. The volume is virtual, so
// only the chunk read has to exist.
func TestWOFWideOffsets(t *testing.T) {
	const (
		clusterSize = 4096
		chunkSize   = 32768
		cluster     = 16
	)
	for _, tc := range []struct {
		size  uint64
		entry int
	}{{1<<32 - 1, 4}, {1 << 32, 8}, {1<<32 + 5, 8}} {
		chunks := int((tc.size + chunkSize - 1) / chunkSize)
		lastLen := int(tc.size - uint64(chunks-1)*chunkSize)
		packed := lzxCompress(repeating(chunkSize), chunkSize, lzxTestVerbatim)
		last := repeating(lastLen)

		stream := make([]byte, 0, chunks*(len(packed)+8))
		for i := 1; i < chunks; i++ {
			if tc.entry == 8 {
				stream = binary.LittleEndian.AppendUint64(stream, uint64(i*len(packed)))
			} else {
				stream = binary.LittleEndian.AppendUint32(stream, uint32(i*len(packed)))
			}
		}
		for i := 1; i < chunks; i++ {
			stream = append(stream, packed...)
		}
		stream = append(stream, last...)

		clusters := uint64(len(stream)/clusterSize + 1)
		disk := make([]byte, (cluster+clusters)*clusterSize)
		copy(disk[cluster*clusterSize:], stream)
		vol := &Volume{reader: &mockReaderAt{data: disk}, bytesPerCluster: clusterSize, clusterCount: cluster + clusters}
		entry := &MFTEntry{Flags: MFTFlagInUse, Attributes: []*Attribute{
			{Header: AttributeHeader{Type: AttrTypeData}, NonResident: &NonResidentAttribute{RealSize: tc.size, InitializedSize: tc.size}},
			{Header: AttributeHeader{Type: AttrTypeData}, NonResident: &NonResidentAttribute{
				Name:     WOFCompressedDataStream,
				RealSize: uint64(len(stream)), InitializedSize: uint64(len(stream)),
				DataRuns: []DataRun{{StartCluster: cluster, LengthClusters: clusters}},
			}},
		}}
		file := &File{
			volume: vol, entry: entry, size: tc.size, dataAttr: entry.Attributes[0],
			content: vol.wofContent(entry, buildWOFExternalInfo(WOFCurrentVersion, WOFProviderFile,
				WOFFileProviderCurrentVersion, uint32(WOFLZX))),
		}

		want := append(repeating(chunkSize)[chunkSize-50:], last...)
		got := make([]byte, len(want))
		n, err := file.ReadAt(got, int64(tc.size)-int64(len(want)))
		if err != nil || !bytes.Equal(got[:n], want) {
			t.Errorf("size %d: reading the last %d bytes = %d, %v", tc.size, len(want), n, err)
		}
	}
}

// TestWOFErrorsNameTheChunk checks that damage can be found from its error.
func TestWOFErrorsNameTheChunk(t *testing.T) {
	stream := wofStream(WOFXpress4K, repeating(3*4096))
	clear(stream[8+int(binary.LittleEndian.Uint32(stream)):])
	_, err := wofTestFile{WOFXpress4K, 3 * 4096, stream}.open(t).ReadAll()
	if err == nil || !strings.Contains(err.Error(), "chunk 1") || !strings.Contains(err.Error(), "XPRESS4K") {
		t.Errorf("error %v does not name the chunk and the format", err)
	}
}

// TestWOFReadSeesWrites checks that the chunk a File keeps is dropped when the
// compressed stream is written through another handle.
func TestWOFReadSeesWrites(t *testing.T) {
	want := noise(t, 3*4096) // Stored raw, so a byte written is a byte read
	f := wofTestFileOf(WOFXpress4K, want)
	file := openWOFTestFile(t, &mockReadWriterAt{data: f.image(t, nil)}, Options{})
	piece := make([]byte, 100)
	if _, err := file.ReadAt(piece, 4096); err != nil || !bytes.Equal(piece, want[4096:4196]) {
		t.Fatalf("ReadAt: %v", err)
	}

	stream, err := file.OpenStream(WOFCompressedDataStream)
	if err != nil {
		t.Fatal(err)
	}
	const tableSize = 2 * wofOffsetSize
	if _, err := stream.WriteAt([]byte("changed"), tableSize+4096); err != nil {
		t.Fatalf("WriteAt on the compressed stream: %v", err)
	}
	if _, err := file.ReadAt(piece, 4096); err != nil || !bytes.HasPrefix(piece, []byte("changed")) {
		t.Errorf("ReadAt after the write = %q, %v; want the bytes written", piece[:10], err)
	}
}
