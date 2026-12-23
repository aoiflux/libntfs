package libntfs

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"testing"
)

// fuzzChunkDecoder checks what every chunk decoder promises on any input: it
// ends, does not panic, writes only to dst, and gives the same answer again
// from a decoder that has been used.
func fuzzChunkDecoder(t *testing.T, decode func(dst, src []byte) error, src []byte, size int) {
	t.Helper()
	const guard = 0xA5
	buf := bytes.Repeat([]byte{guard}, size+64)
	original := bytes.Clone(src)

	err := decode(buf[:size:size], src)
	if !bytes.Equal(buf[size:], bytes.Repeat([]byte{guard}, 64)) {
		t.Fatal("the decoder wrote past the chunk")
	}
	if !bytes.Equal(src, original) {
		t.Fatal("the decoder changed its input")
	}
	again := bytes.Repeat([]byte{^byte(guard)}, size)
	if errAgain := decode(again, src); !errors.Is(errAgain, err) {
		t.Fatalf("decoding again gave %v, first %v", errAgain, err)
	}
	if err == nil && !bytes.Equal(buf[:size], again) {
		t.Fatal("bytes of the chunk were left unwritten, or decoding is not repeatable")
	}
}

func FuzzDecompressXpress(f *testing.F) {
	for _, size := range []int{1, 100, 4096, 16384} {
		f.Add(xpressCompress(wofContentBytes(size)), uint16(size))
	}
	f.Add([]byte{}, uint16(10))
	f.Add(xpressChunk([]byte{255, 0, 0, 0xE8, 0x03, 0, 0}, nil), uint16(1004))
	f.Fuzz(func(t *testing.T, src []byte, size uint16) {
		var d xpressDecoder
		fuzzChunkDecoder(t, d.decode, src, int(size%16385))
	})
}

func FuzzDecompressLZX(f *testing.F) {
	for _, size := range []int{1, 100, 9000, lzxChunkSize} {
		plain := wofContentBytes(size)
		f.Add(lzxCompress(plain, lzxChunkSize, lzxBlockVerbatim), uint16(size))
		f.Add(lzxCompress(plain, 700, lzxBlockAligned, lzxBlockUncompressed, lzxBlockVerbatim), uint16(size))
	}
	f.Add([]byte{}, uint16(10))
	f.Fuzz(func(t *testing.T, src []byte, size uint16) {
		var d lzxDecoder
		fuzzChunkDecoder(t, d.decode, src, int(size)%(lzxChunkSize+1))
	})
}

// FuzzWOFChunkTable gives a file any size over any offset table. Whatever they
// say, a source is laid out within its stream or refused, and the bounds of a
// chunk come one for each chunk asked for.
func FuzzWOFChunkTable(f *testing.F) {
	f.Add(uint64(20000), uint8(WOFXpress4K), wofStream(WOFXpress4K, repeating(20000)), uint16(0))
	f.Add(uint64(1<<32), uint8(WOFLZX), make([]byte, 100), uint16(3))
	f.Add(uint64(1<<64-1), uint8(WOFXpress8K), []byte{}, uint16(1))
	f.Fuzz(func(t *testing.T, size uint64, format uint8, stream []byte, chunk uint16) {
		algorithm := WOFAlgorithm(format % 4)
		s, err := newWOFSource(algorithm, &Attribute{Resident: &ResidentAttribute{Value: stream}}, size)
		if err != nil {
			if !errors.Is(err, ErrInvalidWOFStream) {
				t.Fatalf("refused with %v, want ErrInvalidWOFStream", err)
			}
			return
		}
		if size == 0 {
			return
		}
		if s.tableSize < 0 || s.storedSize < s.chunks || s.tableSize+s.storedSize != int64(len(stream)) {
			t.Fatalf("%d bytes laid out as %+v in a stream of %d", size, s, len(stream))
		}
		if got := (s.chunks-1)*int64(algorithm.ChunkSize()) + int64(s.chunkLen(s.chunks-1)); got != s.size {
			t.Fatalf("the chunks hold %d bytes, want %d", got, s.size)
		}
		first := int64(chunk) % s.chunks
		last := min(first+wofOffsetsPerRead-1, s.chunks-1)
		bounds, err := s.offsets(bytes.NewReader(stream), first, last)
		if err != nil || int64(len(bounds)) != last-first+2 {
			t.Fatalf("offsets(%d, %d) = %d bounds, %v", first, last, len(bounds), err)
		}
	})
}

// FuzzReadWOF damages a whole file's stream. A read may fail, but then it says
// so with ErrInvalidWOFStream, and any way of reading gives the same bytes.
func FuzzReadWOF(f *testing.F) {
	for _, algorithm := range wofAlgorithms {
		stream := wofStream(algorithm, wofContentBytes(2*algorithm.ChunkSize()+100))
		f.Add(uint8(algorithm), uint32(2*algorithm.ChunkSize()+100), stream, uint16(5000), uint16(300))
		f.Add(uint8(algorithm), uint32(1), []byte{1}, uint16(0), uint16(1))
		f.Add(uint8(algorithm), uint32(1), []byte{}, uint16(0), uint16(0))
	}
	f.Fuzz(func(t *testing.T, format uint8, size uint32, stream []byte, offset, length uint16) {
		if size > 1<<18 || len(stream) > 1<<18 {
			return
		}
		algorithm := WOFAlgorithm(format % 4)
		entry := &MFTEntry{Flags: MFTFlagInUse, Attributes: []*Attribute{
			{Header: AttributeHeader{Type: AttrTypeData}, NonResident: &NonResidentAttribute{RealSize: uint64(size)}},
			{Header: AttributeHeader{Type: AttrTypeData}, Resident: &ResidentAttribute{Name: WOFCompressedDataStream, Value: stream}},
		}}
		vol := &Volume{reader: &mockReaderAt{}, bytesPerCluster: 4096}
		file := &File{
			volume: vol, entry: entry, size: uint64(size), dataAttr: entry.Attributes[0],
			content: vol.wofContent(entry, buildWOFExternalInfo(WOFCurrentVersion, WOFProviderFile,
				WOFFileProviderCurrentVersion, uint32(algorithm))),
		}

		whole := make([]byte, size)
		n, err := file.ReadAt(whole, 0)
		switch {
		case err == nil || errors.Is(err, io.EOF):
			if n != int(size) {
				t.Fatalf("ReadAt = %d of %d bytes with %v", n, size, err)
			}
		case !errors.Is(err, ErrInvalidWOFStream):
			t.Fatalf("ReadAt failed with %v, want ErrInvalidWOFStream", err)
		case n%algorithm.ChunkSize() != 0 || n >= int(size):
			t.Fatalf("ReadAt stopped at %d of %d, not before a chunk", n, size)
		}

		if refused := file.content.blockingError(); refused != nil {
			if got, err := file.ReadAt(nil, int64(offset)); got != 0 || !errors.Is(err, refused) {
				t.Fatalf("ReadAt of no bytes of a refused file = %d, %v, want %v", got, err, refused)
			}
			return
		}
		if piece := make([]byte, length); int(offset)+len(piece) <= n {
			if got, err := file.ReadAt(piece, int64(offset)); got != len(piece) || err != nil && err != io.EOF ||
				!bytes.Equal(piece, whole[offset:int(offset)+got]) {
				t.Fatalf("ReadAt(%d bytes at %d) = %d, %v, or not what the whole read gave", length, offset, got, err)
			}
		}
	})
}

// BenchmarkReadWOF reads a 4 MiB file through the pieces callers use.
func BenchmarkReadWOF(b *testing.B) {
	const size = 4 << 20
	text := wofContentBytes(1 << 17)
	plain := bytes.Repeat(text, size/len(text))
	for _, algorithm := range wofAlgorithms {
		stream := wofStream(algorithm, plain[:len(text)])
		if algorithm.ChunkSize()*4 <= len(text) {
			stream = repeatWOFStream(algorithm, stream, len(text), size/len(text))
		}
		entry := &MFTEntry{Flags: MFTFlagInUse, Attributes: []*Attribute{
			{Header: AttributeHeader{Type: AttrTypeData}, NonResident: &NonResidentAttribute{RealSize: size}},
			{Header: AttributeHeader{Type: AttrTypeData}, Resident: &ResidentAttribute{Name: WOFCompressedDataStream, Value: stream}},
		}}
		vol := &Volume{reader: &mockReaderAt{}, bytesPerCluster: 4096}
		open := func() *File {
			return &File{volume: vol, entry: entry, size: size, dataAttr: entry.Attributes[0],
				content: vol.wofContent(entry, buildWOFExternalInfo(1, WOFProviderFile, 1, uint32(algorithm)))}
		}
		for _, piece := range []int{4 << 10, 32 << 10, 1 << 20} {
			b.Run(fmt.Sprintf("%v/sequential-%dK", algorithm, piece>>10), func(b *testing.B) {
				b.SetBytes(size)
				b.ReportAllocs()
				buf := make([]byte, piece)
				for b.Loop() {
					n, err := io.CopyBuffer(struct{ io.Writer }{io.Discard}, struct{ io.Reader }{open()}, buf)
					if n != size || err != nil {
						b.Fatal(n, err)
					}
				}
			})
		}
		b.Run(fmt.Sprintf("%v/random-4K", algorithm), func(b *testing.B) {
			b.SetBytes(4096)
			b.ReportAllocs()
			file, buf, at := open(), make([]byte, 4096), int64(0)
			for b.Loop() {
				if _, err := file.ReadAt(buf, at%(size-4096)); err != nil {
					b.Fatal(err)
				}
				at += 1234567
			}
		})
	}
}

// repeatWOFStream lays out the chunks of stream, which hold size bytes, times
// times over, sparing the benchmark a slow test encoder.
func repeatWOFStream(algorithm WOFAlgorithm, stream []byte, size, times int) []byte {
	chunks := size / algorithm.ChunkSize()
	bounds := []int{0}
	for i := range chunks - 1 {
		bounds = append(bounds, int(binary.LittleEndian.Uint32(stream[4*i:])))
	}
	data := stream[4*(chunks-1):]
	var table []byte
	for i := 1; i < chunks*times; i++ {
		table = binary.LittleEndian.AppendUint32(table, uint32(i/chunks*len(data)+bounds[i%chunks]))
	}
	return append(table, bytes.Repeat(data, times)...)
}
