package libntfs

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"slices"
	"testing"
)

// xpressChunk builds a chunk of one literal 0, one match of offset 1 whose
// length field continues in tail, and the end mark. codes edits the lengths.
func xpressChunk(tail []byte, codes func([]uint8)) []byte {
	const match = xpressFirstMatch + xpressLongLength
	counts := make([]int, xpressSymbols)
	counts[0], counts[match], counts[xpressFirstMatch] = 1, 1, 1
	lengths := huffmanLengths(counts, 15)
	symbols := huffmanCodes(lengths)
	if codes != nil {
		codes(lengths)
	}
	header := make([]byte, xpressLengthsSize)
	for symbol, l := range lengths {
		header[symbol/2] |= l << (4 * (symbol % 2))
	}
	w := newWordWriter(header)
	w.put(symbols[0], int(lengths[0]))
	w.put(symbols[match], int(lengths[match]))
	w.out = append(w.out, tail...)
	w.put(symbols[xpressFirstMatch], int(lengths[xpressFirstMatch]))
	return w.out
}

func TestXpressMatchLengthForms(t *testing.T) {
	for _, tc := range []struct {
		name string
		tail []byte
		size int
		want error
	}{
		{"in a byte", []byte{200}, 1 + 200 + 18, nil},
		{"in two bytes", []byte{255, 0xE8, 0x03}, 1 + 1000 + 3, nil},
		{"in four bytes", []byte{255, 0, 0, 0xE8, 0x03, 0, 0}, 1 + 1000 + 3, nil},
		{"two bytes, too few", []byte{255, 14, 0}, 1 + 14 + 3, errMatchLength},
		{"four bytes, too few", []byte{255, 0, 0, 1, 0, 0, 0}, 1 + 1 + 3, errMatchLength},
		{"four bytes, far too many", []byte{255, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF}, 4096, errMatchPastEnd},
		{"longer than the chunk", []byte{200}, 100, errMatchPastEnd},
	} {
		var d xpressDecoder
		got := bytes.Repeat([]byte{1}, tc.size)
		if err := d.decode(got, xpressChunk(tc.tail, nil)); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, err, tc.want)
		} else if tc.want == nil && !bytes.Equal(got, make([]byte, tc.size)) {
			t.Errorf("%s: wrong content", tc.name)
		}
	}
}

func TestXpressRejectsDamage(t *testing.T) {
	whole := xpressCompress(noise(t, 100))
	for _, tc := range []struct {
		name string
		src  []byte
		size int
		want error
	}{
		{"empty", nil, 10, errChunkCutShort},
		{"shorter than the code lengths", make([]byte, 255), 10, errChunkCutShort},
		{"no codes", make([]byte, 400), 10, errHuffmanCode},
		{"too many codes", bytes.Repeat([]byte{0x11}, 400), 10, errHuffmanLengths},
		{"cut short", whole[:len(whole)/2+100], 100, errChunkCutShort},
		{"a match with nothing before it", func() []byte {
			counts := make([]int, xpressSymbols)
			counts[xpressFirstMatch], counts[0] = 2, 1
			return xpressRaw(counts, xpressFirstMatch)
		}(), 10, errMatchBeforeData},
		{"length bytes missing", xpressChunk(nil, nil)[:xpressLengthsSize+4], 100, errChunkCutShort},
	} {
		var d xpressDecoder
		if err := d.decode(make([]byte, tc.size), tc.src); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, err, tc.want)
		}
	}
}

// xpressRaw encodes just the given symbols, with codes suiting counts.
func xpressRaw(counts []int, symbols ...int) []byte {
	lengths := huffmanLengths(counts, 15)
	codes := huffmanCodes(lengths)
	header := make([]byte, xpressLengthsSize)
	for symbol, l := range lengths {
		header[symbol/2] |= l << (4 * (symbol % 2))
	}
	w := newWordWriter(header)
	for _, symbol := range symbols {
		w.put(codes[symbol], int(lengths[symbol]))
	}
	return w.out
}

// TestLZXBlocks decodes every mix of block types and sizes, at chunk sizes that
// leave an odd block last and in the middle.
func TestLZXBlocks(t *testing.T) {
	var d lzxDecoder
	mixes := [][]int{
		{lzxBlockVerbatim}, {lzxBlockAligned}, {lzxBlockUncompressed},
		{lzxBlockVerbatim, lzxBlockAligned, lzxBlockUncompressed},
		{lzxBlockUncompressed, lzxBlockVerbatim}, {lzxBlockUncompressed, lzxBlockUncompressed, lzxBlockAligned},
	}
	calls := bytes.Repeat([]byte{0xE8, 0x10, 0x20, 0, 0, 0xE8, 0xF0, 0xFF, 0xFF, 0xFF, 0xE8}, lzxChunkSize)
	for _, size := range []int{1, 2, 9, 10, 11, 12, 1001, lzxChunkSize - 1, lzxChunkSize} {
		for name, plain := range map[string][]byte{
			"mixed": wofContentBytes(size), "text": repeating(size), "calls": calls[:size],
			"all calls": bytes.Repeat([]byte{0xE8}, size), "noise": noise(t, size),
		} {
			for _, mix := range mixes {
				for _, block := range []int{333, 5000, lzxChunkSize} {
					if block == 333 && size > 2000 {
						continue
					}
					got := make([]byte, size)
					if err := d.decode(got, lzxCompress(plain, block, mix...)); err != nil || !bytes.Equal(got, plain) {
						t.Fatalf("%s, %d bytes, blocks %v of %d: %v, differs at %d",
							name, size, mix, block, err, firstDifference(got, plain))
					}
				}
			}
		}
	}
}

// TestLZXCallTranslationBounds checks which targets are translated, as absolute
// values the encoder stored.
func TestLZXCallTranslationBounds(t *testing.T) {
	const at = 100
	for _, tc := range []struct{ stored, want int32 }{
		{0, -at},
		{at, 0},
		{lzxCallFileSize - 1, lzxCallFileSize - 1 - at},
		{lzxCallFileSize, lzxCallFileSize}, // Past the fixed size: left alone
		{-1, lzxCallFileSize - 1},
		{-at, lzxCallFileSize - at},
		{-at - 1, -at - 1}, // Before the chunk: left alone
	} {
		data := make([]byte, 200)
		data[at] = lzxCallOpcode
		WriteUint32LE(data, at+1, uint32(tc.stored))
		lzxRestoreCalls(data)
		if got := int32(ReadUint32LE(data, at+1)); got != tc.want {
			t.Errorf("target stored as %d restored to %d, want %d", tc.stored, got, tc.want)
		}
	}

	for size, want := range map[int]bool{at + 11: true, at + 10: false} {
		data := make([]byte, size)
		data[at] = lzxCallOpcode
		lzxRestoreCalls(data)
		if got := ReadUint32LE(data, at+1) != 0; got != want {
			t.Errorf("a call %d bytes from the end: translated %v, want %v", size-at, got, want)
		}
	}
}

func TestLZXRejectsDamage(t *testing.T) {
	bits := func(put func(e *lzxTestEncoder)) []byte {
		e := &lzxTestEncoder{}
		put(e)
		return append(e.bytes(), make([]byte, 400)...)
	}
	header := func(kind, size uint32) func(e *lzxTestEncoder) {
		return func(e *lzxTestEncoder) { e.put(kind, 3); e.put(0, 1); e.put(size, 16) }
	}
	preLengths := func(e *lzxTestEncoder, symbols ...int) {
		for i := range lzxPreSymbols {
			e.put(uint32(min(1, len(symbols)-min(len(symbols), slices.Index(append(symbols, i), i)))), 4)
		}
	}
	stored := func(offsets ...uint32) []byte {
		b := bits(func(e *lzxTestEncoder) { header(lzxBlockUncompressed, 50)(e); e.put(0, 16-e.bits) })[:4]
		for _, offset := range offsets {
			b = binary.LittleEndian.AppendUint32(b, offset)
		}
		return append(b, make([]byte, 50)...)
	}
	whole := lzxCompress(wofContentBytes(20000), 20000, lzxBlockVerbatim)

	for _, tc := range []struct {
		name string
		src  []byte
		size int
		want error
	}{
		{"empty", nil, 10, errLZXBlockSize},
		{"block type 0", bits(header(0, 10)), 10, errLZXBlockType},
		{"block type 7", bits(header(7, 10)), 10, errLZXBlockType},
		{"block of no bytes", bits(header(lzxBlockVerbatim, 0)), 10, errLZXBlockSize},
		{"block past the chunk", bits(header(lzxBlockVerbatim, 11)), 10, errLZXBlockSize},
		{"default size past the chunk", bits(func(e *lzxTestEncoder) { e.put(lzxBlockVerbatim, 3); e.put(1, 1) }), 10, errLZXBlockSize},
		{"too many codes for code lengths", bits(func(e *lzxTestEncoder) {
			header(lzxBlockVerbatim, 10)(e)
			for range lzxPreSymbols {
				e.put(1, 4)
			}
		}), 10, errHuffmanLengths},
		{"no codes for code lengths", bits(header(lzxBlockVerbatim, 10)), 10, errHuffmanCode},
		{"zeros past the last symbol", bits(func(e *lzxTestEncoder) {
			header(lzxBlockVerbatim, 10)(e)
			preLengths(e, 0, lzxLongZeroRun)
			for range 6 {
				e.put(1, 1)
				e.put(31, 5)
			}
		}), 10, errLZXCodeLength},
		{"repeat of a run", bits(func(e *lzxTestEncoder) {
			header(lzxBlockVerbatim, 10)(e)
			preLengths(e, 0, lzxRepeatRun)
			e.put(1, 1)
			e.put(0, 1)
			e.put(1, 1)
		}), 10, errLZXCodeLength},
		{"recent offset of 0", stored(1, 0, 1), 50, errLZXOffset},
		{"recent offset past the window", stored(1, 1, lzxChunkSize+1), 50, errLZXOffset},
		{"stored block cut short", stored(1, 1, 1)[:60], 50, errChunkCutShort},
		{"cut short", whole[:len(whole)/2], 20000, errChunkCutShort},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var d lzxDecoder
			if err := d.decode(make([]byte, tc.size), tc.src); !errors.Is(err, tc.want) {
				t.Errorf("%v, want %v", err, tc.want)
			}
		})
	}

	// A match reaching back before the chunk, from a stored block's offsets.
	e := &lzxTestEncoder{recent: [3]int{1, 1, 1}, main: make([]uint8, 496), length: make([]uint8, 249)}
	e.block(lzxTestVerbatim, repeating(200), 100, 200)
	var d lzxDecoder
	if err := d.decode(make([]byte, 100), e.bytes()); !errors.Is(err, errMatchBeforeData) {
		t.Errorf("a match before the chunk: %v, want %v", err, errMatchBeforeData)
	}
}

// TestDecodersReuse checks that a failed chunk leaves nothing behind for the
// next one its decoder is given.
func TestDecodersReuse(t *testing.T) {
	d := new(wofDecoder)
	for _, algorithm := range wofAlgorithms {
		plain := wofContentBytes(algorithm.ChunkSize())
		good := wofCompressChunk(algorithm, plain)
		for i := range 50 {
			bad := slices.Clone(good)
			bad[i*len(bad)/50] ^= 0x55
			_ = d.decode(algorithm, make([]byte, len(plain)), bad)
			got := make([]byte, len(plain))
			if err := d.decode(algorithm, got, good); err != nil || !bytes.Equal(got, plain) {
				t.Fatalf("%v: a good chunk after a bad one: %v", algorithm, err)
			}
		}
	}
}

// Chunks fixed as bytes, so the decoders are not only checked by encoders that
// could share their mistakes. xpressVector is ntdll's own encoding of
// vectorText.
const vectorText = "WOF keeps the content in WofCompressedData; the content, compressed, keeps the WOF content."

func TestXpressFixedVector(t *testing.T) {
	src, err := hex.DecodeString(xpressVector)
	if err != nil {
		t.Fatal(err)
	}
	var d xpressDecoder
	got := make([]byte, len(vectorText))
	if err := d.decode(got, src); err != nil || string(got) != vectorText {
		t.Errorf("decoded %q, %v", got, err)
	}
}

const xpressVector = "" +
	"0000000000000000000000000000000003000000000005060000000000600000006006050000005000000050000000005050" +
	"3506655050440545040000000000000000000000000000000000000000000000000000000000000000000000000000000000" +
	"0000000000000000000000000000000000000000000000000000000006000000000000000000000000000000000000000000" +
	"0000000000000000000000000000000000000000000060000000000000000000000000000000000000000000000000000000" +
	"0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000" +
	"000000000000a29c4e303d98aac894a3ea71af092e9db2756dcc1eddfe9c0a2875aeccb2016d7482eec1e544551128477cfc" +
	"0000"
