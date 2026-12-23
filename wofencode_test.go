package libntfs

import (
	"encoding/binary"
	"math/rand"
	"slices"
	"testing"
)

// Test-only encoders for the formats a WOF file's chunks use. They exist to
// build fixtures, so they favour covering the format over compressing well.

// lzToken is a literal, or a match when length is not 0.
type lzToken struct {
	literal        byte
	length, offset int
}

// lzParse splits data into literals and matches of 3 to maxLen bytes.
func lzParse(data []byte, maxLen int) []lzToken {
	var tokens []lzToken
	last := map[[3]byte]int{}
	for pos := 0; pos < len(data); {
		length, offset := 0, 0
		if pos+3 <= len(data) {
			key := [3]byte(data[pos:])
			if at, ok := last[key]; ok {
				for pos+length < len(data) && length < maxLen && data[at+length] == data[pos+length] {
					length++
				}
				offset = pos - at
			}
			last[key] = pos
		}
		if length < 3 {
			tokens = append(tokens, lzToken{literal: data[pos]})
			pos++
			continue
		}
		tokens = append(tokens, lzToken{length: length, offset: offset})
		pos += length
	}
	return tokens
}

// huffmanLengths returns code lengths of at most limit bits for the symbols
// counts uses. A lone symbol is given a partner, since one code is no code.
func huffmanLengths(counts []int, limit int) []uint8 {
	counts = slices.Clone(counts)
	used := 0
	for _, n := range counts {
		if n > 0 {
			used++
		}
	}
	for i := 0; used == 1 && i < len(counts); i++ {
		if counts[i] == 0 {
			counts[i] = 1
			used++
		}
	}

	for {
		type node struct{ count, left, right int }
		var nodes []node
		var open []int
		leaf := map[int]int{}
		for sym, n := range counts {
			if n > 0 {
				leaf[len(nodes)] = sym
				open = append(open, len(nodes))
				nodes = append(nodes, node{n, -1, -1})
			}
		}
		for len(open) > 1 {
			slices.SortStableFunc(open, func(a, b int) int { return nodes[a].count - nodes[b].count })
			nodes = append(nodes, node{nodes[open[0]].count + nodes[open[1]].count, open[0], open[1]})
			open = append(open[2:], len(nodes)-1)
		}
		lengths, deepest := make([]uint8, len(counts)), 0
		var walk func(n, depth int)
		walk = func(n, depth int) {
			if nodes[n].left < 0 {
				lengths[leaf[n]] = uint8(depth)
				deepest = max(deepest, depth)
				return
			}
			walk(nodes[n].left, depth+1)
			walk(nodes[n].right, depth+1)
		}
		if len(open) == 1 {
			walk(open[0], 0)
		}
		if deepest <= limit {
			return lengths
		}
		for i, n := range counts {
			if n > 0 {
				counts[i] = n/2 + 1
			}
		}
	}
}

// huffmanCodes returns the canonical codes of lengths.
func huffmanCodes(lengths []uint8) []uint32 {
	codes := make([]uint32, len(lengths))
	code := uint32(0)
	for l := uint8(1); l <= 16; l++ {
		for sym, have := range lengths {
			if have == l {
				codes[sym] = code
				code++
			}
		}
		code <<= 1
	}
	return codes
}

// wordWriter writes bits, most significant first, into 16-bit little-endian
// words that a decoder holding two of them reads ahead of the bytes between.
type wordWriter struct {
	out   []byte
	words []int // Where each reserved word lies in out
	bits  int
}

func newWordWriter(prefix []byte) *wordWriter {
	w := &wordWriter{out: prefix}
	w.reserve()
	w.reserve()
	return w
}

func (w *wordWriter) reserve() {
	w.words = append(w.words, len(w.out))
	w.out = append(w.out, 0, 0)
}

func (w *wordWriter) put(value uint32, count int) {
	for i := count - 1; i >= 0; i-- {
		if value>>i&1 != 0 {
			at := w.words[w.bits/16]
			word := binary.LittleEndian.Uint16(w.out[at:]) | 1<<(15-w.bits%16)
			binary.LittleEndian.PutUint16(w.out[at:], word)
		}
		w.bits++
		if w.bits > 16*(len(w.words)-1) {
			w.reserve()
		}
	}
}

// xpressCompress encodes one chunk as [MS-XCA] XPRESS Huffman.
func xpressCompress(data []byte) []byte {
	const endOfData = 256
	tokens := lzParse(data, len(data))
	symbol := func(tok lzToken) int {
		if tok.length == 0 {
			return int(tok.literal)
		}
		return 256 + log2(tok.offset)<<4 + min(tok.length-3, 15)
	}
	counts := make([]int, 512)
	counts[endOfData]++
	for _, tok := range tokens {
		counts[symbol(tok)]++
	}
	lengths := huffmanLengths(counts, 15)
	codes := huffmanCodes(lengths)

	header := make([]byte, 256)
	for sym, l := range lengths {
		header[sym/2] |= l << (4 * (sym % 2))
	}
	w := newWordWriter(header)
	for _, tok := range tokens {
		sym := symbol(tok)
		w.put(codes[sym], int(lengths[sym]))
		if tok.length == 0 {
			continue
		}
		if extra := tok.length - 18; extra >= 255 {
			w.out = append(w.out, 255)
			w.out = binary.LittleEndian.AppendUint16(w.out, uint16(tok.length-3))
		} else if extra >= 0 {
			w.out = append(w.out, byte(extra))
		}
		n := log2(tok.offset)
		w.put(uint32(tok.offset-1<<n), n)
	}
	w.put(codes[endOfData], int(lengths[endOfData]))
	return w.out
}

func log2(n int) int {
	l := 0
	for n > 1 {
		n >>= 1
		l++
	}
	return l
}

const (
	lzxTestVerbatim     = 1
	lzxTestAligned      = 2
	lzxTestUncompressed = 3
	lzxTestChunk        = 32768
)

// lzxCompress encodes one chunk of the WIM form of LZX as blocks of at most
// blockSize bytes, taking the block types in turn.
func lzxCompress(data []byte, blockSize int, types ...int) []byte {
	data = lzxTranslateCalls(data)
	e := &lzxTestEncoder{recent: [3]int{1, 1, 1}, main: make([]uint8, 496), length: make([]uint8, 249)}
	for i, start := 0, 0; start < len(data); i++ {
		end := min(start+blockSize, len(data))
		e.block(types[i%len(types)], data, start, end)
		start = end
	}
	return e.bytes()
}

// lzxTranslateCalls makes the targets of x86 calls absolute, as an encoder does
// before compressing.
func lzxTranslateCalls(data []byte) []byte {
	const fileSize = 12000000
	data = slices.Clone(data)
	for i := 0; i < len(data)-10; i++ {
		if data[i] != 0xE8 {
			continue
		}
		rel := int(int32(binary.LittleEndian.Uint32(data[i+1:])))
		if rel >= -i && rel < fileSize {
			abs := rel + i
			if abs >= fileSize {
				abs = rel - fileSize
			}
			binary.LittleEndian.PutUint32(data[i+1:], uint32(int32(abs)))
		}
		i += 4
	}
	return data
}

type lzxTestEncoder struct {
	out          []byte
	word         uint32
	bits         int
	recent       [3]int
	main, length []uint8
}

func (e *lzxTestEncoder) put(value uint32, count int) {
	for i := count - 1; i >= 0; i-- {
		e.word = e.word<<1 | value>>i&1
		if e.bits++; e.bits == 16 {
			e.out = binary.LittleEndian.AppendUint16(e.out, uint16(e.word))
			e.word, e.bits = 0, 0
		}
	}
}

func (e *lzxTestEncoder) bytes() []byte {
	if e.bits > 0 {
		e.put(0, 16-e.bits)
	}
	return e.out
}

func (e *lzxTestEncoder) block(kind int, data []byte, start, end int) {
	e.put(uint32(kind), 3)
	if end-start == lzxTestChunk {
		e.put(1, 1)
	} else {
		e.put(0, 1)
		e.put(uint32(end-start), 16)
	}

	if kind == lzxTestUncompressed {
		e.put(0, 16-e.bits) // A whole word when already aligned
		for _, offset := range e.recent {
			e.out = binary.LittleEndian.AppendUint32(e.out, uint32(offset))
		}
		e.out = append(e.out, data[start:end]...)
		if (end-start)%2 != 0 && end < len(data) {
			e.out = append(e.out, 0) // Windows leaves it out at a chunk's end
		}
		return
	}

	type item struct{ main, length, slot, extra int }
	var items []item
	mainCounts, lengthCounts, alignedCounts := make([]int, 496), make([]int, 249), make([]int, 8)
	pos := start
	for _, tok := range lzParseWindow(data, start, end, 257) {
		if tok.length == 0 {
			items = append(items, item{int(tok.literal), -1, 0, 0})
			mainCounts[tok.literal]++
			pos++
			continue
		}
		pos += tok.length
		it := item{length: -1}
		if i := slices.Index(e.recent[:], tok.offset); i >= 0 {
			it.slot = i
			e.recent[0], e.recent[i] = e.recent[i], e.recent[0]
		} else {
			value := tok.offset + 2
			for it.slot = 3; it.slot+1 < 30 && testSlotBase(it.slot+1) <= value; it.slot++ {
			}
			it.extra = value - testSlotBase(it.slot)
			e.recent = [3]int{tok.offset, e.recent[0], e.recent[1]}
		}
		if tok.length >= 9 {
			it.length = tok.length - 9
			lengthCounts[it.length]++
		}
		it.main = 256 + it.slot<<3 + min(tok.length-2, 7)
		mainCounts[it.main]++
		if testSlotBits(it.slot) >= 3 {
			alignedCounts[it.extra&7]++
		}
		items = append(items, it)
	}

	aligned := huffmanLengths(alignedCounts, 7)
	if kind == lzxTestAligned {
		for _, l := range aligned {
			e.put(uint32(l), 3)
		}
	}
	mainLengths, lengthLengths := huffmanLengths(mainCounts, 16), huffmanLengths(lengthCounts, 16)
	e.lengths(e.main[:256], mainLengths[:256])
	e.lengths(e.main[256:], mainLengths[256:])
	e.lengths(e.length, lengthLengths)
	mainCodes, lengthCodes, alignedCodes := huffmanCodes(mainLengths), huffmanCodes(lengthLengths), huffmanCodes(aligned)

	for _, it := range items {
		e.put(mainCodes[it.main], int(mainLengths[it.main]))
		if it.length >= 0 {
			e.put(lengthCodes[it.length], int(lengthLengths[it.length]))
		}
		if it.main < 256 {
			continue
		}
		if n := testSlotBits(it.slot); kind == lzxTestAligned && n >= 3 {
			e.put(uint32(it.extra>>3), n-3)
			e.put(alignedCodes[it.extra&7], int(aligned[it.extra&7]))
		} else {
			e.put(uint32(it.extra), n)
		}
	}
}

// lengths writes next as differences from prev, using the run symbols where
// they apply, and leaves next in prev.
func (e *lzxTestEncoder) lengths(prev, next []uint8) {
	type item struct{ sym, extra, bits, repeated int }
	var items []item
	for i := 0; i < len(next); {
		run := 1
		for i+run < len(next) && next[i+run] == next[i] {
			run++
		}
		delta := int(prev[i]+17-next[i]) % 17
		switch {
		case next[i] == 0 && run >= 20:
			run = min(run, 51)
			items = append(items, item{18, run - 20, 5, -1})
		case next[i] == 0 && run >= 4:
			run = min(run, 19)
			items = append(items, item{17, run - 4, 4, -1})
		case run >= 4:
			run = min(run, 5)
			items = append(items, item{19, run - 4, 1, delta})
		default:
			run = 1
			items = append(items, item{delta, 0, 0, -1})
		}
		i += run
	}
	counts := make([]int, 20)
	for _, it := range items {
		counts[it.sym]++
		if it.repeated >= 0 {
			counts[it.repeated]++
		}
	}
	lengths := huffmanLengths(counts, 15)
	codes := huffmanCodes(lengths)
	for _, l := range lengths {
		e.put(uint32(l), 4)
	}
	for _, it := range items {
		e.put(codes[it.sym], int(lengths[it.sym]))
		e.put(uint32(it.extra), it.bits)
		if it.repeated >= 0 {
			e.put(codes[it.repeated], int(lengths[it.repeated]))
		}
	}
	copy(prev, next)
}

func testSlotBits(slot int) int {
	if slot < 4 {
		return 0
	}
	return slot/2 - 1
}

func testSlotBase(slot int) int {
	base := 0
	for i := range slot {
		base += 1 << testSlotBits(i)
	}
	return base
}

// lzParseWindow is lzParse over data[start:end], with matches reaching back to
// the start of data.
func lzParseWindow(data []byte, start, end, maxLen int) []lzToken {
	pos := 0
	var tokens []lzToken
	for _, tok := range lzParse(data[:end], maxLen) {
		size := max(tok.length, 1)
		from := max(pos, start)
		pos += size
		switch left := pos - from; {
		case left <= 0:
		case left >= 2 && tok.length != 0:
			tokens = append(tokens, lzToken{length: left, offset: tok.offset})
		default:
			tokens = append(tokens, lzToken{literal: data[from]})
		}
	}
	return tokens
}

// wofCompressChunk encodes one chunk with algorithm.
func wofCompressChunk(algorithm WOFAlgorithm, chunk []byte) []byte {
	if algorithm == WOFLZX {
		return lzxCompress(chunk, 12000, lzxTestVerbatim, lzxTestAligned, lzxTestUncompressed)
	}
	return xpressCompress(chunk)
}

// wofStream builds the WofCompressedData stream of plain: the offset table, then
// the chunks, each stored raw when encoding it saves nothing.
func wofStream(algorithm WOFAlgorithm, plain []byte) []byte {
	var table, chunks []byte
	for start := 0; start < len(plain); start += algorithm.ChunkSize() {
		chunk := plain[start:min(start+algorithm.ChunkSize(), len(plain))]
		if start > 0 {
			table = binary.LittleEndian.AppendUint32(table, uint32(len(chunks)))
		}
		if packed := wofCompressChunk(algorithm, chunk); len(packed) < len(chunk) {
			chunk = packed
		}
		chunks = append(chunks, chunk...)
	}
	return append(table, chunks...)
}

// wofContentBytes is n bytes of what these formats treat differently: text,
// x86 calls, long runs and noise.
func wofContentBytes(n int) []byte {
	rng := rand.New(rand.NewSource(int64(n) + 1))
	var out []byte
	for len(out) < n {
		switch rng.Intn(5) {
		case 0, 1:
			out = append(out, repeating(100+rng.Intn(900))...)
		case 2:
			for range 100 {
				out = append(out, 0xE8)
				out = binary.LittleEndian.AppendUint32(out, uint32(rng.Intn(40000)-20000))
				out = append(out, byte(rng.Intn(4)))
			}
		case 3:
			out = append(out, make([]byte, rng.Intn(2000))...)
		case 4:
			noise := make([]byte, rng.Intn(1500))
			rng.Read(noise)
			out = append(out, noise...)
		}
	}
	return out[:n]
}

func noise(t testing.TB, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	rand.New(rand.NewSource(int64(n))).Read(b)
	return b
}
