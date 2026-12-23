package libntfs

import (
	"encoding/binary"
	"errors"
)

const (
	huffmanMaxBits    = 16 // The longest code either WOF format allows
	huffmanLookupBits = 10 // Codes up to this long are found in one step
	huffmanMaxSymbols = 512
)

var (
	errHuffmanLengths = errors.New("the Huffman code lengths describe no prefix code")
	errHuffmanCode    = errors.New("the data holds a Huffman code no symbol has")
)

// huffmanTable decodes a canonical Huffman code of up to huffmanMaxSymbols
// symbols. Its zero value holds no symbols.
type huffmanTable struct {
	// lookup is indexed by the next huffmanLookupBits bits. An entry is a symbol
	// and its code length, or 0 for a longer code or none.
	lookup [1 << huffmanLookupBits]uint16

	// For longer codes: the symbols in code order, and for each length where its
	// codes end, as the first 16 bits past them, and what turns a code into an
	// index of symbols.
	symbols [huffmanMaxSymbols]uint16
	end     [huffmanMaxBits + 1]uint32
	shift   [huffmanMaxBits + 1]int
}

// build sets the table to the code whose symbols have these lengths, 0 meaning
// a symbol is not used. A code that leaves bit patterns unused is accepted,
// since both formats write an empty one where they need no symbol, and decode
// reports a pattern that means nothing.
func (h *huffmanTable) build(lengths []uint8) error {
	var count [huffmanMaxBits + 1]int
	for _, l := range lengths {
		count[l]++
	}
	count[0] = 0

	var next [huffmanMaxBits + 2]int // Index in symbols of each length's first
	code := 0
	for l := 1; l <= huffmanMaxBits; l++ {
		code <<= 1
		h.shift[l] = next[l] - code
		next[l+1] = next[l] + count[l]
		code += count[l]
		if code > 1<<l {
			return errHuffmanLengths
		}
		h.end[l] = uint32(code) << (huffmanMaxBits - l)
	}

	clear(h.lookup[:])
	for symbol, l := range lengths {
		if l == 0 {
			continue
		}
		index := next[l]
		next[l]++
		h.symbols[index] = uint16(symbol)
		if l <= huffmanLookupBits {
			spare := huffmanLookupBits - int(l)
			first := (index - h.shift[l]) << spare
			entry := uint16(symbol)<<4 | uint16(l)
			for i := first; i < first+1<<spare; i++ {
				h.lookup[i] = entry
			}
		}
	}
	return nil
}

// decode reads one symbol from r.
func (h *huffmanTable) decode(r *wordBitReader) (int, error) {
	next := r.bits >> (32 - huffmanMaxBits)
	if entry := h.lookup[next>>(huffmanMaxBits-huffmanLookupBits)]; entry != 0 {
		r.skip(int(entry & 0xF))
		return int(entry >> 4), nil
	}
	for l := huffmanLookupBits + 1; l <= huffmanMaxBits; l++ {
		if next < h.end[l] {
			r.skip(l)
			return int(h.symbols[int(next>>(huffmanMaxBits-l))+h.shift[l]]), nil
		}
	}
	return 0, errHuffmanCode
}

// wordBitReader reads bits, most significant first, from 16-bit little-endian
// words. It holds at least 16 unread bits and takes a word whenever it would
// hold fewer, which XPRESS depends on: bytes read between bits come from right
// after the last word taken.
type wordBitReader struct {
	src    []byte
	pos    int    // Offset in src of the next word or byte
	bits   uint32 // The unread bits, from the top
	held   int    // How many bits are unread
	padded int    // How many of the last bits taken lie past the end of src
}

// start begins reading words at r.pos.
func (r *wordBitReader) start() {
	r.held = 32
	r.bits = r.word() << 16
	r.bits |= r.word()
}

// word takes the next word, or zeros past the end; overrun tells them apart.
func (r *wordBitReader) word() uint32 {
	if len(r.src)-r.pos < 2 {
		r.padded += 16
		return 0
	}
	word := binary.LittleEndian.Uint16(r.src[r.pos:])
	r.pos += 2
	return uint32(word)
}

// skip consumes n bits, at most 16.
func (r *wordBitReader) skip(n int) {
	r.bits <<= n
	r.held -= n
	if r.held < 16 {
		r.bits |= r.word() << (16 - r.held)
		r.held += 16
	}
}

// take consumes n bits, at most 16, and returns them.
func (r *wordBitReader) take(n int) int {
	value := r.bits >> (32 - n)
	r.skip(n)
	return int(value)
}

// overrun reports whether bits past the end of src were consumed.
func (r *wordBitReader) overrun() bool {
	return r.held < r.padded
}
