package libntfs

import (
	"encoding/binary"
	"errors"
	"math"
)

// XPRESS with Huffman coding, [MS-XCA] section 2.2. A chunk is one prefix code
// followed by its data, and a WOF chunk is never long enough to need a second.
const (
	xpressSymbols       = 512
	xpressLengthsSize   = xpressSymbols / 2 // One 4-bit code length for each symbol
	xpressFirstMatch    = 256               // Symbols below this are literal bytes
	xpressMinMatch      = 3
	xpressLongLength    = 15  // A length field that continues in a byte
	xpressLongestInByte = 255 // A byte that continues in two more, or in four after those
)

var (
	errChunkCutShort   = errors.New("the compressed data ends early")
	errMatchBeforeData = errors.New("a match reaches back before the chunk")
	errMatchPastEnd    = errors.New("the data decodes to more than the chunk holds")
	errMatchLength     = errors.New("a match length is not valid")
)

type xpressDecoder struct {
	lengths [xpressSymbols]uint8
	codes   huffmanTable
}

// decode fills dst with the content of the chunk src holds, or fails.
func (d *xpressDecoder) decode(dst, src []byte) error {
	if len(src) < xpressLengthsSize {
		return errChunkCutShort
	}
	for i, pair := range src[:xpressLengthsSize] {
		d.lengths[2*i] = pair & 0xF
		d.lengths[2*i+1] = pair >> 4
	}
	if err := d.codes.build(d.lengths[:]); err != nil {
		return err
	}

	r := wordBitReader{src: src, pos: xpressLengthsSize}
	r.start()
	for at := 0; at < len(dst); {
		symbol, err := d.codes.decode(&r)
		if err != nil {
			return err
		}
		if symbol < xpressFirstMatch {
			dst[at] = byte(symbol)
			at++
			continue
		}

		length := symbol & 0xF
		if length == xpressLongLength {
			if length, err = xpressLongMatch(&r); err != nil {
				return err
			}
		}
		length += xpressMinMatch
		offsetBits := (symbol - xpressFirstMatch) >> 4
		offset := 1<<offsetBits + r.take(offsetBits)

		if err := copyMatch(dst, at, offset, length); err != nil {
			return err
		}
		at += length
	}
	if r.overrun() {
		return errChunkCutShort
	}
	return nil
}

// xpressLongMatch reads the bytes a length field of xpressLongLength continues
// in. They lie between the words of r.
func xpressLongMatch(r *wordBitReader) (int, error) {
	if r.pos >= len(r.src) {
		return 0, errChunkCutShort
	}
	length := int(r.src[r.pos])
	r.pos++
	if length < xpressLongestInByte {
		return length + xpressLongLength, nil
	}
	if len(r.src)-r.pos < 2 {
		return 0, errChunkCutShort
	}
	long := uint32(binary.LittleEndian.Uint16(r.src[r.pos:]))
	r.pos += 2
	if long == 0 {
		// Longer than any WOF chunk needs, but Windows' decoder takes it.
		if len(r.src)-r.pos < 4 {
			return 0, errChunkCutShort
		}
		long = binary.LittleEndian.Uint32(r.src[r.pos:])
		r.pos += 4
	}
	switch {
	case long < xpressLongLength:
		return 0, errMatchLength
	case long > math.MaxUint16:
		return 0, errMatchPastEnd
	}
	return int(long), nil
}

// copyMatch copies length bytes to dst[at:] from offset bytes before it. The two
// may overlap, which repeats the bytes between them.
func copyMatch(dst []byte, at, offset, length int) error {
	if offset <= 0 || offset > at {
		return errMatchBeforeData
	}
	if length > len(dst)-at {
		return errMatchPastEnd
	}
	for from, end := at-offset, at+length; at < end; {
		at += copy(dst[at:end], dst[from:at])
	}
	return nil
}
