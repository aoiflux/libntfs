package libntfs

import (
	"encoding/binary"
	"errors"
)

// LZX as a WIM archive and a WOF file use it: [MS-PATCH] LZX without its delta
// extensions, over a 32 KiB window, each chunk on its own. It differs from a
// cabinet's in how a block gives its size and in always translating x86 calls.
const (
	lzxChunkSize = 1 << 15

	lzxBlockVerbatim     = 1
	lzxBlockAligned      = 2
	lzxBlockUncompressed = 3
	lzxBlockTypeBits     = 3
	lzxBlockSizeBits     = 16

	lzxOffsetSlots    = 30 // What a 32 KiB window needs
	lzxRecentOffsets  = 3
	lzxFirstMatch     = 256 // Main symbols below this are literal bytes
	lzxLengthHeaders  = 8
	lzxMainSymbols    = lzxFirstMatch + lzxOffsetSlots*lzxLengthHeaders
	lzxLengthSymbols  = 249
	lzxMinMatch       = 2
	lzxAlignedBits    = 3
	lzxAlignedSymbols = 1 << lzxAlignedBits

	// The code that code lengths are themselves written in.
	lzxPreSymbols    = 20
	lzxPreLengthBits = 4
	lzxZeroRun       = 17 // 4 to 19 zeros
	lzxLongZeroRun   = 18 // 20 to 51 zeros
	lzxRepeatRun     = 19 // 4 or 5 of the length that follows
	lzxLengthModulus = 17

	lzxCallOpcode   = 0xE8
	lzxCallFileSize = 12000000 // Fixed in this variant, whatever the file's size
	lzxCallTail     = 10       // No call starting this close to the end is translated
)

var (
	errLZXBlockType  = errors.New("a block has an unknown type")
	errLZXBlockSize  = errors.New("a block's size is 0 or runs past the chunk")
	errLZXOffset     = errors.New("a block sets a recent offset to 0 or past the window")
	errLZXCodeLength = errors.New("a run of code lengths goes past the last symbol")
)

// lzxSlot is what an offset slot stands for: base plus extra bits' value.
type lzxSlot struct{ base, extra int }

var lzxSlots = func() (slots [lzxOffsetSlots]lzxSlot) {
	base := 0
	for i := range slots {
		extra := max(i/2-1, 0)
		slots[i] = lzxSlot{base, extra}
		base += 1 << extra
	}
	return slots
}()

type lzxDecoder struct {
	r      wordBitReader
	recent [lzxRecentOffsets]int

	// Each block gives its code lengths as changes to the block's before it.
	mainLengths   [lzxMainSymbols]uint8
	lengthLengths [lzxLengthSymbols]uint8

	mainCodes, lengthCodes, alignedCodes, preCodes huffmanTable
}

// decode fills dst, at most lzxChunkSize bytes, with the content of the chunk
// src holds, or fails.
func (d *lzxDecoder) decode(dst, src []byte) error {
	d.r = wordBitReader{src: src}
	d.r.start()
	d.recent = [lzxRecentOffsets]int{1, 1, 1}
	clear(d.mainLengths[:])
	clear(d.lengthLengths[:])

	for at := 0; at < len(dst); {
		kind := d.r.take(lzxBlockTypeBits)
		size := lzxChunkSize
		if d.r.take(1) == 0 {
			size = d.r.take(lzxBlockSizeBits)
		}
		if size == 0 || size > len(dst)-at {
			return errLZXBlockSize
		}

		var err error
		switch kind {
		case lzxBlockVerbatim, lzxBlockAligned:
			err = d.compressedBlock(dst[:at+size], at, kind == lzxBlockAligned)
		case lzxBlockUncompressed:
			err = d.uncompressedBlock(dst[at : at+size])
		default:
			err = errLZXBlockType
		}
		if err != nil {
			return err
		}
		if d.r.overrun() {
			return errChunkCutShort
		}
		at += size
	}

	lzxRestoreCalls(dst)
	return nil
}

// compressedBlock decodes a block into dst[at:]; matches may reach back over
// all of dst.
func (d *lzxDecoder) compressedBlock(dst []byte, at int, aligned bool) error {
	if err := d.readCodes(aligned); err != nil {
		return err
	}
	for at < len(dst) {
		symbol, err := d.mainCodes.decode(&d.r)
		if err != nil {
			return err
		}
		if symbol < lzxFirstMatch {
			dst[at] = byte(symbol)
			at++
			continue
		}
		symbol -= lzxFirstMatch

		length := symbol % lzxLengthHeaders
		if length == lzxLengthHeaders-1 {
			more, err := d.lengthCodes.decode(&d.r)
			if err != nil {
				return err
			}
			length += more
		}
		length += lzxMinMatch

		offset, err := d.matchOffset(symbol/lzxLengthHeaders, aligned)
		if err != nil {
			return err
		}
		if err := copyMatch(dst, at, offset, length); err != nil {
			return err
		}
		at += length
	}
	return nil
}

// matchOffset reads the rest of a match's offset, whose slot is known, and
// makes it the most recent one.
func (d *lzxDecoder) matchOffset(slot int, aligned bool) (int, error) {
	if slot < lzxRecentOffsets {
		// The first swaps with the one used; the others do not move down.
		d.recent[0], d.recent[slot] = d.recent[slot], d.recent[0]
		return d.recent[0], nil
	}

	base, extra := lzxSlots[slot].base, lzxSlots[slot].extra
	value := 0
	if aligned && extra >= lzxAlignedBits {
		value = d.r.take(extra-lzxAlignedBits) << lzxAlignedBits
		low, err := d.alignedCodes.decode(&d.r)
		if err != nil {
			return 0, err
		}
		value += low
	} else {
		value = d.r.take(extra)
	}
	offset := base + value - (lzxRecentOffsets - 1)
	d.recent = [lzxRecentOffsets]int{offset, d.recent[0], d.recent[1]}
	return offset, nil
}

// readCodes reads the codes a compressed block starts with.
func (d *lzxDecoder) readCodes(aligned bool) error {
	if aligned {
		var lengths [lzxAlignedSymbols]uint8
		for i := range lengths {
			lengths[i] = uint8(d.r.take(lzxAlignedBits))
		}
		if err := d.alignedCodes.build(lengths[:]); err != nil {
			return err
		}
	}
	for _, lengths := range [][]uint8{
		d.mainLengths[:lzxFirstMatch], d.mainLengths[lzxFirstMatch:], d.lengthLengths[:],
	} {
		if err := d.readLengths(lengths); err != nil {
			return err
		}
	}
	if err := d.mainCodes.build(d.mainLengths[:]); err != nil {
		return err
	}
	return d.lengthCodes.build(d.lengthLengths[:])
}

// readLengths updates lengths by the changes the block gives for them.
func (d *lzxDecoder) readLengths(lengths []uint8) error {
	var pre [lzxPreSymbols]uint8
	for i := range pre {
		pre[i] = uint8(d.r.take(lzxPreLengthBits))
	}
	if err := d.preCodes.build(pre[:]); err != nil {
		return err
	}

	for i := 0; i < len(lengths); {
		symbol, err := d.preCodes.decode(&d.r)
		if err != nil {
			return err
		}
		run, value := 1, uint8(0)
		switch symbol {
		case lzxZeroRun:
			run = 4 + d.r.take(4)
		case lzxLongZeroRun:
			run = 20 + d.r.take(5)
		case lzxRepeatRun:
			run = 4 + d.r.take(1)
			if symbol, err = d.preCodes.decode(&d.r); err != nil {
				return err
			}
			if symbol >= lzxLengthModulus {
				return errLZXCodeLength
			}
			fallthrough
		default:
			value = uint8((int(lengths[i]) + lzxLengthModulus - symbol) % lzxLengthModulus)
		}
		if run > len(lengths)-i {
			return errLZXCodeLength
		}
		for ; run > 0; run-- {
			lengths[i] = value
			i++
		}
	}
	return nil
}

// uncompressedBlock copies a block stored as it is into dst.
func (d *lzxDecoder) uncompressedBlock(dst []byte) error {
	const offsetsSize = 4 * lzxRecentOffsets

	// The block starts at the next word, a whole word on when the bits already
	// end at one. The reader has taken words past that point.
	r := &d.r
	if part := r.held % 16; part != 0 {
		r.skip(part)
	} else {
		r.skip(16)
	}
	if r.overrun() {
		return errChunkCutShort
	}
	at := r.pos - (r.held-r.padded)/8
	if len(r.src)-at < offsetsSize+len(dst) {
		return errChunkCutShort
	}

	for i := range d.recent {
		offset := binary.LittleEndian.Uint32(r.src[at+4*i:])
		if offset == 0 || offset > lzxChunkSize {
			return errLZXOffset
		}
		d.recent[i] = int(offset)
	}
	at += offsetsSize
	at += copy(dst, r.src[at:])
	at += len(dst) % 2 // A pad byte, which Windows leaves out at a chunk's end

	d.r = wordBitReader{src: r.src, pos: min(at, len(r.src))}
	d.r.start()
	return nil
}

// lzxRestoreCalls undoes the translation of x86 calls. The encoder made each
// call's relative target absolute, so that calls to one place look alike, and
// did so to any 0xE8 byte, in a program or not.
func lzxRestoreCalls(data []byte) {
	for i := 0; i < len(data)-lzxCallTail; i++ {
		if data[i] != lzxCallOpcode {
			continue
		}
		operand := data[i+1 : i+5]
		target := int(int32(binary.LittleEndian.Uint32(operand)))
		if target >= -i && target < lzxCallFileSize {
			if target >= 0 {
				target -= i
			} else {
				target += lzxCallFileSize
			}
			binary.LittleEndian.PutUint32(operand, uint32(int32(target)))
		}
		i += len(operand)
	}
}
