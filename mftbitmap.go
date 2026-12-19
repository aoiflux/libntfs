package libntfs

import (
	"errors"
	"fmt"
)

// The $MFT's own $BITMAP holds one bit per record, set while the record is in
// use. It is the only authority on whether a record that does not parse was
// lost or was never more than free space: a blank record reads the same either
// way, so a walk that guessed would report every free record as damage or pass
// over a lost one as free.

// MFTRecordInUse reports whether the $MFT's own $BITMAP marks record entryNum
// in use. A record past the end of the bitmap is free.
//
// It is what a walk given WalkConfig.StopOnReadError or OnSkip judges a record
// live by. With [Volume.GetMFTEntry] it tells a record's states apart: false is
// free; true with GetMFTEntry succeeding is in use, the entry's SequenceNum
// identifying this use of the record, and partial if its
// [MFTEntry.AttributeListError] is not nil; true with GetMFTEntry failing is in
// use but unreadable.
//
// The bitmap is read on first use and kept for the life of the volume, like
// parsed records. An error matches [ErrInvalidMFTBitmap], or is
// [ErrVolumeClosed].
func (v *Volume) MFTRecordInUse(entryNum uint64) (bool, error) {
	bits, err := v.mftBitmap()
	if err != nil {
		return false, err
	}
	return mftBitmapBit(bits, entryNum), nil
}

// mftBitmapBit reports whether bits marks record entryNum in use. A record past
// the end of the bitmap is free.
func mftBitmapBit(bits []byte, entryNum uint64) bool {
	i := entryNum / 8
	return i < uint64(len(bits)) && bits[i]&(1<<(entryNum%8)) != 0
}

// recordLost reports whether record entryNum, which failed to read with err,
// was lost rather than free: what the $MFT's $BITMAP says, when it is usable.
// Without it, a blank record or one past the run list is presumed never
// written, since nearly every such record on a volume is, and any other
// failure is presumed damage.
func (v *Volume) recordLost(entryNum uint64, err error) bool {
	if bits, bitmapErr := v.mftBitmap(); bitmapErr == nil {
		return mftBitmapBit(bits, entryNum)
	}
	return !errors.Is(err, ErrMFTEntryBlank) && !errors.Is(err, ErrMFTEntryUnaddressable)
}

// mftBitmap returns the $MFT's $BITMAP, loading it on first use. A failure is
// kept, as $UpCase's is, except that a volume closed during the load says
// nothing about the bitmap and is not kept.
func (v *Volume) mftBitmap() ([]byte, error) {
	if v.IsClosed() {
		return nil, ErrVolumeClosed
	}

	v.mftBitmapMu.Lock()
	defer v.mftBitmapMu.Unlock()
	if v.mftBitmapInit {
		return v.mftBitmapBits, v.mftBitmapErr
	}

	bits, err := v.loadMFTBitmap()
	if errors.Is(err, ErrVolumeClosed) {
		return nil, err
	}
	v.mftBitmapBits, v.mftBitmapErr, v.mftBitmapInit = bits, err, true
	return bits, err
}

// loadMFTBitmap reads the $MFT's $BITMAP and checks it can answer for every
// record the $MFT declares.
func (v *Volume) loadMFTBitmap() ([]byte, error) {
	entry, err := v.GetMFTEntry(MFTEntryMFT)
	if err != nil {
		if errors.Is(err, ErrVolumeClosed) {
			return nil, err
		}
		return nil, fmt.Errorf("%w: %w", ErrInvalidMFTBitmap, err)
	}

	attr := entry.FindAttribute(AttrTypeBitmap, "")
	if attr == nil {
		return nil, fmt.Errorf("%w: the $MFT record holds no $BITMAP", ErrInvalidMFTBitmap)
	}

	// Enough for every record a walk visits: those the runs map, and those the
	// $MFT declares past them. Both are capped at what the volume could hold.
	records := max(v.maxMFTEntries(), v.mftDeclared)
	maxBytes := records / 8
	if records%8 != 0 {
		maxBytes++
	}
	bits, err := v.readAttributeValue(attr, int64(maxBytes))
	if err != nil {
		return nil, fmt.Errorf("%w: read: %w", ErrInvalidMFTBitmap, err)
	}

	// A bitmap cut short would make every record past its end look free, which
	// is the silent loss it is here to prevent.
	if covered := uint64(len(bits)) * 8; covered < v.mftDeclared {
		return nil, fmt.Errorf("%w: it covers %d records of the %d the $MFT declares",
			ErrInvalidMFTBitmap, covered, v.mftDeclared)
	}
	// The $MFT's own record is always in use, so a bitmap that says otherwise
	// is not the $MFT's bitmap, or has been zeroed, and every answer would be
	// wrong.
	if !mftBitmapBit(bits, MFTEntryMFT) {
		return nil, fmt.Errorf("%w: it does not mark the $MFT's own record in use", ErrInvalidMFTBitmap)
	}

	return bits, nil
}
