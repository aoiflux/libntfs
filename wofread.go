package libntfs

import (
	"errors"
	"fmt"
	"io"
	"math"
	"sync"
)

// Reading the content of a WOF-compacted file.
//
// The WofCompressedData stream starts with a table of where each chunk but the
// first begins, counted from the table's end. The chunks follow, each decoding
// on its own to the format's chunk size, or to what is left of the file for the
// last. A chunk that compression would not shorten is stored as it is, which
// shows only in its stored size being its full size.
const (
	wofOffsetSize     = 4
	wofWideOffsetSize = 8 // Once the content is too long for 32 bits
	wofOffsetsPerRead = 64
)

// wofSource is where the content of a WOF-compacted file is read from.
type wofSource struct {
	algorithm  WOFAlgorithm
	stream     *Attribute // The WofCompressedData stream
	size       int64      // The content's size
	chunks     int64
	offsetSize int64 // The size of one table entry
	tableSize  int64
	storedSize int64 // The size of all chunks as stored
}

// newWOFSource lays out content of size bytes in stream. A size whose offset
// table and chunks could not fit is refused, so nothing is allocated for one
// that only a damaged record declares.
func newWOFSource(algorithm WOFAlgorithm, stream *Attribute, size uint64) (*wofSource, error) {
	streamSize := attributeSize(stream)
	if size > math.MaxInt64 || streamSize > math.MaxInt64 {
		return nil, fmt.Errorf("%w: it declares %d bytes in a stream of %d", ErrInvalidWOFStream, size, streamSize)
	}
	s := &wofSource{algorithm: algorithm, stream: stream, size: int64(size), offsetSize: wofOffsetSize}
	if size == 0 {
		return s, nil
	}
	if size > math.MaxUint32 {
		s.offsetSize = wofWideOffsetSize
	}
	s.chunks = (s.size-1)/int64(algorithm.ChunkSize()) + 1
	s.tableSize = (s.chunks - 1) * s.offsetSize
	s.storedSize = int64(streamSize) - s.tableSize
	if s.storedSize < s.chunks {
		return nil, fmt.Errorf("%w: %d bytes of content need %d chunks, which cannot fit in a stream of %d bytes",
			ErrInvalidWOFStream, size, s.chunks, streamSize)
	}
	return s, nil
}

// attributeSize is the size of an attribute's value.
func attributeSize(attr *Attribute) uint64 {
	switch {
	case attr.Resident != nil:
		return uint64(len(attr.Resident.Value))
	case attr.NonResident != nil:
		return attr.NonResident.RealSize
	}
	return 0
}

// chunkLen is how many bytes of content chunk i holds.
func (s *wofSource) chunkLen(i int64) int {
	size := int64(s.algorithm.ChunkSize())
	return int(min(size, s.size-i*size))
}

// damaged is an error for chunk i that says why it does not decode.
func (s *wofSource) damaged(i int64, why error) error {
	return fmt.Errorf("%w: %s chunk %d, at byte %d of the content: %w",
		ErrInvalidWOFStream, s.algorithm, i, i*int64(s.algorithm.ChunkSize()), why)
}

// offsets reads where chunks first to last begin, and where last ends. With an
// error it returns those before the one it could not read.
func (s *wofSource) offsets(stream io.ReaderAt, first, last int64) ([]uint64, error) {
	out := make([]uint64, 0, last-first+2)
	if first == 0 {
		out = append(out, 0)
		first = 1
	}
	end := min(last+1, s.chunks-1) // The last entry to read
	var err error
	if first <= end {
		table := make([]byte, (end-first+1)*s.offsetSize)
		var n int
		n, err = readFullAt(stream, table, (first-1)*s.offsetSize)
		for at := 0; at+int(s.offsetSize) <= n; at += int(s.offsetSize) {
			if s.offsetSize == wofWideOffsetSize {
				out = append(out, ReadUint64LE(table, at))
			} else {
				out = append(out, uint64(ReadUint32LE(table, at)))
			}
		}
	}
	if err == nil && last == s.chunks-1 {
		out = append(out, uint64(s.storedSize))
	}
	return out, err
}

// readFullAt reads all of p from r, or says why it could not. A stream ending
// first is an error, never io.EOF, which would end the content early.
func readFullAt(r io.ReaderAt, p []byte, off int64) (int, error) {
	n, err := r.ReadAt(p, off)
	if n == len(p) {
		return n, nil
	}
	if err == nil || errors.Is(err, io.EOF) {
		err = io.ErrUnexpectedEOF
	}
	return n, err
}

// wofDecoder is what decoding a chunk needs. It is reused, since its tables are
// large beside the chunks they decode.
type wofDecoder struct {
	xpress xpressDecoder
	lzx    lzxDecoder
	stored [lzxChunkSize]byte // The largest chunk size
	plain  [lzxChunkSize]byte
}

var wofDecoders = sync.Pool{New: func() any { return new(wofDecoder) }}

func (d *wofDecoder) decode(algorithm WOFAlgorithm, dst, src []byte) error {
	if algorithm == WOFLZX {
		return d.lzx.decode(dst, src)
	}
	return d.xpress.decode(dst, src)
}

// readChunk fills dst with chunk i, stored from start to end.
func (d *wofDecoder) readChunk(s *wofSource, stream io.ReaderAt, dst []byte, i int64, start, end uint64) error {
	switch {
	case end <= start:
		return s.damaged(i, fmt.Errorf("it is stored from %d to %d", start, end))
	case end > uint64(s.storedSize):
		return s.damaged(i, fmt.Errorf("it is stored up to %d, past the %d bytes stored", end, s.storedSize))
	case end-start > uint64(len(dst)):
		return s.damaged(i, fmt.Errorf("it is stored in %d bytes and holds %d", end-start, len(dst)))
	}

	stored := dst
	if compressed := end-start < uint64(len(dst)); compressed {
		stored = d.stored[:end-start]
	}
	if _, err := readFullAt(stream, stored, s.tableSize+int64(start)); err != nil {
		return err
	}
	if len(stored) == len(dst) {
		return nil
	}
	if err := d.decode(s.algorithm, dst, stored); err != nil {
		return s.damaged(i, err)
	}
	return nil
}

// wofChunkCache keeps the content of one chunk. Without it a reader taking
// 4 KiB at a time decodes each LZX chunk eight times over.
type wofChunkCache struct {
	mu     sync.Mutex
	valid  bool
	index  int64
	writes uint64 // Volume.writes when the chunk was read; a later write may have changed it
	data   []byte
}

// copy fills dst from byte from of chunk i, if that is the chunk held.
func (c *wofChunkCache) copy(dst []byte, i int64, from int, writes uint64) (int, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.valid || c.index != i || c.writes != writes {
		return 0, false
	}
	return copy(dst, c.data[from:]), true
}

func (c *wofChunkCache) store(i int64, data []byte, writes uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.valid, c.index, c.writes = true, i, writes
	c.data = append(c.data[:0], data...)
}

// readWOF reads p, which lies within the content, at offset. It returns the
// bytes before the first it could not read, with why.
func (f *File) readWOF(s *wofSource, p []byte, offset int64) (int, error) {
	chunkSize := int64(s.algorithm.ChunkSize())
	first, last := offset/chunkSize, (offset+int64(len(p))-1)/chunkSize
	writes := f.volume.writes.Load() // Before reading, so a write meanwhile shows

	n, held := f.wofChunk.copy(p, first, int(offset%chunkSize), writes)
	if held {
		first++
	}
	if n == len(p) {
		return n, nil
	}

	d := wofDecoders.Get().(*wofDecoder)
	defer wofDecoders.Put(d)
	stream := f.namedStream(s.stream)
	for i := first; n < len(p); {
		bounds, boundsErr := s.offsets(stream, i, min(i+wofOffsetsPerRead-1, last))
		for ; len(bounds) > 1; bounds = bounds[1:] {
			from := int(offset + int64(n) - i*chunkSize)
			size := s.chunkLen(i)
			if whole := from == 0 && len(p)-n >= size; whole {
				if err := d.readChunk(s, stream, p[n:n+size], i, bounds[0], bounds[1]); err != nil {
					return n, err
				}
				n += size
			} else {
				if err := d.readChunk(s, stream, d.plain[:size], i, bounds[0], bounds[1]); err != nil {
					return n, err
				}
				f.wofChunk.store(i, d.plain[:size], writes)
				n += copy(p[n:], d.plain[from:size])
			}
			i++
		}
		if boundsErr != nil {
			return n, boundsErr
		}
	}
	return n, nil
}
