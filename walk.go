package libntfs

import (
	"context"
	"errors"
	"sync"
)

// Walking the MFT is the one place in this library where concurrency clearly
// pays. Every record is parsed independently, the reads go through an
// io.ReaderAt — which is safe for concurrent use by contract — and a full walk
// over a large volume is the longest operation the library performs.
//
// # The guarantee
//
// A parallel walk delivers exactly what a sequential one delivers, in the same
// order. Records are parsed on several goroutines but handed to the callback one
// at a time, in ascending entry order, from a single goroutine. The callback
// therefore needs no locking of its own and sees no interleaving, and a caller
// can turn workers up or down without changing results.
//
// That ordering is not free — a record parsed early waits for its predecessors —
// but it is what makes parallelism a tuning decision rather than a semantic one.
//
// # Degrading
//
// Every path here collapses to the sequential one. WorkersSequential, a volume
// too small to be worth splitting, or a machine reporting one CPU all run the
// walk on the calling goroutine with no goroutines started and no channels
// allocated.

// SkipReason names why a walk did not deliver a live MFT record whole; see
// WalkConfig.OnSkip. The type, and SkipReadError's value, are those of libfat
// and libxfat, so a caller of all three maps them once. A caller should treat a
// reason it does not know as damage, since later releases may add reasons.
//
// There is no reason for a record visited twice. An MFT walk visits each record
// once, and a file with several hard links is one record holding several
// $FILE_NAMEs, so it is delivered once.
type SkipReason string

const (
	// SkipReadError: the record's bytes could not be read. err matches *IOError.
	SkipReadError SkipReason = "read-error"
	// SkipUnaddressable: the $MFT's run list does not locate the record, which
	// lies in a sparse run or past the runs (see [MFTRunCoverageError]), so
	// nothing was read. err matches [ErrMFTEntryUnaddressable].
	SkipUnaddressable SkipReason = "unaddressable"
	// SkipCorruptRecord: the record was read but does not parse: it is blank
	// ([ErrMFTEntryBlank]), marked BAAD ([ErrMFTEntryBAAD]), or its signature,
	// header sizes or attributes are invalid. [Volume.WalkFiles] and
	// [Volume.ReportWithConfig], which file each record under its name, also
	// report a record one of whose $FILE_NAMEs does not parse, since any path
	// they gave it would be a guess; err then matches [ErrInvalidAttribute].
	// [Volume.WalkMFT] reads no names and delivers such a record.
	SkipCorruptRecord SkipReason = "corrupt-record"
	// SkipTornRecord: the record's update sequence check failed, which is how a
	// write interrupted part way through a record looks. err matches
	// [ErrUpdateSequence].
	SkipTornRecord SkipReason = "torn-record"
	// SkipPartialRecord: the record parsed, but its $ATTRIBUTE_LIST could not be
	// resolved in full, so attributes held in its extension records are
	// missing. err is its [MFTEntry.AttributeListError] and matches
	// [ErrIncompleteAttributeList]. It is the one reason that still delivers the
	// record, to the walk's callback right after OnSkip returns nil, holding
	// what could be read.
	SkipPartialRecord SkipReason = "partial-record"
)

// mftWalkBatch is a contiguous run of parsed records on its way to the callback.
//
// Records travel in batches rather than singly because per-record handoff does
// not pay for itself: parsing costs a few microseconds and a send, a receive,
// and a reorder-map insert per record cost more. Measured on a real volume,
// per-record handoff made the parallel walk ~25% slower than the sequential one.
//
// first is carried explicitly rather than inferred from arrival order, because
// batches arrive out of order and the reorder buffer is keyed on it.
type mftWalkBatch struct {
	first   uint64
	entries []mftWalkEntry
}

// mftWalkEntry is one record within a batch. A record that failed to parse is
// carried with its error so the delivering goroutine can apply the same
// deliver, report or refuse rule the sequential walk uses.
type mftWalkEntry struct {
	entryNum uint64
	entry    *MFTEntry
	err      error
}

// EachMFTEntryContext walks every parsable MFT record in ascending order,
// stopping early if ctx is cancelled.
//
// It is [Volume.EachMFTEntry] with cancellation. Unallocated, bad, and
// unparsable records are skipped rather than reported, since a walk over a whole
// volume routinely meets them; a closed volume stops the walk. If fn returns an
// error, iteration stops and that error is returned.
func (v *Volume) EachMFTEntryContext(ctx context.Context, fn func(entryNum uint64, e *MFTEntry) error) error {
	return v.WalkMFT(ctx, WalkConfig{Workers: WorkersSequential}, fn)
}

// WalkMFT walks every parsable MFT record, parsing on a bounded pool of workers
// and delivering to fn in ascending entry order.
//
// The zero WalkConfig runs the walk single-threaded, which is the right default
// for a volume backed by a file handle. Set Workers to [WorkersAuto] to take a
// count from the machine, or to a count of your own.
//
// fn is called from one goroutine at a time and in order, so it needs no
// synchronisation of its own, and a parallel walk produces exactly the sequence
// a sequential one does. Returning an error from fn stops the walk, shuts the
// pool down, and returns that error. Cancelling ctx does the same and returns
// the context's error.
//
// By default a record that cannot be read or parsed is passed over silently,
// since a walk over a whole volume routinely meets free records that read as
// blank. Set cfg.StopOnReadError to fail instead at the first live record the
// walk cannot deliver whole, or cfg.OnSkip to be told of each one; both judge a
// record live by the $MFT's own $BITMAP, so free records stay silent, and both
// also visit the records the $MFT declares past the end of its run list (see
// [MFTRunCoverageError]), so a live one there is reported as
// [SkipUnaddressable] rather than never visited.
//
// The entries handed to fn come from the volume's cache and are shared with
// every other caller. Treat them as read-only.
func (v *Volume) WalkMFT(ctx context.Context, cfg WalkConfig, fn func(entryNum uint64, e *MFTEntry) error) error {
	return v.walkMFT(ctx, cfg, nil, fn)
}

// walkMFT is WalkMFT for the walks built on it. pathOf, when not nil, gives the
// path a parsed record is delivered under, for OnSkip to report.
func (v *Volume) walkMFT(ctx context.Context, cfg WalkConfig, pathOf func(entryNum uint64) string,
	fn func(entryNum uint64, e *MFTEntry) error,
) error {
	if ctx == nil {
		ctx = context.Background()
	}

	count, err := v.MFTEntryCount()
	if err != nil {
		return err
	}

	w := &mftWalk{cfg: cfg, pathOf: pathOf, fn: fn}
	if w.guaranteed() {
		// Loaded before anything is delivered: without it the walk can keep
		// neither promise, and a caller should not have acted on part of a
		// walk that then fails for a reason no record caused.
		if w.bitmap, err = v.mftBitmap(); err != nil {
			return err
		}
	}

	if count > 0 {
		normalized := cfg.normalize(count)
		if normalized.parallel() {
			err = v.walkMFTParallel(ctx, count, normalized, w)
		} else {
			err = v.walkMFTSequential(ctx, count, w)
		}
		if err != nil {
			return err
		}
	}

	if w.guaranteed() {
		return w.reportPastRuns(ctx, count, v.mftDeclared)
	}
	return nil
}

// mftWalk is one walk's rule for what fn sees and what is reported or refused
// in its place. The sequential and parallel walks both deliver through it, so
// they cannot disagree.
type mftWalk struct {
	cfg    WalkConfig
	bitmap []byte // The $MFT $BITMAP; nil unless guaranteed
	// pathOf gives the path a parsed record is delivered under, and is nil for
	// a walk that delivers no paths. A walk that does needs every record's
	// names, so it also counts a lost $FILE_NAME as damage.
	pathOf func(entryNum uint64) string
	fn     func(entryNum uint64, e *MFTEntry) error
}

// guaranteed reports whether the walk must account for every live record.
func (w *mftWalk) guaranteed() bool {
	return w.cfg.guaranteed()
}

// deliver hands record entryNum to fn, or reports or refuses it instead. entry
// is nil when err, the reason the record could not be had, is not.
func (w *mftWalk) deliver(entryNum uint64, entry *MFTEntry, err error) error {
	if err != nil {
		// A closed volume ends the walk; anything else concerns one record.
		if errors.Is(err, ErrVolumeClosed) {
			return err
		}
		if !w.guaranteed() || !mftBitmapBit(w.bitmap, entryNum) {
			return nil
		}
		return w.skip("", entryNum, skipReasonFor(err), err)
	}

	// A free record that parses, such as a deleted file, is delivered as it
	// always was, whatever its names or $ATTRIBUTE_LIST: its extension records
	// may long since have been reused.
	if w.guaranteed() && mftBitmapBit(w.bitmap, entryNum) {
		if w.pathOf != nil {
			if nameErr := fileNameError(entry); nameErr != nil {
				return w.skip("", entryNum, SkipCorruptRecord, wrapMFTError(entryNum, "parse file name", nameErr))
			}
		}
		if listErr := entry.AttributeListError(); listErr != nil {
			path := ""
			if w.pathOf != nil {
				path = w.pathOf(entryNum)
			}
			if err := w.skip(path, entryNum, SkipPartialRecord, listErr); err != nil {
				return err
			}
		}
	}

	return w.fn(entryNum, entry)
}

// skip reports one live record the walk cannot deliver whole, or under
// StopOnReadError fails the walk with err, which names the record.
func (w *mftWalk) skip(path string, entryNum uint64, reason SkipReason, err error) error {
	if w.cfg.StopOnReadError {
		return err
	}
	return w.cfg.OnSkip(path, entryNum, reason, err)
}

// reportPastRuns reports the live records in [count, declared): those the $MFT
// declares but its run list does not map, so no read reaches them. Without
// this, a run list cut short hid them from every walk with nothing said.
func (w *mftWalk) reportPastRuns(ctx context.Context, count, declared uint64) error {
	for entryNum := count; entryNum < declared; entryNum++ {
		if !mftBitmapBit(w.bitmap, entryNum) {
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := w.skip("", entryNum, SkipUnaddressable, errMFTEntryPastRuns(entryNum)); err != nil {
			return err
		}
	}
	return nil
}

// skipReasonFor classifies why a record could not be had. The order matters: a
// record the run list does not locate was never read, and one that could not be
// read was never parsed, so neither can be torn or corrupt.
func skipReasonFor(err error) SkipReason {
	var ioErr *IOError
	switch {
	case errors.Is(err, ErrMFTEntryUnaddressable):
		return SkipUnaddressable
	case errors.As(err, &ioErr):
		return SkipReadError
	case errors.Is(err, ErrUpdateSequence):
		return SkipTornRecord
	default:
		return SkipCorruptRecord
	}
}

// walkMFTSequential is the reference implementation. The parallel walk must
// produce the same sequence this does.
func (v *Volume) walkMFTSequential(ctx context.Context, count uint64, w *mftWalk) error {
	for entryNum := uint64(0); entryNum < count; entryNum++ {
		if err := ctx.Err(); err != nil {
			return err
		}

		entry, err := v.GetMFTEntry(entryNum)
		if err := w.deliver(entryNum, entry, err); err != nil {
			return err
		}
	}

	return nil
}

// walkMFTParallel parses on a worker pool and delivers in order.
//
// The shape is a fixed set of workers pulling batches of entry numbers off one
// channel and pushing parsed batches onto another, with the calling goroutine
// reordering and invoking the callback. Workers are bounded by the
// configuration, every goroutine is joined before returning, and cancelling the
// context unblocks all of them.
func (v *Volume) walkMFTParallel(ctx context.Context, count uint64, cfg WalkConfig, w *mftWalk) error {
	// Cancelling this on the way out is what guarantees no worker outlives the
	// call, whether the walk finished, the callback failed, or the caller's
	// context was cancelled.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	batchSize := uint64(cfg.BatchSize)

	work := make(chan uint64, cfg.Workers)
	results := make(chan mftWalkBatch, cfg.Workers*cfg.QueueDepth)

	var feeder sync.WaitGroup

	// Feeder: hands out the first entry number of each batch until the range is
	// exhausted or the walk is cancelled. It owns the work channel and is its
	// only closer.
	feeder.Add(1)
	go func() {
		defer feeder.Done()
		defer close(work)

		for first := uint64(0); first < count; first += batchSize {
			select {
			case work <- first:
			case <-ctx.Done():
				return
			}
		}
	}()

	// Workers: parse batches. Reads go through io.ReaderAt, which is safe for
	// concurrent use, and the MFT cache is mutex-guarded, so no worker state is
	// shared beyond that.
	var parsers sync.WaitGroup
	for i := 0; i < cfg.Workers; i++ {
		parsers.Add(1)
		go func() {
			defer parsers.Done()

			for first := range work {
				last := first + batchSize
				if last > count {
					last = count
				}

				batch := mftWalkBatch{
					first:   first,
					entries: make([]mftWalkEntry, 0, last-first),
				}

				for entryNum := first; entryNum < last; entryNum++ {
					entry, err := v.GetMFTEntry(entryNum)
					batch.entries = append(batch.entries, mftWalkEntry{
						entryNum: entryNum,
						entry:    entry,
						err:      err,
					})
				}

				select {
				case results <- batch:
				case <-ctx.Done():
					return
				}
			}
		}()
	}

	// The results channel outlives the workers, so exactly one goroutine closes
	// it once they have all finished.
	go func() {
		parsers.Wait()
		close(results)
	}()

	err := deliverInOrder(ctx, results, count, batchSize, w.deliver)

	// Unblock anything still parked on a send, then join before returning so no
	// goroutine outlives the call.
	cancel()
	for range results {
		// Drain so a worker blocked on send can observe the cancellation.
	}
	parsers.Wait()
	feeder.Wait()

	return err
}

// deliverInOrder feeds batches to deliver in ascending entry order.
//
// Workers finish out of order, so a batch that arrives early is held until every
// earlier one has been delivered. The buffer is bounded by the results channel:
// a worker cannot run more than a queue's depth ahead, so the records held back
// stay proportional to the pool rather than to the volume.
func deliverInOrder(ctx context.Context, results <-chan mftWalkBatch, count, batchSize uint64,
	deliver func(entryNum uint64, entry *MFTEntry, err error) error,
) error {
	pending := make(map[uint64]mftWalkBatch)
	next := uint64(0)

	for batch := range results {
		if err := ctx.Err(); err != nil {
			return err
		}

		pending[batch.first] = batch

		// Deliver everything now contiguous from the low-water mark.
		for next < count {
			ready, ok := pending[next]
			if !ok {
				break
			}
			delete(pending, next)
			next += batchSize

			for _, item := range ready.entries {
				if err := deliver(item.entryNum, item.entry, item.err); err != nil {
					return err
				}
			}
		}
	}

	return ctx.Err()
}
