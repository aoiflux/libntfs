package libntfs

import (
	"context"
	"errors"
	"fmt"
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

// SkipReason names why a walk did not deliver something it should have: a live
// MFT record (WalkConfig.OnSkip), a stretch of the change journal
// (USNWalkConfig.OnSkip), a security descriptor $Secure:$SII lists
// (SecurityWalkConfig.OnSkip), or a stretch of $LogFile (LogWalkConfig.OnSkip).
// The type, and SkipReadError's value, are those of libfat and libxfat, so a
// caller of all three maps them once. A caller should treat a reason it does
// not know as damage, since later releases may add reasons.
//
// There is no reason for a record visited twice. An MFT walk visits each record
// once, and a file with several hard links is one record holding several
// $FILE_NAMEs, so it is delivered once. A journal walk reads each byte once,
// and a $Secure walk visits each security ID once. A $LogFile walk delivers
// each record once, though the log keeps copies of its recent pages.
type SkipReason string

const (
	// SkipReadError: the bytes could not be read. err matches *IOError.
	SkipReadError SkipReason = "read-error"
	// SkipUnaddressable: the run list does not locate the bytes on this volume,
	// so nothing was read. For an MFT record, it lies in a sparse run, past the
	// $MFT's runs (see [MFTRunCoverageError]) or outside the volume, and err
	// matches [ErrMFTEntryUnaddressable]. For a stream, its runs end before the
	// size it declares and err matches [ErrStreamUnaddressable], or a run places
	// part of it outside the volume and err matches [ErrInvalidCluster].
	SkipUnaddressable SkipReason = "unaddressable"
	// SkipCorruptRecord: the record was read but does not parse. An MFT record
	// is blank ([ErrMFTEntryBlank]), marked BAAD ([ErrMFTEntryBAAD]), or its
	// signature, header sizes or attributes are invalid. [Volume.WalkFiles] and
	// [Volume.ReportWithConfig], which file each record under its name, also
	// report a record one of whose $FILE_NAMEs does not parse, since any path
	// they gave it would be a guess; err then matches [ErrInvalidAttribute].
	// [Volume.WalkMFT] reads no names and delivers such a record. In the change
	// journal, bytes that are not padding do not parse as a record, and err
	// matches [ErrInvalidUSNRecord]. In $Secure, the $SDS entry $SII points at
	// was read but does not hold that ID's descriptor, and err matches
	// [ErrInvalidSecurityDescriptor]. In $LogFile, a page is not a record page,
	// its records do not lie where their LSNs and its header say, or it holds an
	// older round or was never written where the newest session wrote; err
	// matches [ErrInvalidLogRecord].
	SkipCorruptRecord SkipReason = "corrupt-record"
	// SkipTruncatedRecord: a record starts, but the stream ends before it does,
	// or, in $LogFile, it runs on to a page that never received the rest of it.
	// Only a stream walk reports it, since an MFT record has a fixed size. err
	// matches io.ErrUnexpectedEOF.
	SkipTruncatedRecord SkipReason = "truncated-record"
	// SkipTornRecord: the record's update sequence check failed, which is how a
	// write interrupted part way through a record looks. err matches
	// [ErrUpdateSequence]. In $LogFile the check covers a page, and the stretch
	// starts at it.
	SkipTornRecord SkipReason = "torn-record"
	// SkipPartialRecord: the record parsed, but part of it is lost. Its
	// $ATTRIBUTE_LIST could not be resolved in full, so attributes held in its
	// extension records are missing, and err is its
	// [MFTEntry.AttributeListError], matching [ErrIncompleteAttributeList]. Or
	// it is a file, in use by its own header and not an extension record, whose
	// $STANDARD_INFORMATION is missing or does not parse, so it has no
	// timestamps or file attributes, and err matches
	// [ErrInvalidStandardInformation]. Or, in a report, which lists each file's
	// fragments, it is a file whose fragment map is not whole, and err matches
	// [ErrIncompleteFragments]. When more than one is lost the one err matches
	// each. It is the one reason that still delivers the record, to the walk's
	// callback right after OnSkip returns nil, holding what could be read; a
	// report lists the fragments the run list gives.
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
// [SkipUnaddressable] rather than never visited. A record delivered whole holds
// every attribute its $ATTRIBUTE_LIST names and, for a file, a usable
// $STANDARD_INFORMATION; one that parsed without them is [SkipPartialRecord].
//
// The entries handed to fn come from the volume's cache and are shared with
// every other caller. Treat them as read-only.
func (v *Volume) WalkMFT(ctx context.Context, cfg WalkConfig, fn func(entryNum uint64, e *MFTEntry) error) error {
	return v.walkMFT(ctx, cfg, mftWalkView{toCaller: true}, fn)
}

// mftWalkView is what a walk hands on with each record, which decides what else
// it must account for.
type mftWalkView struct {
	// pathOf gives the path a parsed record is delivered under, and is nil for
	// a walk that delivers no paths. A walk that does needs every record's
	// names, so it also counts a lost $FILE_NAME as damage.
	pathOf func(entryNum uint64) string
	// toCaller is set when the records reach the library's caller, who may
	// read any part of them, so a live file whose $STANDARD_INFORMATION is lost
	// is reported partial rather than read as having no timestamps. The
	// library's own walks read only the attributes they look for, and a lost
	// $STANDARD_INFORMATION hides nothing from them.
	toCaller bool
	// fragmentsLost is set by a walk that maps each file onto the volume for
	// its caller, as a report does, and says why that map of a live file is not
	// whole, or nil when it is. A walk handing over the record alone leaves it
	// nil: a caller mapping the file is told by Fragments itself.
	fragmentsLost func(entryNum uint64, entry *MFTEntry) error
}

// walkMFT is WalkMFT for the walks built on it, with what each hands on.
func (v *Volume) walkMFT(ctx context.Context, cfg WalkConfig, view mftWalkView,
	fn func(entryNum uint64, e *MFTEntry) error,
) error {
	if ctx == nil {
		ctx = context.Background()
	}

	count, err := v.MFTEntryCount()
	if err != nil {
		return err
	}

	w := &mftWalk{cfg: cfg, view: view, fn: fn}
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
	view   mftWalkView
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
		if w.view.pathOf != nil {
			if nameErr := fileNameError(entry); nameErr != nil {
				return w.skip("", entryNum, SkipCorruptRecord, wrapMFTError(entryNum, "parse file name", nameErr))
			}
		}
		if lost := w.partLost(entryNum, entry); lost != nil {
			path := ""
			if w.view.pathOf != nil {
				path = w.view.pathOf(entryNum)
			}
			if err := w.skip(path, entryNum, SkipPartialRecord, lost); err != nil {
				return err
			}
		}
	}

	return w.fn(entryNum, entry)
}

// partLost is why live record entryNum parsed but is not whole, or nil when it
// is: its $ATTRIBUTE_LIST could not be resolved in full, or, in a walk handing
// it to the caller, it is a file without a usable $STANDARD_INFORMATION, one
// that lost its unnamed $DATA ([ErrDataStreamLost]), or one whose fragment map
// the walk lists and is not whole. The record is
// reported once, so when more than one part is lost the one *MFTError carries
// them all.
func (w *mftWalk) partLost(entryNum uint64, entry *MFTEntry) error {
	listErr := entry.AttributeListError()
	if !w.view.toCaller {
		return listErr
	}

	type lostPart struct {
		op  string
		err error
	}
	var parts []lostPart
	if err := standardInformationLost(entry); err != nil {
		parts = append(parts, lostPart{"read $STANDARD_INFORMATION", err})
	}
	// A stream the $ATTRIBUTE_LIST may have held is the list's loss, which
	// listErr already reports.
	if listErr == nil && holdsFile(entry) {
		if err := dataStreamLost(entry); err != nil {
			parts = append(parts, lostPart{"find $DATA", err})
		}
	}
	if w.view.fragmentsLost != nil && holdsFile(entry) {
		if err := w.view.fragmentsLost(entryNum, entry); err != nil {
			parts = append(parts, lostPart{"map $DATA", err})
		}
	}

	switch {
	case len(parts) == 0:
		return listErr
	case len(parts) == 1 && listErr == nil:
		return wrapMFTError(entryNum, parts[0].op, parts[0].err)
	}
	errs := []error{listErr} // errors.Join drops it when nil
	for _, part := range parts {
		errs = append(errs, fmt.Errorf("%s: %w", part.op, part.err))
	}
	return wrapMFTError(entryNum, "read record", errors.Join(errs...))
}

// holdsFile reports whether entry holds a file or directory: its own header
// marks it in use and it is a base record. An extension record holds part of
// one, and a record whose own header says it is free holds none, whatever the
// $MFT $BITMAP says.
func holdsFile(entry *MFTEntry) bool {
	return entry.IsInUse() && entry.BaseRecordRef == 0
}

// standardInformationLost is why entry, a file, has no usable
// $STANDARD_INFORMATION, or nil when it has one or is no file. Every file's
// base record carries one, so a missing one is lost, not absent.
func standardInformationLost(entry *MFTEntry) error {
	if !holdsFile(entry) {
		return nil
	}
	_, err := entry.GetStandardInformation()
	if errors.Is(err, ErrAttributeNotFound) {
		return fmt.Errorf("%w: the file has none", ErrInvalidStandardInformation)
	}
	return err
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
