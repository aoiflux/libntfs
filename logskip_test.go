package libntfs

import (
	"bytes"
	"context"
	"errors"
	"io"
	"reflect"
	"slices"
	"sync"
	"testing"
)

// A $LogFile walk passed over what it could not read as a record and said
// nothing, so a caller could not tell a log it had read whole from one it had
// not (NTFS-W27). A walk given LogWalkConfig.StopOnReadError or OnSkip now
// accounts for every stretch of the log that held, or may have held, a record
// it cannot deliver, judged by the layout the log file service writes. These
// fixtures damage logs laid out that way, one way each.

// logWalker is a $LogFile walk with a configuration: over a buffer, or over a
// volume's log.
type logWalker func(ctx context.Context, cfg LogWalkConfig, fn func(*LogRecord) error) error

func bufferLogWalker(image []byte) logWalker {
	return func(ctx context.Context, cfg LogWalkConfig, fn func(*LogRecord) error) error {
		return EachLogRecordWithConfig(ctx, image, cfg, fn)
	}
}

// logWalkResult is what one walk delivered and reported.
type logWalkResult struct {
	lsns      []uint64
	stretches []usnStretch
	errs      []error
	before    []int // How many records had been delivered when each stretch was reported
	err       error
}

// runLogWalk walks with cfg, recording what it delivers, what it reports to an
// OnSkip that records and continues if record is set, and what it returns.
func runLogWalk(walk logWalker, cfg LogWalkConfig, record bool) logWalkResult {
	var got logWalkResult
	if record {
		cfg.OnSkip = func(offset, length int64, reason SkipReason, err error) error {
			got.stretches = append(got.stretches, usnStretch{offset, length, reason})
			got.errs = append(got.errs, err)
			got.before = append(got.before, len(got.lsns))
			return nil
		}
	}
	got.err = walk(context.Background(), cfg, func(r *LogRecord) error {
		got.lsns = append(got.lsns, r.LSN)
		return nil
	})
	return got
}

// ringPageStart is where page i of the fixtures' ring lies.
func ringPageStart(i int) int64 {
	return int64((ringTestFirstPage + i) * testLogPageSize)
}

// lsnsWhere returns, in the order they lie in the log, the LSNs of the records
// b wrote that keep accepts, given the round each was written in and the ring
// page its header lies on.
func (b *ringLog) lsnsWhere(keep func(round uint64, page int) bool) []uint64 {
	records := slices.Clone(b.records)
	slices.SortFunc(records, func(x, y ringRecord) int { return x.offset - y.offset })

	var lsns []uint64
	for _, r := range records {
		if keep(r.lsn>>(64-ringTestSeqBits), r.offset/testLogPageSize-ringTestFirstPage) {
			lsns = append(lsns, r.lsn)
		}
	}
	return lsns
}

// skipRing writes one session across the first four pages of an eight page
// ring: seven 0x200 byte records on each, from 0x40 to 0xE40, every one ending
// on the page it starts on. The other four pages are never written.
func skipRing(t *testing.T) *ringLog {
	t.Helper()
	b := newRingLog(t, 8)
	b.session(1)
	for range 4 {
		b.fillPage(0x200)
	}
	return b
}

// twoSessionRing is skipRing, then a second session that second writes; page 1
// is then put back as the first session left it, as if the second session's
// write of it never reached the disk.
func twoSessionRing(t *testing.T, second func(b *ringLog)) *ringLog {
	t.Helper()
	b := skipRing(t)
	older := bytes.Clone(b.pages[ringTestFirstPage+1])
	b.session(2)
	second(b)
	b.pages[ringTestFirstPage+1] = older
	return b
}

// tearSector tears the first sector of page in a stamped image: its update
// sequence number no longer matches.
func tearSector(image []byte, page int) {
	image[page*testLogPageSize+UpdateSequenceStride-1] ^= 0xFF
}

// notARecordPage is a page that is neither a record page nor one never written.
func notARecordPage() []byte {
	return bytes.Repeat([]byte{0x5A}, testLogPageSize)
}

// logSkipFixture is a damaged log and what a walk given OnSkip must make of it.
type logSkipFixture struct {
	walk     logWalker
	stream   string   // What the *StreamError names: nothing, for a buffer
	want     []uint64 // Delivered, in order
	stretch  usnStretch
	sentinel error

	// defaultStops is set where the default walk stops at the stretch, with a
	// *StreamError, rather than passing over it: a read failure.
	defaultStops bool
}

func logSkipFixtures(t *testing.T) map[string]logSkipFixture {
	const page = testLogPageSize
	every := func(uint64, int) bool { return true }
	notOn := func(skip int) func(uint64, int) bool {
		return func(_ uint64, p int) bool { return p != skip }
	}

	fixtures := map[string]logSkipFixture{}

	// A page torn by an interrupted write: the stretch runs from it to the
	// first record of the next page.
	{
		b := skipRing(t)
		image := b.image()
		tearSector(image, ringTestFirstPage+2)
		fixtures["torn ring page"] = logSkipFixture{
			walk: bufferLogWalker(image), want: b.lsnsWhere(notOn(2)),
			stretch:  usnStretch{ringPageStart(2), page + testLogDataStart, SkipTornRecord},
			sentinel: ErrUpdateSequence,
		}
	}

	{
		b := skipRing(t)
		b.pages[ringTestFirstPage+2] = notARecordPage()
		fixtures["ring page that is not a record page"] = logSkipFixture{
			walk: bufferLogWalker(b.image()), want: b.lsnsWhere(notOn(2)),
			stretch:  usnStretch{ringPageStart(2), page + testLogDataStart, SkipCorruptRecord},
			sentinel: ErrInvalidLogRecord,
		}
	}

	// The third record on page 2 no longer carries the LSN its place gives it.
	{
		b := skipRing(t)
		const at = testLogDataStart + 2*0x200
		misplaced := b.lsnsWhere(notOn(-1))[2*7+2]
		WriteUint64LE(b.pages[ringTestFirstPage+2], at, b.lsnAt(1, testLogDataStart))
		fixtures["record not where its LSN says"] = logSkipFixture{
			walk:     bufferLogWalker(b.image()),
			want:     slices.DeleteFunc(b.lsnsWhere(every), func(lsn uint64) bool { return lsn == misplaced }),
			stretch:  usnStretch{ringPageStart(2) + at, 0x200, SkipCorruptRecord},
			sentinel: ErrInvalidLogRecord,
		}
	}

	// The last record on page 4 runs on to page 5, which was never written.
	{
		b := skipRing(t)
		b.fill(0x200)
		spilled := b.add(ringClientData(0x400))
		b.pages[ringTestFirstPage+5] = nil
		start := ringPageStart(4) + 0xE40
		fixtures["record runs on to a page never written"] = logSkipFixture{
			walk:     bufferLogWalker(b.image()),
			want:     b.lsnsWhere(func(_ uint64, p int) bool { return p <= 4 })[:4*7+7],
			stretch:  usnStretch{start, ringPageStart(5) - start, SkipTruncatedRecord},
			sentinel: io.ErrUnexpectedEOF,
		}
		if got := b.lsnsWhere(func(_ uint64, p int) bool { return p == 4 }); got[len(got)-1] != spilled {
			t.Fatalf("fixture: page 4's last record is 0x%X, want the one that spills, 0x%X", got[len(got)-1], spilled)
		}
	}

	// The second session's last record on page 0 runs on to page 1, which
	// still holds the first session's records.
	{
		var spilled uint64
		b := twoSessionRing(t, func(b *ringLog) {
			b.fill(0x200)
			spilled = b.add(ringClientData(0x400))
		})
		start := ringPageStart(0) + 0xE40
		fixtures["record runs on to a page of an older round"] = logSkipFixture{
			walk: bufferLogWalker(b.image()),
			want: slices.DeleteFunc(b.lsnsWhere(func(round uint64, p int) bool {
				return round == 2 && p == 0 || round == 1 && p >= 1
			}), func(lsn uint64) bool { return lsn == spilled }),
			stretch:  usnStretch{start, ringPageStart(1) + testLogDataStart - start, SkipTruncatedRecord},
			sentinel: io.ErrUnexpectedEOF,
		}
	}

	// The log ends at the ring's third page; its restart area says it has eight.
	{
		b := skipRing(t)
		full := b.image()
		fixtures["log shorter than its restart area says"] = logSkipFixture{
			walk:     bufferLogWalker(full[:ringPageStart(2)]),
			want:     b.lsnsWhere(func(_ uint64, p int) bool { return p < 2 }),
			stretch:  usnStretch{ringPageStart(2), int64(len(full)) - ringPageStart(2), SkipTruncatedRecord},
			sentinel: io.ErrUnexpectedEOF,
		}
	}

	// The second session wrote pages 0 to 2, but its write of page 1 is lost.
	{
		b := twoSessionRing(t, func(b *ringLog) {
			for range 3 {
				b.fillPage(0x200)
			}
		})
		fixtures["page a newer session's write never reached"] = logSkipFixture{
			walk: bufferLogWalker(b.image()),
			want: b.lsnsWhere(func(round uint64, p int) bool {
				return round == 2 && p != 1 || round == 1 && (p == 1 || p == 3)
			}),
			stretch:  usnStretch{ringPageStart(1), page, SkipCorruptRecord},
			sentinel: ErrInvalidLogRecord,
		}
	}

	{
		b := skipRing(t)
		b.pages[ringTestFirstPage+1] = nil
		fixtures["page never written between written ones"] = logSkipFixture{
			walk: bufferLogWalker(b.image()), want: b.lsnsWhere(notOn(1)),
			stretch:  usnStretch{ringPageStart(1), page, SkipCorruptRecord},
			sentinel: ErrInvalidLogRecord,
		}
	}

	// The restart area names the last record on page 3 as the newest, and every
	// round starts at the ring's first page, so the newest session wrote pages 0
	// to 3. Where the newest of them is lost, no page after it holds a newer
	// round to show it; only the restart area does.
	{
		b := skipRing(t)
		b.pages[ringTestFirstPage+3] = nil
		fixtures["newest page never written"] = logSkipFixture{
			walk: bufferLogWalker(b.image()), want: b.lsnsWhere(notOn(3)),
			stretch:  usnStretch{ringPageStart(3), page, SkipCorruptRecord},
			sentinel: ErrInvalidLogRecord,
		}
	}

	{
		b := twoSessionRing(t, func(b *ringLog) {
			b.fillPage(0x200)
			b.fillPage(0x200)
		})
		fixtures["newest page holds an older round"] = logSkipFixture{
			walk:     bufferLogWalker(b.image()),
			want:     b.lsnsWhere(func(round uint64, p int) bool { return round == 2 && p == 0 || round == 1 && p >= 1 }),
			stretch:  usnStretch{ringPageStart(1), page, SkipCorruptRecord},
			sentinel: ErrInvalidLogRecord,
		}
	}

	// The second session's page 1 is damaged, and the only copy of it ahead of
	// the ring is the first session's: it stands in, so its records come in
	// the ring's order, but the second session's are lost.
	{
		b, older := copyOnlyRing(t)
		b.pages[ringTestFirstPage+1] = notARecordPage()
		fixtures["newest page lost, an older copy stands in"] = logSkipFixture{
			walk:     bufferLogWalker(b.image()),
			want:     append(b.lsnsWhere(func(round uint64, p int) bool { return round == 2 && p == 0 }), older...),
			stretch:  usnStretch{ringPageStart(1), page, SkipCorruptRecord},
			sentinel: ErrInvalidLogRecord,
		}
	}

	// The first record on page 2 says it is 0x200 bytes longer than it is, so
	// it runs over the record after it, which still lies where its LSN says.
	{
		b := skipRing(t)
		const lengthField = testLogDataStart + 0x18
		head := b.pages[ringTestFirstPage+2]
		WriteUint32LE(head, lengthField, ReadUint32LE(head, lengthField)+0x200)
		swollen := b.lsnsWhere(every)[2*7]
		fixtures["record whose length runs over the next"] = logSkipFixture{
			walk:     bufferLogWalker(b.image()),
			want:     slices.DeleteFunc(b.lsnsWhere(every), func(lsn uint64) bool { return lsn == swollen }),
			stretch:  usnStretch{ringPageStart(2) + testLogDataStart, 0x200, SkipCorruptRecord},
			sentinel: ErrInvalidLogRecord,
		}
	}

	// The ring's first page names a round none of its records carry, and says
	// its records end past the page. Bytes at the front of that page that no
	// record starts are held for the record that wraps on to it, but this page
	// is damaged: it is one stretch, inside the log, up to the first record of
	// the next.
	{
		b, older := copyOnlyRing(t)
		head := b.pages[ringTestFirstPage]
		WriteUint64LE(head, 0x08, ReadUint64LE(head, 0x08)^1<<(64-ringTestSeqBits))
		WriteUint16LE(head, 0x18, 0xF470)
		fixtures["ring's first page names a round it does not hold and an end past the page"] = logSkipFixture{
			walk:     bufferLogWalker(b.image()),
			want:     append(b.lsnsWhere(func(round uint64, p int) bool { return round == 2 && p == 1 }), older...),
			stretch:  usnStretch{ringPageStart(0) + testLogDataStart, page, SkipCorruptRecord},
			sentinel: ErrInvalidLogRecord,
		}
	}

	// The second session stopped after page 0, so page 1 may begin with the end
	// of a first-session record whose start the second overwrote. Its first
	// record no longer carries its LSN, and would read as that, but the record
	// after it names it as its client's previous record, at that place on the
	// same page in the same round.
	{
		b := twoSessionRing(t, func(b *ringLog) { b.fillPage(0x200) })
		front := b.lsnsWhere(func(round uint64, p int) bool { return round == 1 && p == 1 })[0]
		WriteUint64LE(b.pages[ringTestFirstPage+1], testLogDataStart, front^1<<(64-ringTestSeqBits))
		fixtures["first record of an older round's page no longer carries its LSN"] = logSkipFixture{
			walk: bufferLogWalker(b.image()),
			want: slices.DeleteFunc(b.lsnsWhere(func(round uint64, p int) bool {
				return round == 2 && p == 0 || round == 1 && p >= 1
			}), func(lsn uint64) bool { return lsn == front }),
			stretch:  usnStretch{ringPageStart(1) + testLogDataStart, 0x200, SkipCorruptRecord},
			sentinel: ErrInvalidLogRecord,
		}
	}

	// Page 3's header says its records end after its sixth, and the seventh,
	// the newest, no longer carries its LSN, so it reads as the page's stale
	// tail.
	{
		b := skipRing(t)
		const sixth, seventh = testLogDataStart + 5*0x200, testLogDataStart + 6*0x200
		head := b.pages[ringTestFirstPage+3]
		last := b.lsnAt(1, (ringTestFirstPage+3)*page+sixth)
		WriteUint64LE(head, 0x08, last)
		WriteUint16LE(head, 0x18, seventh)
		WriteUint64LE(head, 0x20, last)
		WriteUint64LE(head, seventh, 0)
		fixtures["newest record past where its page's header says records end"] = logSkipFixture{
			walk:     bufferLogWalker(b.image()),
			want:     b.lsnsWhere(every)[:4*7-1],
			stretch:  usnStretch{ringPageStart(3) + seventh, page - seventh, SkipCorruptRecord},
			sentinel: ErrInvalidLogRecord,
		}
	}

	// Damage in the copies of recent pages ahead of the ring is reported after
	// the ring, a stretch to a page.
	{
		b := skipRing(t)
		const slot = logRestartPages + logV1CopyPages
		b.pages[slot] = notARecordPage()
		fixtures["copy that is not a record page"] = logSkipFixture{
			walk: bufferLogWalker(b.image()), want: b.lsnsWhere(every),
			stretch:  usnStretch{slot * page, page, SkipCorruptRecord},
			sentinel: ErrInvalidLogRecord,
		}
	}

	{
		b := skipRing(t)
		const slot = logRestartPages + logV1CopyPages
		const at = testLogDataStart + 2*0x200
		b.copyTo(slot, ringTestFirstPage+1)
		WriteUint64LE(b.pages[slot], at, b.lsnAt(1, testLogDataStart))
		fixtures["copy whose record is not where its LSN says"] = logSkipFixture{
			walk: bufferLogWalker(b.image()), want: b.lsnsWhere(every),
			stretch:  usnStretch{slot*page + at, page - at, SkipCorruptRecord},
			sentinel: ErrInvalidLogRecord,
		}
	}

	// A volume's log: a page that will not read, and a run list that ends
	// before the log does.
	{
		b := skipRing(t)
		vol := newLogTestVolume(t, b.image())
		bad := logTestCluster*4096 + ringPageStart(2)
		vol.reader = &faultyReaderAt{data: vol.reader.(*mockReaderAt).data, bad: [][2]int64{{bad, bad + page}}}
		fixtures["volume: ring page that will not read"] = logSkipFixture{
			walk: vol.EachLogRecordWithConfig, stream: logStreamName, want: b.lsnsWhere(notOn(2)),
			stretch:  usnStretch{ringPageStart(2), page + testLogDataStart, SkipReadError},
			sentinel: errUnreadableSector, defaultStops: true,
		}
	}

	{
		b := skipRing(t)
		full := b.image()
		vol := newLogTestVolumeSized(t, full[:ringPageStart(2)], uint64(len(full)))
		fixtures["volume: run list ends before the log"] = logSkipFixture{
			walk: vol.EachLogRecordWithConfig, stream: logStreamName,
			want:     b.lsnsWhere(func(_ uint64, p int) bool { return p < 2 }),
			stretch:  usnStretch{ringPageStart(2), int64(len(full)) - ringPageStart(2), SkipUnaddressable},
			sentinel: ErrStreamUnaddressable, defaultStops: true,
		}
	}

	return fixtures
}

func TestLogWalkReportsEachStretch(t *testing.T) {
	for name, fx := range logSkipFixtures(t) {
		t.Run(name, func(t *testing.T) {
			got := runLogWalk(fx.walk, LogWalkConfig{}, true)
			if got.err != nil {
				t.Fatalf("walk with OnSkip = %v, want nil", got.err)
			}
			if !reflect.DeepEqual(got.lsns, fx.want) {
				t.Errorf("delivered %x;\nwant %x", got.lsns, fx.want)
			}
			if !reflect.DeepEqual(got.stretches, []usnStretch{fx.stretch}) {
				t.Fatalf("OnSkip got %+v, want one call for %+v", got.stretches, fx.stretch)
			}
			checkStreamError(t, got.errs[0], fx.stream, fx.stretch, fx.sentinel)
		})
	}
}

// deliveredBeforeTheStretch is how many records a walk given OnSkip delivered
// before it reported fx's stretch, which a walk that stops there delivers too.
func deliveredBeforeTheStretch(t *testing.T, fx logSkipFixture) []uint64 {
	t.Helper()
	reported := runLogWalk(fx.walk, LogWalkConfig{}, true)
	if len(reported.before) != 1 {
		t.Fatalf("OnSkip got %+v, want one call for %+v", reported.stretches, fx.stretch)
	}
	return fx.want[:reported.before[0]]
}

func TestLogWalkStopOnReadErrorRefusesEachStretch(t *testing.T) {
	for name, fx := range logSkipFixtures(t) {
		t.Run(name, func(t *testing.T) {
			want := deliveredBeforeTheStretch(t, fx)
			got := runLogWalk(fx.walk, LogWalkConfig{StopOnReadError: true}, false)
			if got.err == nil {
				t.Fatalf("StopOnReadError walk = nil after delivering %d records; want the stretch refused", len(got.lsns))
			}
			checkStreamError(t, got.err, fx.stream, fx.stretch, fx.sentinel)
			if !slices.Equal(got.lsns, want) {
				t.Errorf("delivered %x before refusing; want the records before the stretch, %x", got.lsns, want)
			}
		})
	}
}

func TestLogWalkOnSkipErrorStopsTheWalk(t *testing.T) {
	stop := errors.New("stop")
	for name, fx := range logSkipFixtures(t) {
		t.Run(name, func(t *testing.T) {
			want := deliveredBeforeTheStretch(t, fx)

			var lsns []uint64
			err := fx.walk(context.Background(), LogWalkConfig{OnSkip: func(int64, int64, SkipReason, error) error {
				return stop
			}}, func(r *LogRecord) error {
				lsns = append(lsns, r.LSN)
				return nil
			})
			if err != stop {
				t.Fatalf("walk = %v, want OnSkip's error unchanged", err)
			}
			if !slices.Equal(lsns, want) {
				t.Errorf("delivered %x; want nothing after the stretch, %x", lsns, want)
			}
		})
	}
}

// TestLogWalkDefaultPassesOverDamage pins the default walk: it passes over
// damage in silence, as it always has, but stops at a page it could not read
// (NTFS-W8).
func TestLogWalkDefaultPassesOverDamage(t *testing.T) {
	for name, fx := range logSkipFixtures(t) {
		t.Run(name, func(t *testing.T) {
			got := runLogWalk(fx.walk, LogWalkConfig{}, false)
			if !fx.defaultStops {
				if got.err != nil {
					t.Fatalf("default walk = %v, want nil", got.err)
				}
				if !reflect.DeepEqual(got.lsns, fx.want) {
					t.Errorf("delivered %x;\nwant %x", got.lsns, fx.want)
				}
				return
			}

			var se *StreamError
			if !errors.As(got.err, &se) || se.Offset != fx.stretch.offset || !errors.Is(got.err, fx.sentinel) {
				t.Fatalf("default walk = %v, want a *StreamError at %d matching %v", got.err, fx.stretch.offset, fx.sentinel)
			}
			if want := deliveredBeforeTheStretch(t, fx); !reflect.DeepEqual(got.lsns, want) {
				t.Errorf("delivered %x; want %x", got.lsns, want)
			}
		})
	}
}

// TestLogWalkReportsTheNewestSessionsLostPage covers a session that wrote past a
// record spilling on to the next page, whose write of that page never reached
// the disk. The spilled record is one stretch, up to what the page holds
// instead. The session's records after it on that page, among them the newest
// the restart area names, are another, from where the first ends: no page after
// them holds a newer round to show they were lost.
func TestLogWalkReportsTheNewestSessionsLostPage(t *testing.T) {
	type lostPage struct {
		image     []byte
		want      []uint64
		stretches []usnStretch
	}
	cases := map[string]func(t *testing.T) lostPage{
		"the page holds an older round": func(t *testing.T) lostPage {
			var spilled uint64
			b := twoSessionRing(t, func(b *ringLog) {
				b.fill(0x200)
				spilled = b.add(ringClientData(0x400))
				b.fill(0x200)
			})
			start := ringPageStart(0) + 0xE40
			spillEnd := ringPageStart(1) + testLogDataStart // The first session's first record on page 1
			return lostPage{
				image: b.image(),
				want: slices.DeleteFunc(b.lsnsWhere(func(round uint64, p int) bool {
					return round == 2 && p == 0 || round == 1 && p >= 1
				}), func(lsn uint64) bool { return lsn == spilled }),
				stretches: []usnStretch{
					{start, spillEnd - start, SkipTruncatedRecord},
					{spillEnd, ringPageStart(2) - spillEnd, SkipCorruptRecord},
				},
			}
		},
		"the page was never written": func(t *testing.T) lostPage {
			b := skipRing(t)
			b.fill(0x200)
			spilled := b.add(ringClientData(0x400))
			b.fill(0x200)
			b.pages[ringTestFirstPage+5] = nil
			start := ringPageStart(4) + 0xE40
			return lostPage{
				image: b.image(),
				want: slices.DeleteFunc(b.lsnsWhere(func(_ uint64, p int) bool { return p <= 4 }),
					func(lsn uint64) bool { return lsn == spilled }),
				stretches: []usnStretch{
					{start, ringPageStart(5) - start, SkipTruncatedRecord},
					{ringPageStart(5), testLogPageSize, SkipCorruptRecord},
				},
			}
		},
	}

	for name, build := range cases {
		t.Run(name, func(t *testing.T) {
			fx := build(t)
			walk := bufferLogWalker(fx.image)

			got := runLogWalk(walk, LogWalkConfig{}, true)
			if got.err != nil {
				t.Fatalf("OnSkip walk = %v", got.err)
			}
			if !reflect.DeepEqual(got.stretches, fx.stretches) {
				t.Fatalf("OnSkip got %+v, want %+v", got.stretches, fx.stretches)
			}
			if !reflect.DeepEqual(got.lsns, fx.want) {
				t.Errorf("delivered %x;\nwant %x", got.lsns, fx.want)
			}

			strict := runLogWalk(walk, LogWalkConfig{StopOnReadError: true}, false)
			checkStreamError(t, strict.err, "", fx.stretches[0], io.ErrUnexpectedEOF)
		})
	}
}

// TestLogWalkHealthyLogsReportNothing covers what a log Windows wrote holds and
// a walk must not report: pages never written, the stale tail after a page's
// last record, the end of a record whose start a newer session overwrote, a
// record that wrapped on to the ring's first page before a newer session
// overwrote its end, and copies ahead of the ring that are torn, cannot be
// placed, or stand in for a ring page the system stopped writing part way.
func TestLogWalkHealthyLogsReportNothing(t *testing.T) {
	type healthy struct {
		image []byte
		want  []uint64
	}
	fixtures := map[string]func(t *testing.T) healthy{
		"copies, spills and a short tail": func(t *testing.T) healthy {
			b := buildHealthyRing(t)
			return healthy{b.image(), b.surviving()}
		},
		"stale bytes after a page's last record": func(t *testing.T) healthy {
			b := buildHealthyRing(t)
			head := b.pages[ringTestFirstPage+5]
			copy(head[ReadUint16LE(head, 0x18):], buildLogRecord(b.lsnAt(1, testLogDataStart), LogRecordTypeClient, ringClientData(0x88)))
			return healthy{b.image(), b.surviving()}
		},
		"a newer session over the start of an older one": func(t *testing.T) healthy {
			b := newRingLog(t, 8)
			b.session(1)
			for range 6 {
				b.fill(0x300)
				b.add(ringClientData(0x300))
			}
			b.session(2)
			b.fill(0x200)
			b.add(ringClientData(0x200))
			b.fill(0x200)
			return healthy{b.image(), b.surviving()}
		},
		"a wrapped record whose end a newer session overwrote": func(t *testing.T) healthy {
			b := newRingLog(t, 4)
			b.session(1)
			for range 3 {
				b.fillPage(0x200)
			}
			b.fill(0x200)
			b.add(ringClientData(0x400))
			b.fill(0x200)
			b.session(3)
			b.fill(0x200)
			return healthy{b.image(), b.surviving()}
		},
		"a torn copy": func(t *testing.T) healthy {
			b := buildHealthyRing(t)
			image := b.image()
			tearSector(image, logRestartPages+logV1CopyPages)
			return healthy{image, b.surviving()}
		},
		"a record whose end only a copy holds": func(t *testing.T) healthy {
			b := skipRing(t)
			b.fill(0x200)
			b.add(ringClientData(0x400))
			b.fill(0x200)
			b.copyTo(logRestartPages+logV1CopyPages, ringTestFirstPage+5)
			b.pages[ringTestFirstPage+5] = nil
			return healthy{b.image(), b.surviving()}
		},
		"a torn ring page whose copy is whole": func(t *testing.T) healthy {
			b := skipRing(t)
			b.copyTo(logRestartPages+logV1CopyPages, ringTestFirstPage+2)
			image := b.image()
			tearSector(image, ringTestFirstPage+2)
			return healthy{image, b.surviving()}
		},
		"a log never written": func(t *testing.T) healthy {
			return healthy{bytes.Repeat([]byte{logUnwrittenByte}, 8*testLogPageSize), nil}
		},
	}

	for name, build := range fixtures {
		t.Run(name, func(t *testing.T) {
			fx := build(t)
			walk := bufferLogWalker(fx.image)

			got := runLogWalk(walk, LogWalkConfig{}, true)
			if got.err != nil || len(got.stretches) != 0 {
				t.Fatalf("walk = %v, OnSkip got %+v; want nil and no calls: %v", got.err, got.stretches, got.errs)
			}
			if !reflect.DeepEqual(got.lsns, fx.want) {
				t.Errorf("delivered %x;\nwant %x", got.lsns, fx.want)
			}
			if strict := runLogWalk(walk, LogWalkConfig{StopOnReadError: true}, false); strict.err != nil {
				t.Errorf("StopOnReadError walk = %v, want nil", strict.err)
			}
		})
	}
}

// TestLogWalkRefusesAnUnusableRestartArea covers a log whose restart area
// cannot place its records: a guaranteed walk fails before delivering any,
// and the default walk falls back to reading every page for records.
func TestLogWalkRefusesAnUnusableRestartArea(t *testing.T) {
	const seqBitsAt = 0x30 + 0x10 // The restart area's sequence width
	fixtures := map[string]func(image []byte){
		"neither restart page reads": func(image []byte) {
			WriteUint32LE(image, 0, 0xDEADBEEF)
			WriteUint32LE(image, testLogPageSize, 0xDEADBEEF)
		},
		"a layout it cannot check": func(image []byte) {
			WriteUint32LE(image, seqBitsAt, 2)
			WriteUint32LE(image, testLogPageSize+seqBitsAt, 2)
		},
	}

	for name, damage := range fixtures {
		t.Run(name, func(t *testing.T) {
			image := skipRing(t).image()
			damage(image)

			for _, cfg := range []LogWalkConfig{{StopOnReadError: true}, {}} {
				got := runLogWalk(bufferLogWalker(image), cfg, !cfg.StopOnReadError)
				if !errors.Is(got.err, ErrInvalidLogRestartArea) || !errors.Is(got.err, ErrInvalidLogRecord) {
					t.Errorf("%+v: walk = %v, want ErrInvalidLogRestartArea", cfg, got.err)
				}
				if len(got.lsns) != 0 || len(got.stretches) != 0 {
					t.Errorf("%+v: delivered %d records and reported %+v before refusing", cfg, len(got.lsns), got.stretches)
				}
			}

			if got := runLogWalk(bufferLogWalker(image), LogWalkConfig{}, false); got.err != nil || len(got.lsns) == 0 {
				t.Errorf("default walk = %v after %d records; want the page scan's records", got.err, len(got.lsns))
			}
		})
	}
}

// TestLogWalkConcurrentWalksKeepTheirOwnStretches walks one damaged volume's
// log from several goroutines at once, each with its own OnSkip.
func TestLogWalkConcurrentWalksKeepTheirOwnStretches(t *testing.T) {
	fx := logSkipFixtures(t)["volume: ring page that will not read"]

	const walkers = 6
	results := make([]logWalkResult, walkers)
	var wg sync.WaitGroup
	for i := range walkers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i] = runLogWalk(fx.walk, LogWalkConfig{}, true)
		}()
	}
	wg.Wait()

	for i, got := range results {
		if got.err != nil || !reflect.DeepEqual(got.stretches, []usnStretch{fx.stretch}) || !reflect.DeepEqual(got.lsns, fx.want) {
			t.Errorf("walker %d: err %v, stretches %+v, %d records; want nil, %+v, %d records",
				i, got.err, got.stretches, len(got.lsns), fx.stretch, len(fx.want))
		}
	}
}
