package libntfs

import (
	"bytes"
	"context"
	"errors"
	"io"
	"reflect"
	"testing"
)

// A change journal walk used to pass over whatever it could not deliver and
// return nil: bytes that did not parse, a record the end of $J cut off, and,
// worse, a cluster that would not read or a run list that ended early, at which
// point it stopped and still returned nil. These tests pin what USNWalkConfig
// promises instead (NTFS-W7): every stretch of $J that is neither a record nor
// zero padding is refused or reported, once, with its offset, length and
// reason, and a walk never ends early without saying why.

// usnPageSize is the page a journal fixture pads its records to. NTFS never
// lets a USN record cross one, so the end of a page is zero padding.
const usnPageSize = 4096

// usnPage pads records to a whole journal page, as NTFS leaves them.
func usnPage(t testing.TB, records ...[]byte) []byte {
	t.Helper()

	page := bytes.Join(records, nil)
	if len(page) > usnPageSize {
		t.Fatalf("records of %d bytes do not fit in a page", len(page))
	}
	return append(page, make([]byte, usnPageSize-len(page))...)
}

// usnStretch is one OnSkip call.
type usnStretch struct {
	offset, length int64
	reason         SkipReason
}

// usnWalkResult is what one walk delivered and reported.
type usnWalkResult struct {
	usns      []int64
	stretches []usnStretch
	errs      []error
	err       error
}

// walkUSNBuffer walks buf with cfg, recording what it delivers and returns.
func walkUSNBuffer(buf []byte, cfg USNWalkConfig) usnWalkResult {
	var got usnWalkResult
	got.err = EachUSNRecordWithConfig(context.Background(), buf, cfg, func(r *USNRecord) error {
		got.usns = append(got.usns, r.USN)
		return nil
	})
	return got
}

// recordingUSNConfig is a config whose OnSkip records into got and continues.
func recordingUSNConfig(got *usnWalkResult) USNWalkConfig {
	return USNWalkConfig{OnSkip: func(offset, length int64, reason SkipReason, err error) error {
		got.stretches = append(got.stretches, usnStretch{offset, length, reason})
		got.errs = append(got.errs, err)
		return nil
	}}
}

// checkStreamError checks err is the *StreamError for want in stream.
func checkStreamError(t *testing.T, err error, stream string, want usnStretch, sentinel error) {
	t.Helper()

	var streamErr *StreamError
	if !errors.As(err, &streamErr) {
		t.Fatalf("error = %v, want a *StreamError", err)
	}
	got := usnStretch{streamErr.Offset, streamErr.Length, streamErr.Reason}
	if got != want || streamErr.Stream != stream {
		t.Errorf("*StreamError = %q %+v, want %q %+v", streamErr.Stream, got, stream, want)
	}
	if !errors.Is(err, sentinel) {
		t.Errorf("error = %v, want it to match %v", err, sentinel)
	}
}

func TestUSNWalkReportsEachStretch(t *testing.T) {
	records := usnTestRecords(t)
	rec0, rec1, rec3 := records[0], records[1], records[3]

	unknownVersion := bytes.Clone(rec1)
	WriteUint16LE(unknownVersion, 4, 77)

	garbage := bytes.Repeat([]byte{0xEE}, 24)

	tests := []struct {
		name     string
		journal  []byte
		want     usnStretch
		sentinel error
		before   []int64 // Delivered before the stretch
		after    []int64 // Delivered after it, by a walk that goes on
	}{
		{
			name:     "unknown version",
			journal:  bytes.Join([][]byte{rec0, unknownVersion, rec3}, nil),
			want:     usnStretch{int64(len(rec0)), int64(len(rec1)), SkipCorruptRecord},
			sentinel: ErrInvalidUSNRecord,
			before:   []int64{100},
			after:    []int64{400},
		},
		{
			name:     "garbage up to a record",
			journal:  bytes.Join([][]byte{rec0, garbage, rec3}, nil),
			want:     usnStretch{int64(len(rec0)), int64(len(garbage)), SkipCorruptRecord},
			sentinel: ErrInvalidUSNRecord,
			before:   []int64{100},
			after:    []int64{400},
		},
		{
			name:     "garbage up to padding",
			journal:  bytes.Join([][]byte{rec0, garbage[:8], make([]byte, 32), rec3}, nil),
			want:     usnStretch{int64(len(rec0)), 8, SkipCorruptRecord},
			sentinel: ErrInvalidUSNRecord,
			before:   []int64{100},
			after:    []int64{400},
		},
		{
			name:     "record cut off by the end",
			journal:  bytes.Join([][]byte{rec0, rec1[:len(rec1)-8]}, nil),
			want:     usnStretch{int64(len(rec0)), int64(len(rec1) - 8), SkipTruncatedRecord},
			sentinel: io.ErrUnexpectedEOF,
			before:   []int64{100},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			all := append(append([]int64{}, tt.before...), tt.after...)

			// The default walk is what it always was: silent, and going on.
			var legacy []int64
			if err := EachUSNRecord(tt.journal, func(r *USNRecord) error {
				legacy = append(legacy, r.USN)
				return nil
			}); err != nil {
				t.Fatalf("EachUSNRecord: %v", err)
			}
			if !reflect.DeepEqual(legacy, all) {
				t.Fatalf("EachUSNRecord delivered %v, want %v", legacy, all)
			}
			if got := walkUSNBuffer(tt.journal, USNWalkConfig{}); got.err != nil || !reflect.DeepEqual(got.usns, all) {
				t.Fatalf("zero USNWalkConfig = %v, %v; want %v, nil", got.usns, got.err, all)
			}

			// OnSkip: one call naming the stretch, and every record delivered.
			var reported usnWalkResult
			err := EachUSNRecordWithConfig(context.Background(), tt.journal, recordingUSNConfig(&reported),
				func(r *USNRecord) error {
					reported.usns = append(reported.usns, r.USN)
					return nil
				})
			if err != nil {
				t.Fatalf("OnSkip walk: %v", err)
			}
			if !reflect.DeepEqual(reported.stretches, []usnStretch{tt.want}) {
				t.Fatalf("OnSkip calls = %+v, want exactly %+v", reported.stretches, tt.want)
			}
			checkStreamError(t, reported.errs[0], "", tt.want, tt.sentinel)
			if !reflect.DeepEqual(reported.usns, all) {
				t.Errorf("OnSkip walk delivered %v, want %v", reported.usns, all)
			}

			// StopOnReadError: the same error, after the records before it.
			strict := walkUSNBuffer(tt.journal, USNWalkConfig{StopOnReadError: true})
			checkStreamError(t, strict.err, "", tt.want, tt.sentinel)
			if !reflect.DeepEqual(strict.usns, tt.before) {
				t.Errorf("StopOnReadError walk delivered %v, want %v", strict.usns, tt.before)
			}

			// An OnSkip error stops the walk and comes back unchanged.
			stop := errors.New("stop")
			var stopped []int64
			err = EachUSNRecordWithConfig(context.Background(), tt.journal,
				USNWalkConfig{OnSkip: func(int64, int64, SkipReason, error) error { return stop }},
				func(r *USNRecord) error {
					stopped = append(stopped, r.USN)
					return nil
				})
			if err != stop {
				t.Errorf("walk with a failing OnSkip = %v, want its error unchanged", err)
			}
			if !reflect.DeepEqual(stopped, tt.before) {
				t.Errorf("walk with a failing OnSkip delivered %v, want %v", stopped, tt.before)
			}
		})
	}
}

func TestUSNWalkHealthyJournalHasNoStretch(t *testing.T) {
	records := usnTestRecords(t)

	// A sparse front reads as zeros, each page ends in padding, and the journal
	// ends on a page boundary.
	journal := bytes.Join([][]byte{
		make([]byte, 2*usnPageSize),
		usnPage(t, records[0], records[1]),
		usnPage(t, records[2], records[3]),
	}, nil)

	var got usnWalkResult
	err := EachUSNRecordWithConfig(context.Background(), journal, recordingUSNConfig(&got),
		func(r *USNRecord) error {
			got.usns = append(got.usns, r.USN)
			return nil
		})
	if err != nil || len(got.stretches) != 0 {
		t.Fatalf("OnSkip walk = %v with calls %+v; want nil and none", err, got.stretches)
	}
	if want := []int64{100, 200, 300, 400}; !reflect.DeepEqual(got.usns, want) {
		t.Errorf("delivered %v, want %v", got.usns, want)
	}

	if strict := walkUSNBuffer(journal, USNWalkConfig{StopOnReadError: true}); strict.err != nil {
		t.Errorf("StopOnReadError walk = %v, want nil", strict.err)
	}
}

// TestUSNWalkSplitsAnywhere feeds a journal in two pieces split at every byte,
// as the volume walk's chunks and retried clusters do, and expects the records
// the whole buffer gives with no stretch: a record carried across a piece
// boundary is not damage.
func TestUSNWalkSplitsAnywhere(t *testing.T) {
	journal := bytes.Join(usnTestRecords(t), nil)

	var want []int64
	if err := EachUSNRecord(journal, func(r *USNRecord) error {
		want = append(want, r.USN)
		return nil
	}); err != nil {
		t.Fatalf("reference walk: %v", err)
	}

	for split := 1; split < len(journal); split++ {
		var got []int64
		w := newUSNWalk(context.Background(), "", USNWalkConfig{
			OnSkip: func(offset, length int64, reason SkipReason, err error) error {
				t.Fatalf("split %d: OnSkip(%d, %d, %s, %v) for a whole journal", split, offset, length, reason, err)
				return nil
			},
		}, func(r *USNRecord) error {
			got = append(got, r.USN)
			return nil
		})

		if err := w.feed(journal[:split], 0); err != nil {
			t.Fatalf("split %d: first piece: %v", split, err)
		}
		if err := w.feed(journal[split:], int64(split)); err != nil {
			t.Fatalf("split %d: second piece: %v", split, err)
		}
		if err := w.finish(int64(len(journal))); err != nil {
			t.Fatalf("split %d: finish: %v", split, err)
		}

		if !reflect.DeepEqual(got, want) {
			t.Fatalf("split %d: delivered %v, want %v", split, got, want)
		}
	}
}

// walkUSNVolume walks vol's journal with cfg, recording what it delivers.
func walkUSNVolume(vol *Volume, cfg USNWalkConfig, got *usnWalkResult) error {
	return vol.EachUSNRecordWithConfig(context.Background(), cfg, func(r *USNRecord) error {
		got.usns = append(got.usns, r.USN)
		return nil
	})
}

// newFaultyUSNVolume opens a journal image over a reader that fails for the
// journal's data clusters listed in bad.
func newFaultyUSNVolume(t *testing.T, image []byte, bad ...uint64) *Volume {
	t.Helper()

	reader := &faultyReaderAt{data: image}
	for _, cluster := range bad {
		start := int64((usnTestDataCluster + cluster) * usnTestClusterSize)
		reader.bad = append(reader.bad, [2]int64{start, start + usnTestClusterSize})
	}

	vol, err := Open(reader)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { vol.Close() })
	return vol
}

func TestVolumeEachUSNRecordFailsOnUnreadableCluster(t *testing.T) {
	const sparse = 1
	records := usnTestRecords(t)
	journal := bytes.Join([][]byte{usnPage(t, records[0], records[1]), usnPage(t, records[2], records[3])}, nil)

	image := buildUSNTestImage(t, journal, sparse, 2, sparse*usnTestClusterSize+uint64(len(journal)))
	vol := newFaultyUSNVolume(t, image, 1)

	var usns []int64
	err := vol.EachUSNRecord(func(r *USNRecord) error {
		usns = append(usns, r.USN)
		return nil
	})
	if err == nil {
		t.Fatalf("EachUSNRecord = nil after delivering %v; want an error for the cluster that would not read", usns)
	}

	want := usnStretch{(sparse + 1) * usnTestClusterSize, usnTestClusterSize, SkipReadError}
	checkStreamError(t, err, usnStreamName, want, errUnreadableSector)
	var ioErr *IOError
	if !errors.As(err, &ioErr) {
		t.Errorf("error = %v, want it to carry the *IOError", err)
	}
	if !reflect.DeepEqual(usns, []int64{100, 200}) {
		t.Errorf("delivered %v before the failure, want the readable cluster's [100 200]", usns)
	}
}

func TestVolumeEachUSNRecordFailsOnShortRunList(t *testing.T) {
	const sparse = 1
	records := usnTestRecords(t)
	journal := usnPage(t, records[0], records[1])

	// One cluster of runs under a journal that declares two.
	image := buildUSNTestImage(t, journal, sparse, 1, (sparse+2)*usnTestClusterSize)
	vol, err := Open(&mockReaderAt{data: image})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { vol.Close() })

	var usns []int64
	err = vol.EachUSNRecord(func(r *USNRecord) error {
		usns = append(usns, r.USN)
		return nil
	})
	if err == nil {
		t.Fatalf("EachUSNRecord = nil after delivering %v; want an error for the bytes past the runs", usns)
	}

	want := usnStretch{(sparse + 1) * usnTestClusterSize, usnTestClusterSize, SkipUnaddressable}
	checkStreamError(t, err, usnStreamName, want, ErrStreamUnaddressable)
	if !reflect.DeepEqual(usns, []int64{100, 200}) {
		t.Errorf("delivered %v, want [100 200]", usns)
	}
}

func TestVolumeUSNWalkReportsUnreadableCluster(t *testing.T) {
	const sparse = 1
	records := usnTestRecords(t)
	journal := bytes.Join([][]byte{
		usnPage(t, records[0], records[1]),
		usnPage(t, records[2]),
		usnPage(t, records[3]),
	}, nil)

	image := buildUSNTestImage(t, journal, sparse, 3, sparse*usnTestClusterSize+uint64(len(journal)))
	vol := newFaultyUSNVolume(t, image, 1)
	want := usnStretch{(sparse + 1) * usnTestClusterSize, usnTestClusterSize, SkipReadError}

	var got usnWalkResult
	if err := walkUSNVolume(vol, recordingUSNConfig(&got), &got); err != nil {
		t.Fatalf("OnSkip walk: %v", err)
	}
	if !reflect.DeepEqual(got.stretches, []usnStretch{want}) {
		t.Fatalf("OnSkip calls = %+v, want exactly %+v", got.stretches, want)
	}
	checkStreamError(t, got.errs[0], usnStreamName, want, errUnreadableSector)
	if !reflect.DeepEqual(got.usns, []int64{100, 200, 400}) {
		t.Errorf("OnSkip walk delivered %v, want the records around the cluster, [100 200 400]", got.usns)
	}

	var strict usnWalkResult
	err := walkUSNVolume(vol, USNWalkConfig{StopOnReadError: true}, &strict)
	checkStreamError(t, err, usnStreamName, want, errUnreadableSector)
	if !reflect.DeepEqual(strict.usns, []int64{100, 200}) {
		t.Errorf("StopOnReadError walk delivered %v, want [100 200]", strict.usns)
	}
}

func TestVolumeUSNWalkReportsShortRunList(t *testing.T) {
	const sparse = 1
	records := usnTestRecords(t)
	journal := usnPage(t, records[0], records[1])

	image := buildUSNTestImage(t, journal, sparse, 1, (sparse+3)*usnTestClusterSize)
	vol, err := Open(&mockReaderAt{data: image})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { vol.Close() })
	want := usnStretch{(sparse + 1) * usnTestClusterSize, 2 * usnTestClusterSize, SkipUnaddressable}

	var got usnWalkResult
	if err := walkUSNVolume(vol, recordingUSNConfig(&got), &got); err != nil {
		t.Fatalf("OnSkip walk: %v", err)
	}
	if !reflect.DeepEqual(got.stretches, []usnStretch{want}) {
		t.Fatalf("OnSkip calls = %+v, want exactly %+v", got.stretches, want)
	}
	checkStreamError(t, got.errs[0], usnStreamName, want, ErrStreamUnaddressable)

	var strict usnWalkResult
	err = walkUSNVolume(vol, USNWalkConfig{StopOnReadError: true}, &strict)
	checkStreamError(t, err, usnStreamName, want, ErrStreamUnaddressable)
	if !reflect.DeepEqual(strict.usns, []int64{100, 200}) {
		t.Errorf("StopOnReadError walk delivered %v, want [100 200]", strict.usns)
	}
}

// TestVolumeUSNWalkReportsRunPastTheVolume pins NTFS-W19 for a stream walk: a
// $J run that reaches past the volume's last cluster loses the clusters
// outside it as SkipUnaddressable, and the records the image holds there are
// not delivered, because those bytes belong to whatever follows the volume.
func TestVolumeUSNWalkReportsRunPastTheVolume(t *testing.T) {
	const (
		sparse           = 1
		volumeClusters   = usnTestDataCluster + 1 // the journal's second cluster is outside
		bootTotalSectors = 40
		sectorSize       = 512
	)
	records := usnTestRecords(t)
	journal := bytes.Join([][]byte{usnPage(t, records[0], records[1]), usnPage(t, records[2], records[3])}, nil)

	image := buildUSNTestImage(t, journal, sparse, 2, sparse*usnTestClusterSize+uint64(len(journal)))
	WriteUint64LE(image, bootTotalSectors, volumeClusters*usnTestClusterSize/sectorSize)
	vol, err := Open(&mockReaderAt{data: image})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { vol.Close() })
	want := usnStretch{(sparse + 1) * usnTestClusterSize, usnTestClusterSize, SkipUnaddressable}

	var got usnWalkResult
	if err := walkUSNVolume(vol, recordingUSNConfig(&got), &got); err != nil {
		t.Fatalf("OnSkip walk: %v", err)
	}
	if !reflect.DeepEqual(got.stretches, []usnStretch{want}) {
		t.Fatalf("OnSkip calls = %+v after delivering %v, want exactly %+v", got.stretches, got.usns, want)
	}
	checkStreamError(t, got.errs[0], usnStreamName, want, ErrInvalidCluster)
	if !reflect.DeepEqual(got.usns, []int64{100, 200}) {
		t.Errorf("OnSkip walk delivered %v, want only the cluster inside the volume, [100 200]", got.usns)
	}

	var strict usnWalkResult
	err = walkUSNVolume(vol, USNWalkConfig{StopOnReadError: true}, &strict)
	checkStreamError(t, err, usnStreamName, want, ErrInvalidCluster)
	if !reflect.DeepEqual(strict.usns, []int64{100, 200}) {
		t.Errorf("StopOnReadError walk delivered %v, want [100 200]", strict.usns)
	}
}

func TestVolumeUSNWalkHealthyJournalHasNoStretch(t *testing.T) {
	const sparse = 2
	records := usnTestRecords(t)
	journal := bytes.Join([][]byte{usnPage(t, records[0], records[1]), usnPage(t, records[2], records[3])}, nil)

	image := buildUSNTestImage(t, journal, sparse, 2, sparse*usnTestClusterSize+uint64(len(journal)))
	vol, err := Open(&mockReaderAt{data: image})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { vol.Close() })

	var got usnWalkResult
	if err := walkUSNVolume(vol, recordingUSNConfig(&got), &got); err != nil || len(got.stretches) != 0 {
		t.Fatalf("OnSkip walk = %v with calls %+v; want nil and none", err, got.stretches)
	}
	if want := []int64{100, 200, 300, 400}; !reflect.DeepEqual(got.usns, want) {
		t.Errorf("delivered %v, want %v", got.usns, want)
	}

	var strict usnWalkResult
	if err := walkUSNVolume(vol, USNWalkConfig{StopOnReadError: true}, &strict); err != nil {
		t.Errorf("StopOnReadError walk = %v, want nil", err)
	}
}
