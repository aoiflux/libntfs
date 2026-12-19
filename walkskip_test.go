package libntfs

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
)

// Up to v0.3.6 every MFT walk passed over a record it could not read or parse
// and still returned nil. A caller comparing two states of a volume then read a
// lost record as a deleted or a created file, and nothing said the walk was
// incomplete (NTFS-W2). WalkConfig.StopOnReadError and OnSkip close that, with
// the $MFT's own $BITMAP telling a lost record from a free one.

// The walk fixture holds 96 records, so a four-worker walk really runs in
// parallel (minWorkForParallelWalk is 64). Record 0 is the $MFT, 5 the root, and
// 16 to 95 files under the root, of which record 30 is a deleted file. The $MFT
// $BITMAP marks 0, 5 and the live files in use, so the blank system records 1
// to 15 and the deleted file are free.
const (
	walkSkipRecords   = 96
	walkSkipFirstFile = 16
	walkSkipDeleted   = 30
	walkSkipTarget    = 40 // the record each damage case breaks
	walkSkipBlankFree = 12 // a blank record the $BITMAP marks free
)

var walkSkipGeometry = testGeometry{
	bytesPerSector:    512,
	sectorsPerCluster: 8,
	clusterSize:       4096,
	mftCluster:        4,
	totalClusters:     4 + walkSkipRecords/4 + 4,
}

// walkSkipFile builds file record entryNum, named after its number.
func walkSkipFile(t testing.TB, entryNum uint64, flags uint16) []byte {
	t.Helper()
	return buildTestMFTRecord(t, testRecordOpts{
		sequenceNum: 1,
		flags:       flags,
		name:        fmt.Sprintf("f%d", entryNum),
		namespace:   NamespaceWin32,
	})
}

// walkSkipRecordSet returns the fixture's records, for a case to damage.
func walkSkipRecordSet(t testing.TB) map[uint64][]byte {
	t.Helper()
	records := map[uint64][]byte{MFTEntryRoot: testRootRecord(t)}
	for n := uint64(walkSkipFirstFile); n < walkSkipRecords; n++ {
		flags := uint16(MFTFlagInUse)
		if n == walkSkipDeleted {
			flags = 0
		}
		records[n] = walkSkipFile(t, n, flags)
	}
	return records
}

// walkSkipLive lists the records the fixture's $MFT $BITMAP marks in use.
func walkSkipLive() []uint64 {
	live := []uint64{MFTEntryMFT, MFTEntryRoot}
	for n := uint64(walkSkipFirstFile); n < walkSkipRecords; n++ {
		if n != walkSkipDeleted {
			live = append(live, n)
		}
	}
	return live
}

// walkSkipParsable lists the records of the undamaged fixture that parse: the
// live ones and the deleted file.
func walkSkipParsable() []uint64 {
	parsable := []uint64{MFTEntryMFT, MFTEntryRoot}
	for n := uint64(walkSkipFirstFile); n < walkSkipRecords; n++ {
		parsable = append(parsable, n)
	}
	return parsable
}

// buildWalkSkipImage builds the fixture from records, with the $MFT $BITMAP
// given by mftAttrs, or the fixture's own when there are none.
func buildWalkSkipImage(t testing.TB, records map[uint64][]byte, mftAttrs ...[]byte) []byte {
	t.Helper()
	if mftAttrs == nil {
		mftAttrs = [][]byte{mftBitmapAttr(3, walkSkipLive()...)}
	}
	return buildTestNTFSImageGeometryMFT(t, walkSkipGeometry, records, mftAttrs...)
}

// walkSkipPartialRecord builds an in-use file whose $ATTRIBUTE_LIST names a
// second $FILE_NAME in record walkSkipBlankFree, which is blank, so the merge
// comes up short without any other record being lost.
func walkSkipPartialRecord(t testing.TB, entryNum uint64) []byte {
	t.Helper()
	list := slices.Concat(
		testAttrListEntry(AttrTypeStandardInfo, "", 0, MakeFileReference(entryNum, 1), 0),
		testAttrListEntry(AttrTypeFileName, "", 0, MakeFileReference(entryNum, 1), 1),
		testAttrListEntry(AttrTypeFileName, "", 0, MakeFileReference(walkSkipBlankFree, 1), 0),
	)
	return testRawMFTRecord(t, 1, MFTFlagInUse, 0,
		testStandardInfoAttr(),
		testFileNameAttr(1, MFTEntryRoot, fmt.Sprintf("f%d", entryNum), NamespaceWin32),
		buildResidentAttr(AttrTypeAttributeList, 2, list),
	)
}

// walkSkipFileWithSI builds in-use file record entryNum, named after its
// number, holding si as its $STANDARD_INFORMATION, or none when si is nil.
func walkSkipFileWithSI(t testing.TB, entryNum uint64, si []byte) []byte {
	t.Helper()
	var attrs [][]byte
	if si != nil {
		attrs = append(attrs, si)
	}
	attrs = append(attrs, testFileNameAttr(1, MFTEntryRoot, fmt.Sprintf("f%d", entryNum), NamespaceWin32))
	return testRawMFTRecord(t, 1, MFTFlagInUse, 0, attrs...)
}

// shortStandardInfoAttr is a $STANDARD_INFORMATION cut off inside the 48 bytes
// every one holds, part way through the file attributes.
func shortStandardInfoAttr() []byte {
	const cutShort = 34
	return buildResidentAttr(AttrTypeStandardInfo, 0, testStandardInfoValue()[:cutShort])
}

// nonResidentStandardInfoAttr is a $STANDARD_INFORMATION stored outside the
// record, which NTFS never does: its value is in no cluster at all.
func nonResidentStandardInfoAttr(t testing.TB) []byte {
	return buildNonResidentExtent(t, AttrTypeStandardInfo, 0, 0, 0, nil, 4096, 72)
}

// walkSkipWalker runs one of the record walks, calling got for each record it
// delivers, in delivery order.
type walkSkipWalker struct {
	name string
	run  func(v *Volume, cfg WalkConfig, got func(entryNum uint64)) error
	// named is set for a walk that delivers only records past the system ones
	// that carry a name, as a report does.
	named bool
	// paths is set for a walk that knows the path of a record that parsed.
	paths bool
}

// walkSkipWalkers is every walk the guarantees apply to, sequential and
// parallel.
func walkSkipWalkers() []walkSkipWalker {
	parallel := func(cfg WalkConfig) WalkConfig {
		cfg.Workers, cfg.BatchSize = 4, 8
		return cfg
	}
	walkMFT := func(v *Volume, cfg WalkConfig, got func(uint64)) error {
		return v.WalkMFT(context.Background(), cfg, func(entryNum uint64, _ *MFTEntry) error {
			got(entryNum)
			return nil
		})
	}
	walkFiles := func(v *Volume, cfg WalkConfig, got func(uint64)) error {
		return v.WalkFiles(context.Background(), cfg, func(_ string, _ uint64, _ uint16, e *MFTEntry) error {
			got(uint64(e.RecordNumber))
			return nil
		})
	}
	report := func(v *Volume, cfg WalkConfig, got func(uint64)) error {
		r, err := v.ReportWithConfig(context.Background(), cfg)
		if err != nil {
			return err
		}
		for _, f := range r.Files {
			got(f.EntryNumber)
		}
		return nil
	}

	return []walkSkipWalker{
		{name: "WalkMFT", run: walkMFT},
		{name: "WalkMFT parallel", run: func(v *Volume, cfg WalkConfig, got func(uint64)) error {
			return walkMFT(v, parallel(cfg), got)
		}},
		{name: "WalkFiles", run: walkFiles, paths: true},
		{name: "WalkFiles parallel", run: func(v *Volume, cfg WalkConfig, got func(uint64)) error {
			return walkFiles(v, parallel(cfg), got)
		}, paths: true},
		{name: "ReportWithConfig", run: report, named: true, paths: true},
		{name: "ReportWithConfig parallel", run: func(v *Volume, cfg WalkConfig, got func(uint64)) error {
			return report(v, parallel(cfg), got)
		}, named: true, paths: true},
	}
}

// expect narrows the records a walk over the whole table delivers to those
// this walker delivers.
func (w walkSkipWalker) expect(records []uint64) []uint64 {
	if !w.named {
		return records
	}
	return slices.DeleteFunc(slices.Clone(records), func(n uint64) bool {
		return n <= MFTEntryExtend
	})
}

// skipCall is one OnSkip call.
type skipCall struct {
	path     string
	entryNum uint64
	reason   SkipReason
	err      error
}

// walkResult is what one walk delivered, reported and returned.
type walkResult struct {
	delivered []uint64
	skips     []skipCall
	err       error
}

// runWalk walks v once with cfg. With record set, OnSkip records each call and
// returns onSkipErr.
func runWalk(v *Volume, w walkSkipWalker, cfg WalkConfig, record bool, onSkipErr error) walkResult {
	var res walkResult
	if record {
		cfg.OnSkip = func(path string, entryNum uint64, reason SkipReason, err error) error {
			res.skips = append(res.skips, skipCall{path, entryNum, reason, err})
			return onSkipErr
		}
	}
	res.err = w.run(v, cfg, func(entryNum uint64) {
		res.delivered = append(res.delivered, entryNum)
	})
	return res
}

// requireSkipError checks that err names record entryNum and matches match.
func requireSkipError(t *testing.T, err error, entryNum uint64, match error) {
	t.Helper()
	var me *MFTError
	if !errors.As(err, &me) || me.Entry != entryNum {
		t.Fatalf("error = %v, want an *MFTError naming record %d", err, entryNum)
	}
	if !errors.Is(err, match) {
		t.Fatalf("error = %v, want it to match %v", err, match)
	}
}

// requirePrefixBefore checks that got is the start of want and holds nothing
// at or past entryNum: a walk that stops there delivers only what came first.
func requirePrefixBefore(t *testing.T, got, want []uint64, entryNum uint64) {
	t.Helper()
	if len(got) > len(want) || !slices.Equal(got, want[:len(got)]) {
		t.Fatalf("delivered %v, want a prefix of %v", got, want)
	}
	if len(got) > 0 && got[len(got)-1] >= entryNum {
		t.Fatalf("delivered %v, want nothing at or past record %d", got, entryNum)
	}
}

// errStopWalk is what a test's OnSkip returns to stop the walk.
var errStopWalk = errors.New("stop the walk")

// TestWalkSkipReasons covers NTFS-W2 for every reason a live record can be
// lost, and NTFS-W16 for each way its $STANDARD_INFORMATION can be, through
// every walk: the default walk passes over it as v0.3.6 did, StopOnReadError
// refuses it, OnSkip reports it once, and an OnSkip error comes back unchanged.
func TestWalkSkipReasons(t *testing.T) {
	targetOffset := mftRecordOffset(walkSkipGeometry, walkSkipTarget)
	replace := func(record func(t testing.TB) []byte) func(t testing.TB, records map[uint64][]byte) {
		return func(t testing.TB, records map[uint64][]byte) {
			records[walkSkipTarget] = record(t)
		}
	}
	withMagic := func(magic uint32) func(t testing.TB) []byte {
		return func(t testing.TB) []byte {
			return buildTestMFTRecord(t, testRecordOpts{magic: magic, sequenceNum: 1, flags: MFTFlagInUse, name: "f40", namespace: NamespaceWin32})
		}
	}

	tests := []struct {
		name      string
		damage    func(t testing.TB, records map[uint64][]byte)
		bad       [][2]int64 // byte ranges that fail to read
		reason    SkipReason // "" for a fixture with nothing to report
		match     error      // what the reported error matches
		delivered bool       // the damaged record is still delivered
	}{
		{name: "healthy"},
		{
			name:   "read error",
			bad:    [][2]int64{{targetOffset, targetOffset + DefaultMFTRecordSize}},
			reason: SkipReadError,
			match:  errUnreadableSector,
		},
		{
			name:   "bad signature",
			damage: replace(withMagic(0x21212121)),
			reason: SkipCorruptRecord,
			match:  ErrInvalidMFTEntry,
		},
		{
			name:   "BAAD",
			damage: replace(withMagic(MFTMagicBAAD)),
			reason: SkipCorruptRecord,
			match:  ErrMFTEntryBAAD,
		},
		{
			name:   "blank but in use",
			damage: func(_ testing.TB, records map[uint64][]byte) { delete(records, walkSkipTarget) },
			reason: SkipCorruptRecord,
			match:  ErrMFTEntryBlank,
		},
		{
			name: "torn",
			damage: func(_ testing.TB, records map[uint64][]byte) {
				records[walkSkipTarget] = tornRecord(records[walkSkipTarget])
			},
			reason: SkipTornRecord,
			match:  ErrUpdateSequence,
		},
		{
			name:      "partial",
			damage:    replace(func(t testing.TB) []byte { return walkSkipPartialRecord(t, walkSkipTarget) }),
			reason:    SkipPartialRecord,
			match:     ErrIncompleteAttributeList,
			delivered: true,
		},
		// Up to v0.3.6 a live file whose $STANDARD_INFORMATION was lost was
		// delivered whole, and read as a file with no timestamps; a caller
		// comparing two states saw its times change to zero (NTFS-W16).
		{
			name:      "standard information cut short",
			damage:    replace(func(t testing.TB) []byte { return walkSkipFileWithSI(t, walkSkipTarget, shortStandardInfoAttr()) }),
			reason:    SkipPartialRecord,
			match:     ErrInvalidStandardInformation,
			delivered: true,
		},
		{
			name: "standard information non-resident",
			damage: replace(func(t testing.TB) []byte {
				return walkSkipFileWithSI(t, walkSkipTarget, nonResidentStandardInfoAttr(t))
			}),
			reason:    SkipPartialRecord,
			match:     ErrInvalidStandardInformation,
			delivered: true,
		},
		{
			name:      "standard information missing",
			damage:    replace(func(t testing.TB) []byte { return walkSkipFileWithSI(t, walkSkipTarget, nil) }),
			reason:    SkipPartialRecord,
			match:     ErrInvalidStandardInformation,
			delivered: true,
		},
		// Up to v0.3.6 a live file whose record held no unnamed $DATA, though
		// its $FILE_NAME gave it a size, was delivered whole and read as empty
		// (NTFS-W24).
		{
			name: "data stream lost",
			damage: replace(func(t testing.TB) []byte {
				return buildTestMFTRecord(t, testRecordOpts{sequenceNum: 1, flags: MFTFlagInUse, name: "f40",
					namespace: NamespaceWin32, fileNameSize: testClusterSize})
			}),
			reason:    SkipPartialRecord,
			match:     ErrDataStreamLost,
			delivered: true,
		},
	}

	for _, tt := range tests {
		records := walkSkipRecordSet(t)
		if tt.damage != nil {
			tt.damage(t, records)
		}
		image := buildWalkSkipImage(t, records)

		// What every walk over this table delivers when nothing stops it.
		reachable := walkSkipParsable()
		if tt.reason != "" && !tt.delivered {
			reachable = slices.DeleteFunc(reachable, func(n uint64) bool { return n == walkSkipTarget })
		}

		for _, w := range walkSkipWalkers() {
			t.Run(tt.name+"/"+w.name, func(t *testing.T) {
				v, err := Open(&faultyReaderAt{data: image, bad: tt.bad})
				if err != nil {
					t.Fatalf("Open: %v", err)
				}
				defer v.Close()
				want := w.expect(reachable)

				// The default walk is v0.3.6's: silent, and the same records.
				res := runWalk(v, w, WalkConfig{}, false, nil)
				if res.err != nil || !slices.Equal(res.delivered, want) {
					t.Fatalf("default walk = %v delivering %v, want nil delivering %v", res.err, res.delivered, want)
				}

				res = runWalk(v, w, WalkConfig{StopOnReadError: true}, false, nil)
				if tt.reason == "" {
					if res.err != nil || !slices.Equal(res.delivered, want) {
						t.Fatalf("StopOnReadError walk = %v delivering %v, want nil delivering %v", res.err, res.delivered, want)
					}
				} else {
					requireSkipError(t, res.err, walkSkipTarget, tt.match)
					requirePrefixBefore(t, res.delivered, want, walkSkipTarget)
				}

				res = runWalk(v, w, WalkConfig{}, true, nil)
				if res.err != nil || !slices.Equal(res.delivered, want) {
					t.Fatalf("OnSkip walk = %v delivering %v, want nil delivering %v", res.err, res.delivered, want)
				}
				if tt.reason == "" {
					if len(res.skips) != 0 {
						t.Fatalf("OnSkip called %+v on a healthy volume, want no calls", res.skips)
					}
					return
				}
				if len(res.skips) != 1 {
					t.Fatalf("OnSkip called %d times (%+v), want once", len(res.skips), res.skips)
				}
				call := res.skips[0]
				wantPath := ""
				if tt.delivered && w.paths {
					wantPath = fmt.Sprintf("/f%d", walkSkipTarget)
				}
				if call.entryNum != walkSkipTarget || call.reason != tt.reason || call.path != wantPath {
					t.Fatalf("OnSkip(%q, %d, %q), want (%q, %d, %q)",
						call.path, call.entryNum, call.reason, wantPath, walkSkipTarget, tt.reason)
				}
				requireSkipError(t, call.err, walkSkipTarget, tt.match)
				if tt.reason == SkipReadError {
					var ioErr *IOError
					if !errors.As(call.err, &ioErr) {
						t.Fatalf("read error %v, want it to carry the *IOError", call.err)
					}
				}

				// An error from OnSkip stops the walk and comes back as is.
				res = runWalk(v, w, WalkConfig{}, true, errStopWalk)
				if res.err != errStopWalk {
					t.Fatalf("walk returned %v when OnSkip failed, want errStopWalk unchanged", res.err)
				}
				requirePrefixBefore(t, res.delivered, want, walkSkipTarget)
			})
		}
	}
}

// TestWalkStandardInformationOnlyOnLiveFiles covers where NTFS-W16 stops. Only
// a file has a $STANDARD_INFORMATION to lose: an extension record carries none,
// and a record whose own header says it is free holds no file, even when the
// $MFT $BITMAP marks it in use. Neither is reported.
func TestWalkStandardInformationOnlyOnLiveFiles(t *testing.T) {
	const (
		extension = walkSkipTarget     // an in-use extension record of the file after it
		unmarked  = walkSkipTarget + 2 // in use by the bitmap, free by its header
	)
	records := walkSkipRecordSet(t)
	records[extension] = testRawMFTRecord(t, 1, MFTFlagInUse, MakeFileReference(extension+1, 1),
		buildResidentAttr(AttrTypeData, 0, []byte("held for record 41")))
	records[unmarked] = testRawMFTRecord(t, 1, 0, 0,
		testFileNameAttr(1, MFTEntryRoot, fmt.Sprintf("f%d", unmarked), NamespaceWin32))
	image := buildWalkSkipImage(t, records)

	for _, w := range walkSkipWalkers() {
		t.Run(w.name, func(t *testing.T) {
			v, err := Open(&faultyReaderAt{data: image})
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			defer v.Close()

			plain := runWalk(v, w, WalkConfig{}, false, nil)
			if plain.err != nil {
				t.Fatalf("default walk: %v", plain.err)
			}
			strict := runWalk(v, w, WalkConfig{StopOnReadError: true}, false, nil)
			if strict.err != nil || !slices.Equal(strict.delivered, plain.delivered) {
				t.Fatalf("StopOnReadError walk = %v delivering %v, want nil delivering %v",
					strict.err, strict.delivered, plain.delivered)
			}
			reported := runWalk(v, w, WalkConfig{}, true, nil)
			if reported.err != nil || len(reported.skips) != 0 || !slices.Equal(reported.delivered, plain.delivered) {
				t.Fatalf("OnSkip walk = %v reporting %+v delivering %v, want nil, no reports, delivering %v",
					reported.err, reported.skips, reported.delivered, plain.delivered)
			}
		})
	}
}

// TestWalkReportsBothLostPartsOnce covers a live file that has lost both an
// extension record and its $STANDARD_INFORMATION. A walk reports each record
// once, so the one report says both, and StopOnReadError still fails with an
// *MFTError naming the record.
func TestWalkReportsBothLostPartsOnce(t *testing.T) {
	list := slices.Concat(
		testAttrListEntry(AttrTypeFileName, "", 0, MakeFileReference(walkSkipTarget, 1), 1),
		testAttrListEntry(AttrTypeFileName, "", 0, MakeFileReference(walkSkipBlankFree, 1), 0),
	)
	records := walkSkipRecordSet(t)
	records[walkSkipTarget] = testRawMFTRecord(t, 1, MFTFlagInUse, 0,
		testFileNameAttr(1, MFTEntryRoot, fmt.Sprintf("f%d", walkSkipTarget), NamespaceWin32),
		buildResidentAttr(AttrTypeAttributeList, 2, list))
	image := buildWalkSkipImage(t, records)

	for _, w := range walkSkipWalkers() {
		t.Run(w.name, func(t *testing.T) {
			v, err := Open(&faultyReaderAt{data: image})
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			defer v.Close()

			res := runWalk(v, w, WalkConfig{}, true, nil)
			if res.err != nil || len(res.skips) != 1 || res.skips[0].reason != SkipPartialRecord {
				t.Fatalf("OnSkip walk = %v reporting %+v, want nil and one partial-record report", res.err, res.skips)
			}
			for _, match := range []error{ErrIncompleteAttributeList, ErrInvalidStandardInformation} {
				requireSkipError(t, res.skips[0].err, walkSkipTarget, match)
			}

			res = runWalk(v, w, WalkConfig{StopOnReadError: true}, false, nil)
			if me, ok := res.err.(*MFTError); !ok || me.Entry != walkSkipTarget {
				t.Fatalf("StopOnReadError walk = %v (%T), want an *MFTError naming record %d", res.err, res.err, walkSkipTarget)
			}
		})
	}
}

// TestPathWalksReportUnparsableNames covers a live record one of whose
// $FILE_NAMEs does not parse. WalkFiles and ReportWithConfig file each record
// under its name, so keeping such a record means guessing where it sits: under
// its 8.3 name when the long one is lost, under OrphanDir when no name is left,
// or, in a report, nowhere. A caller comparing paths reads that guess as a move,
// a creation or a deletion. With StopOnReadError or OnSkip those walks report
// the record as SkipCorruptRecord instead, and file its children under
// OrphanDir, as for any directory a walk skips. WalkMFT reads no names, so it
// delivers the record, and default walks keep v0.3.6's guesses.
func TestPathWalksReportUnparsableNames(t *testing.T) {
	const (
		dir      = walkSkipTarget      // a directory whose long name is lost; its 8.3 name parses
		child    = walkSkipTarget + 1  // a file in that directory
		nameless = walkSkipTarget + 10 // a file whose only name is lost
		// cutShort ends a $FILE_NAME inside the 66 fixed bytes every one starts with.
		cutShort = 40
	)
	lostName := func(attrID uint16, name string) []byte {
		value := buildFileNameAttrValue(MFTEntryRoot, 1, name, NamespaceWin32, 0, 0, FileAttrArchive)
		return buildResidentAttr(AttrTypeFileName, attrID, value[:cutShort])
	}
	records := walkSkipRecordSet(t)
	records[dir] = testRawMFTRecord(t, 1, MFTFlagInUse|MFTFlagDirectory, 0, testStandardInfoAttr(),
		lostName(1, "directory"), testFileNameAttr(2, MFTEntryRoot, "DIRECT~1", NamespaceDOS))
	records[child] = testRawMFTRecord(t, 1, MFTFlagInUse, 0, testStandardInfoAttr(),
		testFileNameAttr(1, dir, "child", NamespaceWin32))
	records[nameless] = testRawMFTRecord(t, 1, MFTFlagInUse, 0, testStandardInfoAttr(), lostName(1, "nameless"))
	image := buildWalkSkipImage(t, records)

	v, err := Open(&faultyReaderAt{data: image})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer v.Close()
	ctx := context.Background()

	pathWalks := []struct {
		name string
		run  func(cfg WalkConfig) (map[uint64]string, error)
	}{
		{"WalkFiles", func(cfg WalkConfig) (map[uint64]string, error) {
			paths := map[uint64]string{}
			err := v.WalkFiles(ctx, cfg, func(path string, _ uint64, _ uint16, e *MFTEntry) error {
				paths[uint64(e.RecordNumber)] = path
				return nil
			})
			return paths, err
		}},
		{"ReportWithConfig", func(cfg WalkConfig) (map[uint64]string, error) {
			r, err := v.ReportWithConfig(ctx, cfg)
			if err != nil {
				return nil, err
			}
			paths := map[uint64]string{}
			for _, f := range r.Files {
				paths[f.EntryNumber] = f.Filename
			}
			return paths, nil
		}},
	}
	for _, pw := range pathWalks {
		for _, workers := range []int{WorkersSequential, 4} {
			t.Run(fmt.Sprintf("%s/workers=%d", pw.name, workers), func(t *testing.T) {
				base := WalkConfig{Workers: workers, BatchSize: 8}

				// The default walk keeps v0.3.6's guesses.
				paths, err := pw.run(base)
				if err != nil {
					t.Fatalf("default walk: %v", err)
				}
				if paths[dir] != "/DIRECT~1" || paths[child] != "/DIRECT~1/child" {
					t.Fatalf("default walk filed %d at %q and %d at %q, want the 8.3 guesses",
						dir, paths[dir], child, paths[child])
				}

				strict := base
				strict.StopOnReadError = true
				_, err = pw.run(strict)
				requireSkipError(t, err, dir, ErrInvalidAttribute)
				var attrErr *AttributeError
				if !errors.As(err, &attrErr) || attrErr.Type != AttrTypeFileName {
					t.Fatalf("error = %v, want it to carry the $FILE_NAME's *AttributeError", err)
				}

				var skips []skipCall
				reporting := base
				reporting.OnSkip = func(path string, entryNum uint64, reason SkipReason, err error) error {
					skips = append(skips, skipCall{path, entryNum, reason, err})
					return nil
				}
				paths, err = pw.run(reporting)
				if err != nil {
					t.Fatalf("OnSkip walk: %v", err)
				}
				if len(skips) != 2 {
					t.Fatalf("OnSkip called %+v, want records %d and %d", skips, dir, nameless)
				}
				for i, want := range []uint64{dir, nameless} {
					call := skips[i]
					if call.path != "" || call.entryNum != want || call.reason != SkipCorruptRecord {
						t.Fatalf("OnSkip(%q, %d, %q), want (\"\", %d, %q)",
							call.path, call.entryNum, call.reason, want, SkipCorruptRecord)
					}
					requireSkipError(t, call.err, want, ErrInvalidAttribute)
				}
				if _, ok := paths[dir]; ok {
					t.Errorf("record %d delivered at %q after it was reported", dir, paths[dir])
				}
				if _, ok := paths[nameless]; ok {
					t.Errorf("record %d delivered at %q after it was reported", nameless, paths[nameless])
				}
				if paths[child] != orphanPath(child) {
					t.Errorf("record %d filed at %q, want %q: its directory was skipped", child, paths[child], orphanPath(child))
				}
				if want := fmt.Sprintf("/f%d", walkSkipFirstFile); paths[walkSkipFirstFile] != want {
					t.Errorf("record %d filed at %q, want %q", walkSkipFirstFile, paths[walkSkipFirstFile], want)
				}
			})
		}
	}

	// WalkMFT reads no names, so the records are whole to it.
	var walked []uint64
	err = v.WalkMFT(ctx, WalkConfig{OnSkip: func(path string, entryNum uint64, reason SkipReason, err error) error {
		t.Errorf("WalkMFT OnSkip(%q, %d, %q, %v), want no calls", path, entryNum, reason, err)
		return nil
	}}, func(entryNum uint64, _ *MFTEntry) error {
		walked = append(walked, entryNum)
		return nil
	})
	if err != nil || !slices.Contains(walked, dir) || !slices.Contains(walked, nameless) {
		t.Fatalf("WalkMFT = %v delivering %v, want nil delivering records %d and %d", err, walked, dir, nameless)
	}
}

// TestWalkReportsUnaddressableRecords covers records the $MFT's run list does
// not locate: one in a sparse run, and one past the runs that the $MFT still
// declares (NTFS-W3's tail). Each in-use one is reported; free ones are not.
func TestWalkReportsUnaddressableRecords(t *testing.T) {
	const (
		clusterSize = 4096
		declared    = 5 * clusterSize // records 0 to 19
		sparseLive  = 9               // records 8 to 11 lie in the sparse run
		sparseFree  = 10
		kept        = 13 // a file in the last extent
		tailLive    = 17 // records 16 to 19 lie past the runs
		tailFree    = 18
	)
	layout := []DataRun{
		{StartCluster: mftFirstExtent, LengthClusters: 2},
		{LengthClusters: 1, IsSparse: true},
		{StartCluster: 10, LengthClusters: 1},
	}
	mftRecord := testRawMFTRecord(t, 1, MFTFlagInUse, 0,
		testStandardInfoAttr(),
		testFileNameAttr(1, MFTEntryRoot, "$MFT", NamespaceWin32),
		buildMFTDataExtent(t, 2, 0, 4, layout, declared, declared),
		mftBitmapAttr(3, MFTEntryMFT, MFTEntryRoot, sparseLive, kept, tailLive),
	)
	image := buildLaidOutMFTImage(t, layout, mftRecord, map[uint64][]byte{
		MFTEntryRoot: testRootRecord(t),
		kept:         testFileRecord(t, "kept.txt"),
	})

	for _, w := range walkSkipWalkers() {
		t.Run(w.name, func(t *testing.T) {
			v, err := Open(&mockReaderAt{data: image})
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			defer v.Close()
			want := w.expect([]uint64{MFTEntryMFT, MFTEntryRoot, kept})

			res := runWalk(v, w, WalkConfig{}, false, nil)
			if res.err != nil || !slices.Equal(res.delivered, want) {
				t.Fatalf("default walk = %v delivering %v, want nil delivering %v", res.err, res.delivered, want)
			}

			res = runWalk(v, w, WalkConfig{StopOnReadError: true}, false, nil)
			requireSkipError(t, res.err, sparseLive, ErrMFTEntryUnaddressable)
			requirePrefixBefore(t, res.delivered, want, sparseLive)

			res = runWalk(v, w, WalkConfig{}, true, nil)
			if res.err != nil || !slices.Equal(res.delivered, want) {
				t.Fatalf("OnSkip walk = %v delivering %v, want nil delivering %v", res.err, res.delivered, want)
			}
			var skipped []uint64
			for _, call := range res.skips {
				if call.reason != SkipUnaddressable || call.path != "" {
					t.Errorf("OnSkip(%q, %d, %q), want an unaddressable record with no path", call.path, call.entryNum, call.reason)
				}
				requireSkipError(t, call.err, call.entryNum, ErrMFTEntryUnaddressable)
				skipped = append(skipped, call.entryNum)
			}
			if wantSkipped := []uint64{sparseLive, tailLive}; !slices.Equal(skipped, wantSkipped) {
				t.Fatalf("OnSkip reported %v, want %v", skipped, wantSkipped)
			}

			// The free records in the same places are free space, not losses.
			for _, n := range []uint64{sparseFree, tailFree} {
				if inUse, err := v.MFTRecordInUse(n); err != nil || inUse {
					t.Errorf("MFTRecordInUse(%d) = %v, %v, want free", n, inUse, err)
				}
			}
		})
	}
}

// TestMFTRecordInUseSeparatesFreeFromLost covers the three outcomes a caller
// needs to prove a file really is absent: in use, free, and in use but
// unreadable.
func TestMFTRecordInUseSeparatesFreeFromLost(t *testing.T) {
	records := walkSkipRecordSet(t)
	records[walkSkipTarget] = tornRecord(records[walkSkipTarget])
	v, err := Open(&mockReaderAt{data: buildWalkSkipImage(t, records)})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer v.Close()

	tests := []struct {
		name     string
		entryNum uint64
		inUse    bool
		parses   bool
	}{
		{"the $MFT itself", MFTEntryMFT, true, true},
		{"a live file", walkSkipTarget + 1, true, true},
		{"a deleted file that still parses", walkSkipDeleted, false, true},
		{"a blank system record", walkSkipBlankFree, false, false},
		{"a live record that is torn", walkSkipTarget, true, false},
		{"a record past the $MFT", walkSkipRecords * 4, false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			inUse, err := v.MFTRecordInUse(tt.entryNum)
			if err != nil || inUse != tt.inUse {
				t.Fatalf("MFTRecordInUse(%d) = %v, %v, want %v, nil", tt.entryNum, inUse, err, tt.inUse)
			}
			entry, err := v.GetMFTEntry(tt.entryNum)
			if (err == nil) != tt.parses {
				t.Fatalf("GetMFTEntry(%d) error = %v, want parses = %v", tt.entryNum, err, tt.parses)
			}
			if tt.parses && tt.inUse && entry.SequenceNum != 1 && tt.entryNum != MFTEntryMFT {
				t.Fatalf("record %d sequence number = %d, want 1", tt.entryNum, entry.SequenceNum)
			}
		})
	}

	v.Close()
	if _, err := v.MFTRecordInUse(MFTEntryMFT); !errors.Is(err, ErrVolumeClosed) {
		t.Fatalf("MFTRecordInUse on a closed volume = %v, want ErrVolumeClosed", err)
	}
}

// TestGuaranteedWalkNeedsTheMFTBitmap checks that a walk promising to account
// for every live record refuses to start without the bitmap that says which
// records are live, rather than guess, while a default walk is unaffected.
func TestGuaranteedWalkNeedsTheMFTBitmap(t *testing.T) {
	tests := []struct {
		name     string
		mftAttrs [][]byte
	}{
		{"no $BITMAP", [][]byte{}},
		{"$BITMAP covers fewer records than the $MFT", [][]byte{mftBitmapAttr(3, MFTEntryMFT, MFTEntryRoot)}},
		{"$BITMAP does not mark the $MFT in use", [][]byte{mftBitmapAttr(3, MFTEntryRoot, walkSkipRecords-1)}},
	}

	for _, tt := range tests {
		image := buildWalkSkipImage(t, walkSkipRecordSet(t), tt.mftAttrs...)
		for _, w := range walkSkipWalkers() {
			t.Run(tt.name+"/"+w.name, func(t *testing.T) {
				v, err := Open(&mockReaderAt{data: image})
				if err != nil {
					t.Fatalf("Open: %v", err)
				}
				defer v.Close()

				res := runWalk(v, w, WalkConfig{}, false, nil)
				if want := w.expect(walkSkipParsable()); res.err != nil || !slices.Equal(res.delivered, want) {
					t.Fatalf("default walk = %v delivering %v, want nil delivering %v", res.err, res.delivered, want)
				}

				for _, cfg := range []struct {
					name   string
					cfg    WalkConfig
					record bool
				}{
					{"StopOnReadError", WalkConfig{StopOnReadError: true}, false},
					{"OnSkip", WalkConfig{}, true},
				} {
					res := runWalk(v, w, cfg.cfg, cfg.record, nil)
					if !errors.Is(res.err, ErrInvalidMFTBitmap) || len(res.delivered) != 0 || len(res.skips) != 0 {
						t.Fatalf("%s walk = %v delivering %v, skipping %+v; want ErrInvalidMFTBitmap before anything",
							cfg.name, res.err, res.delivered, res.skips)
					}
				}

				if _, err := v.MFTRecordInUse(MFTEntryRoot); !errors.Is(err, ErrInvalidMFTBitmap) {
					t.Fatalf("MFTRecordInUse = %v, want ErrInvalidMFTBitmap", err)
				}
			})
		}
	}
}

// TestConcurrentWalksKeepTheirOwnSkips runs walks over one volume at once, each
// with its own OnSkip, beside default walks and bitmap lookups, all starting
// before the $MFT $BITMAP has been loaded. Each must see the whole skip list and
// nothing of another's: the skips belong to the walk, not to the volume. Run it
// under -race.
func TestConcurrentWalksKeepTheirOwnSkips(t *testing.T) {
	const (
		torn    = 40
		corrupt = 50
		partial = 60
		unread  = 70
	)
	records := walkSkipRecordSet(t)
	records[torn] = tornRecord(records[torn])
	records[corrupt] = buildTestMFTRecord(t, testRecordOpts{magic: 0x21212121, flags: MFTFlagInUse, name: "f50", namespace: NamespaceWin32})
	records[partial] = walkSkipPartialRecord(t, partial)
	unreadOffset := mftRecordOffset(walkSkipGeometry, unread)
	reader := &faultyReaderAt{
		data: buildWalkSkipImage(t, records),
		bad:  [][2]int64{{unreadOffset, unreadOffset + DefaultMFTRecordSize}},
	}

	v, err := Open(reader)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer v.Close()

	wantDelivered := slices.DeleteFunc(walkSkipParsable(), func(n uint64) bool {
		return n == torn || n == corrupt || n == unread
	})
	wantSkips := func(w walkSkipWalker) []skipCall {
		partialPath := ""
		if w.paths {
			partialPath = fmt.Sprintf("/f%d", partial)
		}
		return []skipCall{
			{entryNum: torn, reason: SkipTornRecord},
			{entryNum: corrupt, reason: SkipCorruptRecord},
			{path: partialPath, entryNum: partial, reason: SkipPartialRecord},
			{entryNum: unread, reason: SkipReadError},
		}
	}

	walkers := walkSkipWalkers()
	byName := func(name string) walkSkipWalker {
		for _, w := range walkers {
			if w.name == name {
				return w
			}
		}
		t.Fatalf("no walker %q", name)
		return walkSkipWalker{}
	}
	jobs := []struct {
		walker walkSkipWalker
		record bool // OnSkip set; otherwise a default walk
	}{
		{byName("WalkMFT parallel"), true},
		{byName("WalkFiles parallel"), true},
		{byName("WalkMFT parallel"), false},
		{byName("WalkMFT"), true},
		{byName("WalkFiles"), true},
		{byName("WalkFiles parallel"), false},
	}

	results := make([]walkResult, len(jobs))
	inUse := make([]error, len(jobs))
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i, job := range jobs {
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			results[i] = runWalk(v, job.walker, WalkConfig{}, job.record, nil)
		}()
		go func() {
			defer wg.Done()
			<-start
			if live, err := v.MFTRecordInUse(torn); err != nil || !live {
				inUse[i] = fmt.Errorf("MFTRecordInUse(%d) = %v, %v, want in use", torn, live, err)
			}
		}()
	}
	close(start)
	wg.Wait()

	for i, job := range jobs {
		res := results[i]
		if res.err != nil || !slices.Equal(res.delivered, wantDelivered) {
			t.Errorf("walk %d (%s): %v delivering %v, want nil delivering %v", i, job.walker.name, res.err, res.delivered, wantDelivered)
		}
		var want []skipCall
		if job.record {
			want = wantSkips(job.walker)
		}
		got := make([]skipCall, len(res.skips))
		for j, call := range res.skips {
			got[j] = skipCall{path: call.path, entryNum: call.entryNum, reason: call.reason}
		}
		if !slices.Equal(got, want) {
			t.Errorf("walk %d (%s): skips %+v, want %+v", i, job.walker.name, got, want)
		}
		if inUse[i] != nil {
			t.Error(inUse[i])
		}
	}
}

// TestWalkConfigNormalizeKeepsSkipOptions checks the new options survive
// normalize, which builds its result field by field.
func TestWalkConfigNormalizeKeepsSkipOptions(t *testing.T) {
	called := false
	cfg := WalkConfig{
		Workers:         4,
		StopOnReadError: true,
		OnSkip: func(string, uint64, SkipReason, error) error {
			called = true
			return nil
		},
	}
	got := cfg.normalize(1 << 20)
	if !got.StopOnReadError || got.OnSkip == nil {
		t.Fatalf("normalize dropped the skip options: StopOnReadError %v, OnSkip set %v", got.StopOnReadError, got.OnSkip != nil)
	}
	if err := got.OnSkip("", 0, SkipReadError, nil); err != nil || !called {
		t.Fatalf("normalize kept an OnSkip that is not the caller's")
	}
}
