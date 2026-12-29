package libntfs

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
)

// $Secure keeps each security descriptor once in $SDS, which NTFS writes in
// 256 KiB blocks each followed by a mirror copy, and lists every security ID in
// use in its $SII index, with where that ID's $SDS entry lies. Up to v0.3.6 the
// walk and the lookup read $SDS in one go: a read that failed past the first
// byte cut $SDS short without a word, a run list that ended early read as
// padding, an entry that did not parse was dropped, and SecurityDescriptorByID
// called every one of those IDs absent (NTFS-W9, NTFS-W10). $SII is now the
// authority a walk is judged against, as the $MFT $BITMAP is for MFT records.

// The fixtures use the default geometry: 4 KiB clusters, records 0-15 in
// clusters 4-7, data clusters from 8 up.
const (
	sdsTestCluster        = 4096
	sdsTestPrimaryCluster = 12 // image cluster holding the first $SDS block
	sdsTestMirrorCluster  = 14 // image cluster holding its mirror
	sdsTestSecondCluster  = 13 // image cluster holding a two-cluster block's second half
	sdsTestMirrorVCN      = sdsMirrorDistance / sdsTestCluster
)

// sdsTestIDs are the security IDs the fixtures carry; NTFS numbers them from 256.
var sdsTestIDs = []uint32{256, 257, 258}

// sdsTestOwner is the owner SID each fixture descriptor names, distinct per ID
// so a test can tell which descriptor it was handed.
func sdsTestOwner(id uint32) string {
	return fmt.Sprintf("S-1-5-21-1-2-3-%d", id)
}

// sdsTestEntry builds the $SDS entry for id as it lies at offset.
func sdsTestEntry(id uint32, offset uint64) []byte {
	descriptor := buildSecurityDescriptor(buildSID(5, 21, 1, 2, 3, id), buildSID(5, 18), nil)
	return buildSDSEntry(id, offset, descriptor)
}

// sdsTestBlock packs the entries for ids from stream offset 0, as NTFS packs
// them, and returns the block and the $SDS header of each entry, which is what
// $SII lists.
func sdsTestBlock(ids ...uint32) (block []byte, headers map[uint32][]byte) {
	headers = make(map[uint32][]byte)
	for _, id := range ids {
		entry := sdsTestEntry(id, uint64(len(block)))
		headers[id] = slices.Clone(entry[:SDSEntryHeaderSize])
		block = append(block, entry...)
	}
	return block, headers
}

// sdsTestListed returns the $SII entries for ids, in the ascending ID order an
// index holds them.
func sdsTestListed(headers map[uint32][]byte, ids ...uint32) [][]byte {
	ids = slices.Sorted(slices.Values(ids))
	listed := make([][]byte, 0, len(ids))
	for _, id := range ids {
		listed = append(listed, headers[id])
	}
	return listed
}

// breakSDSEntry makes the entry header h describes, within block, read but not
// parse: its descriptor's owner SID offset points far past the descriptor.
func breakSDSEntry(block, h []byte) {
	at := int(ReadUint64LE(h, 8)) + SDSEntryHeaderSize
	WriteUint32LE(block, at+4, 0xFFFF)
}

// sdsTestSpec describes the $Secure of a test volume.
type sdsTestSpec struct {
	runs     []DataRun      // the $SDS run list
	realSize uint64         // the size $SDS declares
	clusters map[int][]byte // bytes written at each image cluster
	listed   [][]byte       // $SII entries, each the $SDS header of a listed ID; nil gives no $SII
	keys     [][]byte       // $SII keys, when not the IDs the headers in listed carry
	bad      []int          // image clusters that fail to read
}

// mirroredSDS lays $SDS out as NTFS does: IDs 256-258 in the first block, the
// rest of the block (sparse here, to keep the image small) and then its mirror,
// every ID listed in $SII.
func mirroredSDS() (sdsTestSpec, map[uint32][]byte) {
	block, headers := sdsTestBlock(sdsTestIDs...)
	return sdsTestSpec{
		runs: []DataRun{
			{StartCluster: sdsTestPrimaryCluster, LengthClusters: 1},
			{LengthClusters: sdsTestMirrorVCN - 1, IsSparse: true},
			{StartCluster: sdsTestMirrorCluster, LengthClusters: 1},
		},
		realSize: sdsMirrorDistance + sdsTestCluster,
		clusters: map[int][]byte{sdsTestPrimaryCluster: block, sdsTestMirrorCluster: slices.Clone(block)},
		listed:   sdsTestListed(headers, sdsTestIDs...),
	}, headers
}

// twoClusterSDS holds IDs 256 and 257 in $SDS's first cluster and 258 at the
// start of its second, with no mirror, every ID listed in $SII: the shape that
// lets a fault reach one ID's only copy while the others still read.
func twoClusterSDS() sdsTestSpec {
	block, headers := sdsTestBlock(256, 257)
	last := sdsTestEntry(258, sdsTestCluster)
	headers[258] = slices.Clone(last[:SDSEntryHeaderSize])
	return sdsTestSpec{
		runs:     []DataRun{{StartCluster: sdsTestPrimaryCluster, LengthClusters: 2}},
		realSize: 2 * sdsTestCluster,
		clusters: map[int][]byte{sdsTestPrimaryCluster: block, sdsTestSecondCluster: last},
		listed:   sdsTestListed(headers, sdsTestIDs...),
	}
}

// shortRunSDS is twoClusterSDS with a run list that maps the first cluster
// only, so 258's entry lies past the runs.
func shortRunSDS() sdsTestSpec {
	s := twoClusterSDS()
	s.runs = []DataRun{{StartCluster: sdsTestPrimaryCluster, LengthClusters: 1}}
	return s
}

// buildNamedRunsAttr builds a named non-resident attribute of attrType mapped
// by runs, declaring realSize bytes, in one extent.
func buildNamedRunsAttr(t testing.TB, attrType uint32, attrID uint16, name string, runs []DataRun, realSize uint64) []byte {
	t.Helper()

	var clusters uint64
	for _, r := range runs {
		clusters += r.LengthClusters
	}
	if clusters == 0 {
		t.Fatal("a non-resident attribute needs at least one cluster")
	}

	runlist := EncodeRunlist(runs)
	nameBytes := utf16LEFromString(name)
	nameOffset := NonResidentAttributeHeaderSize
	dataRunOffset := AlignUp(nameOffset+len(nameBytes), 8)
	length := AlignUp(dataRunOffset+len(runlist), 8)
	attr := make([]byte, length)

	WriteUint32LE(attr, 0, attrType)
	WriteUint32LE(attr, 4, uint32(length))
	attr[8] = 1 // Non-resident
	attr[9] = uint8(len([]rune(name)))
	WriteUint16LE(attr, 10, uint16(nameOffset))
	WriteUint16LE(attr, 14, attrID)
	WriteUint64LE(attr, 24, clusters-1) // Last VCN
	WriteUint16LE(attr, 32, uint16(dataRunOffset))
	WriteUint64LE(attr, 40, clusters*sdsTestCluster) // Allocated size
	WriteUint64LE(attr, 48, realSize)
	WriteUint64LE(attr, 56, realSize)
	copy(attr[nameOffset:], nameBytes)
	copy(attr[dataRunOffset:], runlist)

	return attr
}

// newSDSTestVolume builds and opens the volume s describes.
func newSDSTestVolume(t testing.TB, s sdsTestSpec) *Volume {
	t.Helper()

	attrs := [][]byte{buildNamedRunsAttr(t, AttrTypeData, 2, SDSStreamName, s.runs, s.realSize)}
	if s.listed != nil {
		entries := make([][]byte, 0, len(s.listed)+1)
		for i, h := range s.listed {
			key := h[4:8]
			if s.keys != nil {
				key = s.keys[i]
			}
			entries = append(entries, testViewIndexEntry(key, h, noSubNode))
		}
		entries = append(entries, testIndexEnd(noSubNode))
		attrs = append(attrs, buildNamedResidentAttr(AttrTypeIndexRoot, 3, siiIndexName,
			testIndexRoot(0, CollationULong, strictBlockSize, false, entries...)))
	}

	record := buildTestMFTRecord(t, testRecordOpts{
		flags: MFTFlagInUse | MFTFlagViewIndex, sequenceNum: 1, name: "$Secure", namespace: NamespaceWin32,
		extraAttrs: attrs,
	})
	image := buildTestNTFSImageAt(t, map[uint64][]byte{MFTEntrySecure: record})
	for cluster, b := range s.clusters {
		copy(image[cluster*sdsTestCluster:], b)
	}

	reader := &faultyReaderAt{data: image}
	for _, c := range s.bad {
		reader.bad = append(reader.bad, [2]int64{int64(c) * sdsTestCluster, int64(c+1) * sdsTestCluster})
	}
	vol, err := Open(reader)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { vol.Close() })
	return vol
}

// sdsSkip is one OnSkip call.
type sdsSkip struct {
	id     uint32
	reason SkipReason
	err    error
}

// sdsWalkResult is what one $Secure walk delivered, reported and returned.
type sdsWalkResult struct {
	ids    []uint32
	owners map[uint32]string
	skips  []sdsSkip
	err    error
}

// walkSDS walks vol's descriptors with cfg, recording every OnSkip call when
// record is set.
func walkSDS(vol *Volume, cfg SecurityWalkConfig, record bool) sdsWalkResult {
	r := sdsWalkResult{owners: make(map[uint32]string)}
	if record {
		cfg.OnSkip = func(id uint32, reason SkipReason, err error) error {
			r.skips = append(r.skips, sdsSkip{id, reason, err})
			return nil
		}
	}
	r.err = vol.EachSecurityDescriptorWithConfig(context.Background(), cfg, func(id uint32, sd *SecurityDescriptor) error {
		r.ids = append(r.ids, id)
		if sd.Owner != nil {
			r.owners[id] = sd.Owner.String()
		}
		return nil
	})
	return r
}

// eachSDS walks vol with the v0.3.6 API.
func eachSDS(vol *Volume) sdsWalkResult {
	r := sdsWalkResult{owners: make(map[uint32]string)}
	r.err = vol.EachSecurityDescriptor(func(id uint32, sd *SecurityDescriptor) error {
		r.ids = append(r.ids, id)
		if sd.Owner != nil {
			r.owners[id] = sd.Owner.String()
		}
		return nil
	})
	return r
}

// checkSDSStreamError fails t unless err holds a *StreamError on $Secure:$SDS
// covering [offset, offset+length) for reason, wrapping want.
func checkSDSStreamError(t *testing.T, err error, offset, length int64, reason SkipReason, want error) {
	t.Helper()
	var se *StreamError
	if !errors.As(err, &se) {
		t.Fatalf("error = %v, want a *StreamError", err)
	}
	if se.Stream != "$Secure:$SDS" || se.Offset != offset || se.Length != length || se.Reason != reason {
		t.Fatalf("StreamError = {%q 0x%X +%d %s}, want {$Secure:$SDS 0x%X +%d %s}",
			se.Stream, se.Offset, se.Length, se.Reason, offset, length, reason)
	}
	if !errors.Is(err, want) {
		t.Fatalf("error = %v, want it to match %v", err, want)
	}
}

func TestSecurityWalkHealthyVolumeHasNoSkip(t *testing.T) {
	spec, _ := mirroredSDS()
	vol := newSDSTestVolume(t, spec)

	for _, tc := range []struct {
		name string
		cfg  SecurityWalkConfig
		rec  bool
	}{
		{"default", SecurityWalkConfig{}, false},
		{"OnSkip", SecurityWalkConfig{}, true},
		{"StopOnReadError", SecurityWalkConfig{StopOnReadError: true}, false},
	} {
		got := walkSDS(vol, tc.cfg, tc.rec)
		if got.err != nil || !slices.Equal(got.ids, sdsTestIDs) || len(got.skips) != 0 {
			t.Fatalf("%s walk = %v, skips %v, err %v; want %v, no skips, nil", tc.name, got.ids, got.skips, got.err, sdsTestIDs)
		}
		for _, id := range sdsTestIDs {
			if got.owners[id] != sdsTestOwner(id) {
				t.Fatalf("%s walk: security ID %d owner %q, want %q", tc.name, id, got.owners[id], sdsTestOwner(id))
			}
		}
	}
	if _, err := vol.SecurityDescriptorByID(999); !errors.Is(err, ErrSecurityDescriptorNotFound) {
		t.Fatalf("SecurityDescriptorByID(999) = %v, want ErrSecurityDescriptorNotFound", err)
	}
}

func TestEachSecurityDescriptorReadsPastUnreadablePrimary(t *testing.T) {
	spec, _ := mirroredSDS()
	spec.bad = []int{sdsTestPrimaryCluster}
	vol := newSDSTestVolume(t, spec)

	got := eachSDS(vol)
	if !slices.Equal(got.ids, sdsTestIDs) {
		t.Fatalf("EachSecurityDescriptor delivered %v (err %v), want %v from the mirror", got.ids, got.err, sdsTestIDs)
	}
	checkSDSStreamError(t, got.err, 0, sdsTestCluster, SkipReadError, errUnreadableSector)

	for _, id := range sdsTestIDs {
		sd, err := vol.SecurityDescriptorByID(id)
		if err != nil || sd.Owner.String() != sdsTestOwner(id) {
			t.Fatalf("SecurityDescriptorByID(%d) = %v, %v; want the mirror copy", id, sd, err)
		}
	}
}

func TestEachSecurityDescriptorFailsWhenMirrorWillNotRead(t *testing.T) {
	spec, _ := mirroredSDS()
	spec.bad = []int{sdsTestMirrorCluster}
	vol := newSDSTestVolume(t, spec)

	got := eachSDS(vol)
	if !slices.Equal(got.ids, sdsTestIDs) {
		t.Fatalf("EachSecurityDescriptor delivered %v, want %v", got.ids, sdsTestIDs)
	}
	if got.err == nil {
		t.Fatalf("EachSecurityDescriptor = nil after delivering %v, with the mirror unread", got.ids)
	}
	checkSDSStreamError(t, got.err, sdsMirrorDistance, sdsTestCluster, SkipReadError, errUnreadableSector)
}

func TestEachSecurityDescriptorFailsOnShortRunList(t *testing.T) {
	vol := newSDSTestVolume(t, shortRunSDS())

	got := eachSDS(vol)
	if want := []uint32{256, 257}; !slices.Equal(got.ids, want) {
		t.Fatalf("EachSecurityDescriptor delivered %v, want %v", got.ids, want)
	}
	if got.err == nil {
		t.Fatalf("EachSecurityDescriptor = nil after delivering %v, with half of $SDS past its runs", got.ids)
	}
	checkSDSStreamError(t, got.err, sdsTestCluster, sdsTestCluster, SkipUnaddressable, ErrStreamUnaddressable)
}

func TestSecurityWalkRecoversEntryTheScanSteppedOver(t *testing.T) {
	spec, headers := mirroredSDS()
	// 256's entry claims to run on over 257's, so a scan of $SDS lands past
	// 257 in both copies. $SII still says where 257 lies.
	swallow := uint32(AlignUp(int(ReadUint32LE(headers[256], 16)), 16)) + ReadUint32LE(headers[257], 16)
	for _, c := range []int{sdsTestPrimaryCluster, sdsTestMirrorCluster} {
		WriteUint32LE(spec.clusters[c], 16, swallow)
	}
	vol := newSDSTestVolume(t, spec)

	got := eachSDS(vol)
	if got.err != nil || !slices.Equal(got.ids, sdsTestIDs) {
		t.Fatalf("EachSecurityDescriptor = %v, %v; want %v, nil", got.ids, got.err, sdsTestIDs)
	}
	if got.owners[257] != sdsTestOwner(257) {
		t.Fatalf("security ID 257 owner %q, want %q", got.owners[257], sdsTestOwner(257))
	}
}

func TestSecurityDescriptorByIDTellsDamagedFromAbsent(t *testing.T) {
	corrupt := func() sdsTestSpec {
		spec, headers := mirroredSDS()
		breakSDSEntry(spec.clusters[sdsTestPrimaryCluster], headers[257])
		breakSDSEntry(spec.clusters[sdsTestMirrorCluster], headers[257])
		return spec
	}
	unreadable := func() sdsTestSpec {
		s := twoClusterSDS()
		s.bad = []int{sdsTestSecondCluster}
		return s
	}
	unlistedUnreadable := func() sdsTestSpec {
		s := unreadable()
		s.listed = nil
		return s
	}

	tests := []struct {
		name   string
		spec   sdsTestSpec
		id     uint32
		reason SkipReason // "" when no *SecurityDescriptorError is expected
		want   error      // what the error must match
	}{
		{"corrupt in both copies", corrupt(), 257, SkipCorruptRecord, ErrInvalidSecurityDescriptor},
		{"only copy unreadable", unreadable(), 258, SkipReadError, errUnreadableSector},
		{"only copy past the runs", shortRunSDS(), 258, SkipUnaddressable, ErrStreamUnaddressable},
		// Without $SII nothing says which IDs exist, so an ID missing from the
		// readable part of $SDS may lie in the rest: that is not absence.
		{"no $SII and part of $SDS unread", unlistedUnreadable(), 999, "", errUnreadableSector},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			vol := newSDSTestVolume(t, tt.spec)

			_, err := vol.SecurityDescriptorByID(tt.id)
			if err == nil || errors.Is(err, ErrSecurityDescriptorNotFound) {
				t.Fatalf("SecurityDescriptorByID(%d) = %v, want a damage error, not absence", tt.id, err)
			}
			if !errors.Is(err, tt.want) {
				t.Fatalf("SecurityDescriptorByID(%d) = %v, want it to match %v", tt.id, err, tt.want)
			}
			if tt.reason != "" {
				var sde *SecurityDescriptorError
				if !errors.As(err, &sde) || sde.SecurityID != tt.id || sde.Reason != tt.reason {
					t.Fatalf("SecurityDescriptorByID(%d) = %#v, want a *SecurityDescriptorError for %d, %s", tt.id, err, tt.id, tt.reason)
				}
			}
			if _, err := vol.SecurityDescriptorByID(256); err != nil {
				t.Fatalf("SecurityDescriptorByID(256) = %v, want the intact descriptor", err)
			}
		})
	}

	t.Run("absent with $SII", func(t *testing.T) {
		vol := newSDSTestVolume(t, unreadable())
		if _, err := vol.SecurityDescriptorByID(999); !errors.Is(err, ErrSecurityDescriptorNotFound) {
			t.Fatalf("SecurityDescriptorByID(999) = %v; $SII does not list it, so want ErrSecurityDescriptorNotFound", err)
		}
	})
}

func TestSecurityWalkReportsEachLostID(t *testing.T) {
	corrupt := func() sdsTestSpec {
		spec, headers := mirroredSDS()
		breakSDSEntry(spec.clusters[sdsTestPrimaryCluster], headers[257])
		breakSDSEntry(spec.clusters[sdsTestMirrorCluster], headers[257])
		return spec
	}
	unreadable := func() sdsTestSpec {
		s := twoClusterSDS()
		s.bad = []int{sdsTestSecondCluster}
		return s
	}

	tests := []struct {
		name       string
		spec       sdsTestSpec
		lost       uint32
		reason     SkipReason
		want       error // what the skip's error must match
		defaultErr error // what the default walk returns; nil for nil
	}{
		{"corrupt", corrupt(), 257, SkipCorruptRecord, ErrInvalidSecurityDescriptor, nil},
		{"read error", unreadable(), 258, SkipReadError, errUnreadableSector, errUnreadableSector},
		{"unaddressable", shortRunSDS(), 258, SkipUnaddressable, ErrStreamUnaddressable, ErrStreamUnaddressable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			vol := newSDSTestVolume(t, tt.spec)
			rest := slices.DeleteFunc(slices.Clone(sdsTestIDs), func(id uint32) bool { return id == tt.lost })
			below := slices.DeleteFunc(slices.Clone(sdsTestIDs), func(id uint32) bool { return id >= tt.lost })

			def := walkSDS(vol, SecurityWalkConfig{}, false)
			if !slices.Equal(def.ids, rest) {
				t.Fatalf("default walk delivered %v, want %v", def.ids, rest)
			}
			if tt.defaultErr == nil && def.err != nil || tt.defaultErr != nil && !errors.Is(def.err, tt.defaultErr) {
				t.Fatalf("default walk = %v, want %v", def.err, tt.defaultErr)
			}

			skipped := walkSDS(vol, SecurityWalkConfig{}, true)
			if skipped.err != nil || !slices.Equal(skipped.ids, rest) {
				t.Fatalf("OnSkip walk = %v, %v; want %v, nil", skipped.ids, skipped.err, rest)
			}
			if len(skipped.skips) != 1 {
				t.Fatalf("OnSkip calls = %v, want one for security ID %d", skipped.skips, tt.lost)
			}
			s := skipped.skips[0]
			var sde *SecurityDescriptorError
			if s.id != tt.lost || s.reason != tt.reason || !errors.As(s.err, &sde) ||
				sde.SecurityID != tt.lost || sde.Reason != tt.reason || !errors.Is(s.err, tt.want) {
				t.Fatalf("OnSkip(%d, %s, %v), want (%d, %s, a *SecurityDescriptorError matching %v)",
					s.id, s.reason, s.err, tt.lost, tt.reason, tt.want)
			}

			strict := walkSDS(vol, SecurityWalkConfig{StopOnReadError: true}, false)
			if !slices.Equal(strict.ids, below) || !errors.As(strict.err, &sde) || sde.SecurityID != tt.lost || sde.Reason != tt.reason {
				t.Fatalf("StopOnReadError walk = %v, %v; want %v and a *SecurityDescriptorError for %d", strict.ids, strict.err, below, tt.lost)
			}

			stop := errors.New("stop here")
			var after []uint32
			err := vol.EachSecurityDescriptorWithConfig(context.Background(), SecurityWalkConfig{
				OnSkip: func(uint32, SkipReason, error) error { return stop },
			}, func(id uint32, _ *SecurityDescriptor) error { after = append(after, id); return nil })
			if err != stop || !slices.Equal(after, below) {
				t.Fatalf("walk with a failing OnSkip = %v after %v, want the callback's error after %v", err, after, below)
			}

			if _, err := vol.SecurityDescriptorByID(tt.lost); !errors.As(err, &sde) || sde.Reason != tt.reason {
				t.Fatalf("SecurityDescriptorByID(%d) = %v, want the walk's *SecurityDescriptorError", tt.lost, err)
			}
		})
	}
}

func TestSecurityWalkJudgesAgainstSII(t *testing.T) {
	// One copy of every entry still reads, so nothing $SII lists is lost: the
	// guaranteed walks deliver everything and return nil, whichever copy failed.
	for _, bad := range []int{sdsTestPrimaryCluster, sdsTestMirrorCluster} {
		spec, _ := mirroredSDS()
		spec.bad = []int{bad}
		vol := newSDSTestVolume(t, spec)

		for _, tc := range []struct {
			cfg SecurityWalkConfig
			rec bool
		}{{SecurityWalkConfig{}, true}, {SecurityWalkConfig{StopOnReadError: true}, false}} {
			got := walkSDS(vol, tc.cfg, tc.rec)
			if got.err != nil || !slices.Equal(got.ids, sdsTestIDs) || len(got.skips) != 0 {
				t.Fatalf("cluster %d unread, walk %+v = %v, skips %v, err %v; want every ID and nil",
					bad, tc.cfg, got.ids, got.skips, got.err)
			}
		}
	}
}

func TestSecurityWalkNeedsSII(t *testing.T) {
	noSII, _ := mirroredSDS()
	noSII.listed = nil

	misfiled, headers := mirroredSDS()
	// The key says 300; the header it carries is 257's.
	misfiled.keys = [][]byte{headers[256][4:8], appendUint32LE(nil, 300), headers[258][4:8]}

	twice, headers := mirroredSDS()
	twice.listed = [][]byte{headers[256], headers[257], headers[257], headers[258]}

	for name, spec := range map[string]sdsTestSpec{
		"no $SII":                      noSII,
		"$SII key and header disagree": misfiled,
		"$SII lists an ID twice":       twice,
	} {
		t.Run(name, func(t *testing.T) {
			vol := newSDSTestVolume(t, spec)

			if got := walkSDS(vol, SecurityWalkConfig{}, false); got.err != nil || !slices.Equal(got.ids, sdsTestIDs) {
				t.Fatalf("default walk = %v, %v; want %v, nil", got.ids, got.err, sdsTestIDs)
			}
			for _, tc := range []struct {
				cfg SecurityWalkConfig
				rec bool
			}{{SecurityWalkConfig{}, true}, {SecurityWalkConfig{StopOnReadError: true}, false}} {
				got := walkSDS(vol, tc.cfg, tc.rec)
				if !errors.Is(got.err, ErrInvalidSecurityIndex) || len(got.ids) != 0 || len(got.skips) != 0 {
					t.Fatalf("walk %+v = %v, skips %v, err %v; want ErrInvalidSecurityIndex before delivering anything",
						tc.cfg, got.ids, got.skips, got.err)
				}
			}
		})
	}
}

func TestSecurityWalkConcurrentCallbacksDoNotMix(t *testing.T) {
	spec, headers := mirroredSDS()
	breakSDSEntry(spec.clusters[sdsTestPrimaryCluster], headers[257])
	breakSDSEntry(spec.clusters[sdsTestMirrorCluster], headers[257])
	vol := newSDSTestVolume(t, spec)

	const walkers = 8
	var wg sync.WaitGroup
	results := make([]sdsWalkResult, walkers)
	for i := range walkers {
		wg.Go(func() {
			if i%2 == 0 {
				results[i] = walkSDS(vol, SecurityWalkConfig{}, true)
				return
			}
			results[i] = walkSDS(vol, SecurityWalkConfig{}, false)
			_, results[i].err = vol.SecurityDescriptorByID(257)
		})
	}
	wg.Wait()

	for i, r := range results {
		if !slices.Equal(r.ids, []uint32{256, 258}) {
			t.Fatalf("walker %d delivered %v, want [256 258]", i, r.ids)
		}
		if i%2 == 0 && (r.err != nil || len(r.skips) != 1 || r.skips[0].id != 257) {
			t.Fatalf("walker %d skips %v, err %v; want one skip, of 257", i, r.skips, r.err)
		}
		if i%2 == 1 && !errors.Is(r.err, ErrInvalidSecurityDescriptor) {
			t.Fatalf("walker %d lookup of 257 = %v, want ErrInvalidSecurityDescriptor", i, r.err)
		}
	}
}

// lostSDSGroup is a run of security IDs, packed into one cluster of $SDS, whose
// descriptor no copy yields. A copy that reads is too short to parse.
type lostSDSGroup struct {
	ids                   int
	primaryBad, mirrorBad bool // that copy's cluster fails to read
	brief                 bool // the reason is given without its details
}

// lostSDSGroups fills the first two clusters with as many IDs as are described
// in full, then loses more in each way an ID can be lost.
var lostSDSGroups = []lostSDSGroup{
	{ids: 128},
	{ids: 128},
	{ids: 16, brief: true},
	{ids: 16, mirrorBad: true, brief: true},
	{ids: 16, primaryBad: true, brief: true},
	{ids: 16, primaryBad: true, mirrorBad: true},
}

const lostSDSFirstID = 256

// openLostSDSVolume opens a volume whose $SDS holds lostSDSGroups, one cluster
// each and mirrored, every ID listed in $SII when listed is set.
func openLostSDSVolume(t testing.TB, listed bool) *Volume {
	t.Helper()
	const (
		primary     = 12 // image cluster of the first copies
		mirror      = 20
		indexStart  = 28
		perBlock    = 90
		entryLength = 32
	)
	groups := len(lostSDSGroups)
	g := defaultTestGeometry
	g.totalClusters = 40

	contents := make(map[int][]byte)
	var bad [][2]int64
	fail := func(cluster int) {
		bad = append(bad, [2]int64{int64(cluster) * sdsTestCluster, int64(cluster+1) * sdsTestCluster})
	}
	var headers [][]byte
	id := uint32(lostSDSFirstID)
	for i, group := range lostSDSGroups {
		var block []byte
		for range group.ids {
			offset := uint64(i*sdsTestCluster + len(block))
			entry := buildSDSEntry(id, offset, make([]byte, entryLength-SDSEntryHeaderSize))
			headers = append(headers, slices.Clone(entry[:SDSEntryHeaderSize]))
			block = append(block, entry...)
			id++
		}
		contents[primary+i], contents[mirror+i] = block, block
		if group.primaryBad {
			fail(primary + i)
		}
		if group.mirrorBad {
			fail(mirror + i)
		}
	}

	attrs := [][]byte{buildNamedRunsAttr(t, AttrTypeData, 2, SDSStreamName, []DataRun{
		{StartCluster: primary, LengthClusters: uint64(groups)},
		{LengthClusters: uint64(sdsTestMirrorVCN - groups), IsSparse: true},
		{StartCluster: mirror, LengthClusters: uint64(groups)},
	}, uint64(sdsMirrorDistance+groups*sdsTestCluster))}

	if listed {
		var root [][]byte
		blocks := 0
		for len(headers) > 0 {
			n := min(perBlock, len(headers))
			var leaf [][]byte
			for _, h := range headers[:n] {
				leaf = append(leaf, testViewIndexEntry(h[4:8], h, noSubNode))
			}
			leaf = append(leaf, testIndexEnd(noSubNode))
			contents[indexStart+blocks] = testIndexBlock(t, sdsTestCluster, int64(blocks), false, leaf...)
			if headers = headers[n:]; len(headers) == 0 {
				root = append(root, testIndexEnd(int64(blocks)))
			} else {
				root = append(root, testViewIndexEntry(headers[0][4:8], headers[0], int64(blocks)))
				headers = headers[1:]
			}
			blocks++
		}
		attrs = append(attrs,
			buildNamedResidentAttr(AttrTypeIndexRoot, 3, siiIndexName, testIndexRoot(0, CollationULong, sdsTestCluster, true, root...)),
			testNamedIndexAllocationAttr(t, 4, siiIndexName, indexStart, uint64(blocks), sdsTestCluster))
	}

	record := buildTestMFTRecord(t, testRecordOpts{
		flags: MFTFlagInUse | MFTFlagViewIndex, sequenceNum: 1, name: "$Secure", namespace: NamespaceWin32,
		extraAttrs: attrs,
	})
	image := buildTestNTFSImageGeometry(t, g, map[uint64][]byte{MFTEntrySecure: record})
	for cluster, b := range contents {
		copy(image[cluster*sdsTestCluster:], b)
	}
	vol, err := Open(&faultyReaderAt{data: image, bad: bad})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { vol.Close() })
	return vol
}

// TestLostSecurityIDsDetailIsBounded: up to v0.5.0 every lost ID carried its own
// description of the damage, hundreds of bytes for as few as 32 of a forged
// $SDS. Every ID is still reported, with where it lies and what can be tested
// for, but only the first 256 are described in full.
func TestLostSecurityIDsDetailIsBounded(t *testing.T) {
	const omitted = "details left out"

	for _, listed := range []bool{true, false} {
		t.Run(fmt.Sprintf("listed in $SII %t", listed), func(t *testing.T) {
			vol, again := openLostSDSVolume(t, listed), openLostSDSVolume(t, listed)
			var shared error
			id := uint32(lostSDSFirstID)
			for i, group := range lostSDSGroups {
				for n := range group.ids {
					_, err := vol.SecurityDescriptorByID(id)
					_, err2 := again.SecurityDescriptorByID(id)
					if err == nil || err2 == nil || err.Error() != err2.Error() {
						t.Fatalf("security ID %d: %v, then %v on the same image", id, err, err2)
					}
					// Without $SII only a copy that reads shows the ID exists.
					if !listed && (group.primaryBad || group.mirrorBad) {
						id++
						continue
					}

					reason, offset := SkipCorruptRecord, uint64(i*sdsTestCluster+n*32)
					if group.primaryBad {
						reason = SkipReadError
					}
					var lost *SecurityDescriptorError
					if !errors.As(err, &lost) || lost.SecurityID != id || lost.Offset != offset || lost.Reason != reason {
						t.Fatalf("security ID %d: %#v, want a *SecurityDescriptorError at 0x%X, %s", id, err, offset, reason)
					}
					parsed := !group.primaryBad || !group.mirrorBad
					if got := errors.Is(err, ErrInvalidSecurityDescriptor); got != parsed {
						t.Fatalf("security ID %d matches ErrInvalidSecurityDescriptor: %t, want %t: %v", id, got, parsed, err)
					}
					var stretch *StreamError
					if got, want := errors.As(err, &stretch), group.primaryBad || group.mirrorBad; got != want {
						t.Fatalf("security ID %d holds a *StreamError: %t, want %t: %v", id, got, want, err)
					}
					if got := strings.Contains(err.Error(), omitted); got != group.brief {
						t.Fatalf("security ID %d says %q: %t, want %t: %v", id, omitted, got, group.brief, err)
					}
					if group.brief && !group.primaryBad && !group.mirrorBad {
						if shared == nil {
							shared = lost.Err
						}
						if lost.Err != shared {
							t.Fatalf("security ID %d has a cause of its own: %v", id, lost.Err)
						}
					}
					id++
				}
			}
		})
	}

	t.Run("every ID is reported", func(t *testing.T) {
		var want []uint32
		for _, group := range lostSDSGroups {
			for range group.ids {
				want = append(want, lostSDSFirstID+uint32(len(want)))
			}
		}
		var got []uint32
		for _, s := range walkSDS(openLostSDSVolume(t, true), SecurityWalkConfig{}, true).skips {
			got = append(got, s.id)
		}
		if !slices.Equal(got, want) {
			t.Errorf("OnSkip called for %d IDs, want %d: %v", len(got), len(want), got)
		}
	})
}
