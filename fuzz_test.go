package libntfs

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// The parsers below are fed bytes lifted straight off a disk image, which in a
// forensic context is untrusted input by definition: the image may be damaged,
// deliberately malformed, or crafted. These targets assert the same thing of
// each one — that it terminates, does not panic, and never reports more data
// than it was given.

func FuzzParseExtendedAttributes(f *testing.F) {
	f.Add(buildEAValue(buildEAEntry("LXATTRB", []byte{1, 2, 3, 4}, 0, 0)))
	f.Add(buildEAValue(
		buildEAEntry("FIRST", []byte("a"), 0, 0),
		buildEAEntry("SECOND", []byte("b"), EAFlagNeedEA, 0),
	))
	f.Add(buildEAEntry("LOOP", []byte("value"), 0, 4))
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		attrs, _ := ParseExtendedAttributes(data)

		for _, attr := range attrs {
			if len(attr.Name)+len(attr.Value) > len(data) {
				t.Fatalf("entry %q claims %d bytes from a %d byte value",
					attr.Name, len(attr.Name)+len(attr.Value), len(data))
			}
		}
	})
}

func FuzzParseEAInformation(f *testing.F) {
	f.Add(buildEAInfoValue(120, 1, 160))
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		info, err := ParseEAInformation(data)
		if err == nil && info == nil {
			t.Fatal("ParseEAInformation returned no info and no error")
		}
	})
}

func FuzzParseReparsePoint(f *testing.F) {
	f.Add(buildReparseValue(ReparsePointSymlink,
		buildSymlinkData(`\??\C:\target.txt`, `C:\target.txt`, false)))
	f.Add(buildReparseValue(ReparsePointMountPoint,
		buildMountPointData(`\??\D:\data`, `D:\data`)))
	f.Add(buildReparseValue(ReparsePointLXSymlink,
		append([]byte{2, 0, 0, 0}, []byte("/usr/bin/bash")...)))
	f.Add(buildReparseGUIDValue(0x00000001, [16]byte{1}, []byte("payload")))
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		reparse, err := ParseReparsePoint(data)
		if err != nil {
			return
		}

		if len(reparse.Data) > len(data) {
			t.Fatalf("reparse data is %d bytes from a %d byte value",
				len(reparse.Data), len(data))
		}

		// Every accessor must survive whatever the parser produced.
		reparse.Target()
		reparse.IsRelative()
		reparse.TagName()
		reparse.IsMicrosoft()
	})
}

func FuzzParseDataRuns(f *testing.F) {
	f.Add([]byte{0x11, 0x02, 0x06, 0x00})
	f.Add([]byte{0x01, 0x04, 0x11, 0x02, 0x06, 0x00}) // Sparse run then data
	f.Add([]byte{0x21, 0x00, 0x10, 0x00})
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		runs, err := DecodeRunlist(data)
		if err != nil {
			return
		}

		// Each run costs at least a header byte, so a valid run-list can never
		// hold more runs than the buffer has bytes.
		if len(runs) > len(data) {
			t.Fatalf("parsed %d runs from %d bytes", len(runs), len(data))
		}
	})
}

func FuzzParseLogRestartPage(f *testing.F) {
	f.Add(buildLogRestartPage(logRestartOpts{currentLSN: 42, clientName: "NTFS"}))
	f.Add(buildLogRestartPage(logRestartOpts{magic: LogChkdskPageMagic}))
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		restart, err := ParseLogRestartPage(data)
		if err != nil {
			return
		}

		// The client array is bounded by the page it was read out of, so a
		// corrupt client count must not conjure entries from nowhere.
		if len(restart.Clients) > len(data) {
			t.Fatalf("parsed %d clients from a %d byte page", len(restart.Clients), len(data))
		}
	})
}

func FuzzParseLogRecord(f *testing.F) {
	f.Add(buildLogRecord(1, LogRecordTypeClient,
		buildNTFSLogData(LogOpUpdateResidentValue, LogOpNoop, 3,
			[]uint64{7, 8}, []byte("redo"), []byte("undo"))))
	f.Add(buildLogRecord(2, LogRecordTypeRestart, make([]byte, 32)))
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		record, consumed, err := ParseLogRecord(data)
		if err != nil {
			return
		}

		if consumed <= 0 || consumed > len(data)+logAlignment {
			t.Fatalf("record consumed %d bytes of a %d byte buffer", consumed, len(data))
		}

		// Every payload is sliced out of the record's own client data, so none
		// can be longer than the buffer it came from.
		if len(record.RedoData) > len(data) || len(record.UndoData) > len(data) {
			t.Fatalf("payload longer than the %d byte record", len(data))
		}
		if len(record.LCNs)*8 > len(data) {
			t.Fatalf("parsed %d LCNs from a %d byte record", len(record.LCNs), len(data))
		}

		// Every accessor must survive whatever the parser produced.
		_ = record.RedoOperationName()
		_ = record.UndoOperationName()
		_ = record.String()
	})
}

// FuzzEachLogRecord drives the whole walk rather than a single record, so the
// ring layout, the records assembled across pages and the page scan a log with
// no usable restart area falls back to are exercised too.
func FuzzEachLogRecord(f *testing.F) {
	seed, _ := buildLogFileImage(f,
		buildNTFSLogData(LogOpCreateAttribute, LogOpNoop, 1, nil, []byte("seed"), nil))
	f.Add(seed)
	f.Add(buildHealthyRing(f).image())
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		_ = EachLogRecord(data, func(*LogRecord) error { return nil })
	})
}

// FuzzEachLogRecordStrict damages one page of a log laid out the way Windows
// lays one out, and holds the walks to what LogWalkConfig promises (NTFS-W27).
// The restart pages are never touched: they give the layout, and so which
// records the undamaged log holds, the listing a strict walk is checked
// against, as FuzzWalkMFTStrict never touches the record holding the $MFT
// $BITMAP.
//
// Whatever the page holds, no walk panics, fails to end or delivers a record
// twice. A walk given OnSkip delivers what the default walk does and is told of
// stretches that are never empty and lie in the log past its restart pages. A
// walk given StopOnReadError returns nil exactly when OnSkip was told of
// nothing, and has then delivered every record the undamaged log held;
// otherwise it returns the first stretch's error, having delivered what came
// before that stretch. An error from OnSkip comes back unchanged.
func FuzzEachLogRecordStrict(f *testing.F) {
	ctx := context.Background()
	collect := func(into *[]uint64) func(*LogRecord) error {
		return func(r *LogRecord) error {
			*into = append(*into, r.LSN)
			return nil
		}
	}

	wrapped, _ := wrappedRing(f)
	copyOnly, _ := copyOnlyRing(f)
	var bases [][]byte
	var held [][]uint64
	for _, b := range []*ringLog{buildHealthyRing(f), wrapped, remountedRing(f), copyOnly} {
		image := b.image()
		var lsns []uint64
		if err := EachLogRecordWithConfig(ctx, image, LogWalkConfig{StopOnReadError: true}, collect(&lsns)); err != nil {
			f.Fatalf("undamaged base %d: %v", len(bases), err)
		}
		bases, held = append(bases, image), append(held, lsns)
	}

	// Pages are numbered past the restart pages, so ring page i is
	// ringTestFirstPage-logRestartPages+i.
	ring := uint8(ringTestFirstPage - logRestartPages)
	recordLSNRound := uint16(testLogDataStart + 3) // A byte of the first record's round

	// base, page, offset in it, bytes to XOR there, zero its sector, blank it
	// as if never written.
	f.Add(uint8(0), ring, uint16(0), []byte{}, false, false)
	f.Add(uint8(0), ring+1, uint16(UpdateSequenceStride-1), []byte{0xFF}, false, false)
	f.Add(uint8(0), ring+2, recordLSNRound, []byte{0x01}, false, false)
	f.Add(uint8(0), ring+3, uint16(0x18), []byte{0x08}, false, false) // Where the page's last record ends
	f.Add(uint8(0), ring+4, uint16(0x20), []byte{0x40}, false, false) // Which record that is
	f.Add(uint8(0), ring+5, uint16(0), []byte{}, false, true)
	f.Add(uint8(0), uint8(0), uint16(testLogDataStart), []byte{0x01}, false, false)
	f.Add(uint8(1), ring, uint16(0), []byte{}, true, false)
	f.Add(uint8(2), ring+2, uint16(0), []byte{}, false, true)
	f.Add(uint8(3), uint8(logV1CopyPages), recordLSNRound, []byte{0x01}, false, false)

	f.Fuzz(func(t *testing.T, which, page uint8, offset uint16, xor []byte, zeroSector, blank bool) {
		base := int(which) % len(bases)
		image := slices.Clone(bases[base])
		pages := len(image) / testLogPageSize
		p := logRestartPages + int(page)%(pages-logRestartPages)
		damaged := image[p*testLogPageSize : (p+1)*testLogPageSize]
		if blank {
			for i := range damaged {
				damaged[i] = logUnwrittenByte
			}
		}
		at := int(offset) % testLogPageSize
		for i, b := range xor {
			if at+i >= len(damaged) {
				break
			}
			damaged[at+i] ^= b
		}
		if zeroSector {
			sector := at / UpdateSequenceStride * UpdateSequenceStride
			clear(damaged[sector : sector+UpdateSequenceStride])
		}
		once := func(mode string, lsns []uint64) {
			if sorted := slices.Sorted(slices.Values(lsns)); len(slices.Compact(sorted)) != len(lsns) {
				t.Fatalf("%s walk with page %d damaged delivered a record twice: %x", mode, p, lsns)
			}
		}

		var plain []uint64
		if err := EachLogRecordWithConfig(ctx, image, LogWalkConfig{}, collect(&plain)); err != nil {
			t.Fatalf("default walk with page %d damaged: %v", p, err)
		}
		once("default", plain)

		var reported []uint64
		var stretches []StreamError
		before := -1 // Records delivered when the first stretch was reported
		err := EachLogRecordWithConfig(ctx, image, LogWalkConfig{
			OnSkip: func(offset, length int64, reason SkipReason, err error) error {
				var stretch *StreamError
				if !errors.As(err, &stretch) || stretch.Offset != offset || stretch.Length != length ||
					stretch.Reason != reason || stretch.Stream != "" {
					t.Fatalf("OnSkip(%d, %d, %s) with %v, want the *StreamError naming the same", offset, length, reason, err)
				}
				if length <= 0 || offset < logRestartPages*testLogPageSize || offset+length > int64(len(image)) {
					t.Fatalf("stretch %d+%d outside the log's %d bytes past its restart pages", offset, length, len(image))
				}
				if before < 0 {
					before = len(reported)
				}
				stretches = append(stretches, *stretch)
				return nil
			},
		}, collect(&reported))
		if err != nil {
			t.Fatalf("OnSkip walk with page %d damaged: %v", p, err)
		}
		if !slices.Equal(reported, plain) {
			t.Fatalf("OnSkip walk delivered %x, the default walk %x", reported, plain)
		}

		var strict []uint64
		err = EachLogRecordWithConfig(ctx, image, LogWalkConfig{StopOnReadError: true}, collect(&strict))
		if len(stretches) == 0 {
			if err != nil || !slices.Equal(strict, plain) {
				t.Fatalf("StopOnReadError walk = %v delivering %x; OnSkip was told of nothing, so want nil delivering %x", err, strict, plain)
			}
			for _, lsn := range held[base] {
				if !slices.Contains(strict, lsn) {
					t.Fatalf("StopOnReadError walk returned nil with page %d damaged, having lost LSN 0x%X of base %d", p, lsn, base)
				}
			}
			return
		}

		var refused *StreamError
		if !errors.As(err, &refused) || refused.Offset != stretches[0].Offset ||
			refused.Length != stretches[0].Length || refused.Reason != stretches[0].Reason {
			t.Fatalf("StopOnReadError walk = %v, want the first stretch %+v", err, stretches[0])
		}
		if !slices.Equal(strict, reported[:before]) {
			t.Fatalf("StopOnReadError walk delivered %x before failing, want the %x delivered before the first stretch", strict, reported[:before])
		}

		stop := errors.New("stop")
		var stopped []uint64
		err = EachLogRecordWithConfig(ctx, image, LogWalkConfig{
			OnSkip: func(int64, int64, SkipReason, error) error { return stop },
		}, collect(&stopped))
		if err != stop || !slices.Equal(stopped, strict) {
			t.Fatalf("OnSkip stopping = %v delivering %x, want its own error delivering %x", err, stopped, strict)
		}
	})
}

func FuzzParseLogRestartTable(f *testing.F) {
	f.Add(buildLogRestartTable(0x28, 4))
	f.Add(buildLogRestartTable(0x10, 1))
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		table, err := ParseLogRestartTable(data)
		if err != nil {
			return
		}

		// Entries are sliced out of the buffer, so a corrupt allocated count
		// must not conjure them from nowhere.
		if len(table.Entries)*int(table.EntrySize) > len(data) {
			t.Fatalf("parsed %d entries of %d bytes from a %d byte table",
				len(table.Entries), table.EntrySize, len(data))
		}
	})
}

// FuzzParseLinuxExtendedAttributes matters more than most: LXXATTR is not a
// documented structure, so its layout is inferred from what WSL writes.
func FuzzParseLinuxExtendedAttributes(f *testing.F) {
	f.Add(buildLXXATTRValue([2]string{"user.comment", "hello"}))
	f.Add(buildLXXATTRValue(
		[2]string{"user.a", "1"},
		[2]string{"security.capability", "\x01\x00"},
	))
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		attrs, _ := ParseLinuxExtendedAttributes(data)

		for _, attr := range attrs {
			if len(attr.Name)+len(attr.Value) > len(data) {
				t.Fatalf("attribute %q claims %d bytes from a %d byte value",
					attr.Name, len(attr.Name)+len(attr.Value), len(data))
			}
		}
	})
}

// FuzzLinuxExtendedAttributes covers every form WSL stores them in, from the $EA
// value down.
func FuzzLinuxExtendedAttributes(f *testing.F) {
	f.Add(buildEAValue(
		buildEAEntry("LX.USER.ORIGIN", []byte("lxeacorpus"), 0, 0),
		buildEAEntry("$LXXATTR", buildLXXATTRValue([2]string{"user.a", "1"}), 0, 0),
		buildEAEntry("LX.USER.BAD", []byte("lxe"), 0, 0),
	))
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		eas, _ := ParseExtendedAttributes(data)
		attrs, err := linuxExtendedAttributes(eas)
		if err != nil && !errors.Is(err, ErrInvalidExtendedAttribute) {
			t.Fatalf("unexpected error type: %v", err)
		}

		total := 0
		for _, attr := range attrs {
			total += len(attr.Name) + len(attr.Value)
		}
		if total > len(data) {
			t.Fatalf("%d attributes claim %d bytes from a %d byte value", len(attrs), total, len(data))
		}
	})
}

func FuzzParseLinuxAttributes(f *testing.F) {
	now := time.Unix(1_700_000_000, 0).UTC()
	f.Add(buildLXATTRBValue(0o100644, 1000, 1000, 0, now, now, now))
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		attrs, err := ParseLinuxAttributes(data)
		if err != nil {
			return
		}

		// Every accessor must survive whatever the parser produced.
		_ = attrs.ModeString()
		_ = attrs.FileType()
		_ = attrs.Permissions()
		_ = attrs.String()
	})
}

func FuzzParseLogOpenAttributeTable(f *testing.F) {
	f.Add(buildOpenAttributeTableDump(
		buildOpenAttributeEntry(true, AttrTypeData, 0, 1, 100),
		buildOpenAttributeEntry(false, AttrTypeIndexAllocation, 5, 5, 200),
	))
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		entries, err := ParseLogOpenAttributeTable(data)
		if err != nil {
			return
		}

		for _, entry := range entries {
			if len(entry.Raw) > len(data) {
				t.Fatalf("entry raw is %d bytes from a %d byte dump", len(entry.Raw), len(data))
			}
			if int(entry.Offset) > len(data) {
				t.Fatalf("entry offset %d is past the %d byte dump", entry.Offset, len(data))
			}

			_ = entry.AttributeTypeName()
			_ = entry.String()
		}
	})
}

// FuzzParseLogAttributeNames matters because the layout it decodes was derived
// from observed data rather than a specification.
func FuzzParseLogAttributeNames(f *testing.F) {
	f.Add(buildAttributeNamesDump(
		map[uint32]string{0x68: "$I30", 0x130: "$Q"}, 0x68, 0x130))
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		names, _ := ParseLogAttributeNames(data)

		for offset, name := range names {
			// Each rune was decoded from at least one UTF-16 code unit, so the
			// name cannot hold more runes than the dump has pairs of bytes. The
			// decoded string itself can be longer in bytes than its source,
			// since UTF-16 to UTF-8 expands.
			if utf8.RuneCountInString(name)*2 > len(data) {
				t.Fatalf("name at 0x%X decodes %d runes from a %d byte dump",
					offset, utf8.RuneCountInString(name), len(data))
			}
		}
	})
}

func FuzzParseSecurityDescriptor(f *testing.F) {
	f.Add(make([]byte, 20))
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		sd, err := ParseSecurityDescriptor(data)
		if err != nil {
			return
		}
		if sd == nil {
			t.Fatal("ParseSecurityDescriptor returned no descriptor and no error")
		}
	})
}

// FuzzSecurityWalkAccounts damages a mirrored $SDS and the $SII entry of one ID,
// and holds the $Secure walks to what SecurityWalkConfig promises (NTFS-W9,
// NTFS-W10): OnSkip changes nothing about what is delivered; every ID $SII
// lists is delivered or skipped exactly once, in ascending order with the rest;
// StopOnReadError returns nil exactly when OnSkip would not be called, and
// otherwise the first skip's error after delivering what came before it; the
// default walk fails exactly when part of $SDS would not read; and
// SecurityDescriptorByID agrees with the walk about every listed ID.
func FuzzSecurityWalkAccounts(f *testing.F) {
	const ownerOffsetField = SDSEntryHeaderSize + 4
	f.Add(uint16(0), []byte{}, false, uint8(0), uint32(0))
	f.Add(uint16(ownerOffsetField), []byte{0xFF, 0xFF}, true, uint8(0), uint32(0))
	f.Add(uint16(16), []byte{0x40}, false, uint8(1), uint32(0))
	f.Add(uint16(4), []byte{0x01}, true, uint8(0), uint32(0))
	f.Add(uint16(0), []byte{}, false, uint8(3), uint32(0))
	f.Add(uint16(0), []byte{}, false, uint8(0), uint32(0x10))

	f.Fuzz(func(t *testing.T, at uint16, flip []byte, mirrorToo bool, bad uint8, misplace uint32) {
		spec, headers := mirroredSDS()
		damage := func(b []byte) {
			for i, x := range flip {
				if p := int(at) + i; p < len(b) {
					b[p] ^= x
				}
			}
		}
		damage(spec.clusters[sdsTestPrimaryCluster])
		if mirrorToo {
			damage(spec.clusters[sdsTestMirrorCluster])
		}
		if bad&1 != 0 {
			spec.bad = append(spec.bad, sdsTestPrimaryCluster)
		}
		if bad&2 != 0 {
			spec.bad = append(spec.bad, sdsTestMirrorCluster)
		}
		moved := slices.Clone(headers[257])
		WriteUint64LE(moved, 8, ReadUint64LE(moved, 8)^uint64(misplace))
		spec.listed = [][]byte{headers[256], moved, headers[258]}
		vol := newSDSTestVolume(t, spec)

		ownerOf := func(sd *SecurityDescriptor) string {
			if sd.Owner == nil {
				return ""
			}
			return sd.Owner.String()
		}

		type event struct {
			id      uint32
			skipped bool
		}
		var events []event
		var delivered []uint32
		owners := make(map[uint32]string)
		err := vol.EachSecurityDescriptorWithConfig(context.Background(), SecurityWalkConfig{
			OnSkip: func(id uint32, reason SkipReason, err error) error {
				var sde *SecurityDescriptorError
				if !errors.As(err, &sde) || sde.SecurityID != id || sde.Reason != reason {
					t.Fatalf("OnSkip(%d, %s) with %v, want the *SecurityDescriptorError naming the same", id, reason, err)
				}
				events = append(events, event{id, true})
				return nil
			},
		}, func(id uint32, sd *SecurityDescriptor) error {
			events = append(events, event{id, false})
			delivered = append(delivered, id)
			owners[id] = ownerOf(sd)
			return nil
		})
		if err != nil {
			t.Fatalf("OnSkip walk: %v", err)
		}

		plain := walkSDS(vol, SecurityWalkConfig{}, false)
		if !slices.Equal(plain.ids, delivered) {
			t.Fatalf("OnSkip walk delivered %v, the default walk %v", delivered, plain.ids)
		}
		var lost *StreamError
		if unread := bad&3 != 0; unread != errors.As(plain.err, &lost) || !unread && plain.err != nil {
			t.Fatalf("default walk with clusters %02b unread = %v", bad, plain.err)
		}

		var skipped []uint32
		for i, e := range events {
			if i > 0 && e.id <= events[i-1].id {
				t.Fatalf("walk visited %v, not in strictly ascending ID order", events)
			}
			if e.skipped {
				skipped = append(skipped, e.id)
			}
		}
		for _, id := range sdsTestIDs {
			if !slices.ContainsFunc(events, func(e event) bool { return e.id == id }) {
				t.Fatalf("$SII lists %d, but the walk neither delivered nor skipped it: %v", id, events)
			}
		}
		for _, id := range skipped {
			if !slices.Contains(sdsTestIDs, id) {
				t.Fatalf("OnSkip reported %d, which $SII does not list", id)
			}
		}

		strict := walkSDS(vol, SecurityWalkConfig{StopOnReadError: true}, false)
		if len(skipped) == 0 {
			if strict.err != nil || !slices.Equal(strict.ids, delivered) {
				t.Fatalf("StopOnReadError walk = %v delivering %v, want nil and %v", strict.err, strict.ids, delivered)
			}
		} else {
			before := slices.DeleteFunc(slices.Clone(delivered), func(id uint32) bool { return id > skipped[0] })
			var sde *SecurityDescriptorError
			if !errors.As(strict.err, &sde) || sde.SecurityID != skipped[0] || !slices.Equal(strict.ids, before) {
				t.Fatalf("StopOnReadError walk = %v delivering %v, want security ID %d refused after %v",
					strict.err, strict.ids, skipped[0], before)
			}
		}

		for _, id := range sdsTestIDs {
			sd, err := vol.SecurityDescriptorByID(id)
			if slices.Contains(skipped, id) {
				var sde *SecurityDescriptorError
				if !errors.As(err, &sde) || sde.SecurityID != id {
					t.Fatalf("SecurityDescriptorByID(%d) = %v; the walk skipped it, so want its *SecurityDescriptorError", id, err)
				}
				continue
			}
			if err != nil || ownerOf(sd) != owners[id] {
				t.Fatalf("SecurityDescriptorByID(%d) = %v, %v; the walk delivered owner %q", id, sd, err, owners[id])
			}
		}
	})
}

func FuzzParseUSNRecord(f *testing.F) {
	f.Add(make([]byte, 64))
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		_, size, err := ParseUSNRecord(data)
		if err != nil {
			return
		}

		if size <= 0 || size > len(data) {
			t.Fatalf("record consumed %d bytes of a %d byte buffer", size, len(data))
		}
	})
}

// FuzzEachUSNRecordAccounts walks any journal three ways and holds the walks to
// what USNWalkConfig promises (NTFS-W7): OnSkip changes nothing about what is
// delivered; stretches are never empty, never overlap, come in order and lie
// inside the buffer; and StopOnReadError returns nil exactly when OnSkip would
// not be called, and otherwise the first stretch's error, having delivered
// what a walk whose OnSkip stops at that stretch delivers.
func FuzzEachUSNRecordAccounts(f *testing.F) {
	healthy := bytes.Join(usnTestRecords(f), nil)
	f.Add(healthy)
	f.Add(append(bytes.Repeat([]byte{0xEE}, 24), healthy...))
	f.Add(healthy[:len(healthy)-8])
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, journal []byte) {
		ctx := context.Background()
		collect := func(into *[]int64) func(*USNRecord) error {
			return func(r *USNRecord) error {
				*into = append(*into, r.USN)
				return nil
			}
		}

		var plain []int64
		if err := EachUSNRecordWithConfig(ctx, journal, USNWalkConfig{}, collect(&plain)); err != nil {
			t.Fatalf("default walk: %v", err)
		}

		var reported []int64
		var stretches []StreamError
		err := EachUSNRecordWithConfig(ctx, journal, USNWalkConfig{
			OnSkip: func(offset, length int64, reason SkipReason, err error) error {
				var stretch *StreamError
				if !errors.As(err, &stretch) || stretch.Offset != offset || stretch.Length != length ||
					stretch.Reason != reason {
					t.Fatalf("OnSkip(%d, %d, %s) with %v, want the *StreamError naming the same", offset, length, reason, err)
				}
				stretches = append(stretches, *stretch)
				return nil
			},
		}, collect(&reported))
		if err != nil {
			t.Fatalf("OnSkip walk: %v", err)
		}
		if !slices.Equal(plain, reported) {
			t.Fatalf("OnSkip walk delivered %v, the default walk %v", reported, plain)
		}

		var end int64
		for _, s := range stretches {
			if s.Length <= 0 || s.Offset < end || s.Offset+s.Length > int64(len(journal)) {
				t.Fatalf("stretch %d+%d after %d in a %d byte journal", s.Offset, s.Length, end, len(journal))
			}
			end = s.Offset + s.Length
		}

		var strict []int64
		err = EachUSNRecordWithConfig(ctx, journal, USNWalkConfig{StopOnReadError: true}, collect(&strict))
		if len(stretches) == 0 {
			if err != nil || !slices.Equal(strict, plain) {
				t.Fatalf("StopOnReadError walk = %v delivering %v, want nil and %v", err, strict, plain)
			}
			return
		}

		var refused *StreamError
		if !errors.As(err, &refused) || refused.Offset != stretches[0].Offset ||
			refused.Length != stretches[0].Length || refused.Reason != stretches[0].Reason {
			t.Fatalf("StopOnReadError walk = %v, want the first stretch %+v", err, stretches[0])
		}

		stop := errors.New("stop")
		var stopped []int64
		err = EachUSNRecordWithConfig(ctx, journal, USNWalkConfig{
			OnSkip: func(int64, int64, SkipReason, error) error { return stop },
		}, collect(&stopped))
		if err != stop || !slices.Equal(stopped, strict) {
			t.Fatalf("walk stopped by OnSkip = %v delivering %v; StopOnReadError delivered %v", err, stopped, strict)
		}
	})
}

// The index targets below cover the directory-listing path. They are split in
// two on purpose: the entry and record parsers take bytes off the disk, while
// the accumulator takes already-parsed entries and merges them. The panic that
// v0.3.0 shipped lived in the second, where no amount of malformed input to
// the first would have reached it.

func FuzzParseIndexEntries(f *testing.F) {
	f.Add(buildIndexEntry(30, 1, buildFileNameAttrValue(5, 1, "seed.txt", NamespaceWin32, 4096, 1024, 0x20)))
	f.Add(make([]byte, 16)) // Header-only entry, EntryLength 0
	f.Add(make([]byte, 15)) // Shorter than a header
	f.Add([]byte{})

	overlong := buildIndexEntry(30, 1, buildFileNameAttrValue(5, 1, "over.txt", NamespaceWin32, 4096, 1024, 0x20))
	WriteUint16LE(overlong, 8, 0xFFFF) // EntryLength past the buffer
	f.Add(overlong)

	unaligned := buildIndexEntry(30, 1, buildFileNameAttrValue(5, 1, "odd.txt", NamespaceWin32, 4096, 1024, 0x20))
	WriteUint16LE(unaligned, 8, uint16(len(unaligned))-1) // Not 4-aligned
	f.Add(unaligned)

	overrun := buildIndexEntry(30, 1, buildFileNameAttrValue(5, 1, "run.txt", NamespaceWin32, 4096, 1024, 0x20))
	WriteUint16LE(overrun, 10, 0xFFF0) // StreamLength past EntryLength
	f.Add(overrun)

	f.Fuzz(func(t *testing.T, data []byte) {
		entries, err := parseIndexEntries(data)
		if err != nil {
			return
		}
		assertIndexEntriesWithin(t, entries, data)
	})
}

func FuzzParseIndexEntriesRecoverDeleted(f *testing.F) {
	seed := buildIndexEntry(30, 1, buildFileNameAttrValue(5, 1, "seed.txt", NamespaceWin32, 4096, 1024, 0x20))
	f.Add(seed, len(seed))
	f.Add(seed, 0)              // Everything is slack
	f.Add(seed, len(seed)*4)    // usedLen past the buffer
	f.Add(seed, -1)             // Negative usedLen
	f.Add(make([]byte, 16), 16) // Header-only
	f.Add([]byte{}, 0)          // Empty
	f.Add(make([]byte, 3), 3)   // Shorter than a header

	f.Fuzz(func(t *testing.T, data []byte, usedLen int) {
		entries, err := parseIndexEntriesRecoverDeleted(data, usedLen)
		if err != nil {
			return
		}
		assertIndexEntriesWithin(t, entries, data)
	})
}

func FuzzParseIndexRecord(f *testing.F) {
	f.Add(buildIndexAllocationRecord(f, 4096, 0,
		buildIndexEntry(30, 1, buildFileNameAttrValue(5, 1, "seed.txt", NamespaceWin32, 4096, 1024, 0x20))))
	f.Add(buildIndexAllocationRecord(f, 512, 0))

	// Records too short for the reads the header offsets imply. An
	// $INDEX_ALLOCATION whose boot-sector record size is bogus produces
	// exactly these.
	for _, size := range []int{0, 2, 4, 8, 24, 39} {
		short := make([]byte, size)
		if size >= 4 {
			WriteUint32LE(short, 0, IndexAllocationMagic)
		}
		f.Add(short)
	}

	// A well-formed record whose node bounds point outside it.
	bogusBounds := buildIndexAllocationRecord(f, 4096, 0)
	WriteUint32LE(bogusBounds, IndexRecordHeaderSize+8, 0xFFFFFFFF)
	f.Add(bogusBounds)

	f.Fuzz(func(t *testing.T, data []byte) {
		entries, err := parseIndexRecord(data)
		if err != nil {
			return
		}
		assertIndexEntriesWithin(t, entries, data)
	})
}

// FuzzDirEntryAccumulator drives the merge step that panicked in v0.3.0.
//
// The invariant it asserts is the one the old code broke: every position held
// in the dedup maps has to address a live entry. A stale position is not a
// cosmetic problem -- it is read back as a slice index on the next matching
// name, which is what turned one directory into a dead volume walk.
func FuzzDirEntryAccumulator(f *testing.F) {
	f.Add([]byte{5, 2, 0, 0, 5, 1, 1, 0})             // 8.3 then long name, same reference
	f.Add([]byte{5, 2, 0, 0, 6, 2, 1, 0, 6, 1, 2, 0}) // Two 8.3 names, long name for the second
	f.Add([]byte{9, 1, 0, 1, 9, 1, 0, 0})             // Deleted then allocated duplicate
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		acc := newDirEntryAccumulator(nil)

		for _, idxEntry := range decodeSyntheticIndexEntries(data) {
			acc.add(idxEntry)

			for ref, pos := range acc.dosIndexByRef {
				if pos < 0 || pos >= len(acc.entries) {
					t.Fatalf("dosIndexByRef[%d] = %d addresses nothing in %d entries",
						ref, pos, len(acc.entries))
				}
			}
			for key, pos := range acc.seenByName {
				if pos < 0 || pos >= len(acc.entries) {
					t.Fatalf("seenByName[%q] = %d addresses nothing in %d entries",
						key, pos, len(acc.entries))
				}
			}
		}

		// The maps exist to collapse duplicates, so the result must not hold
		// the same reference and name twice.
		seen := make(map[string]bool, len(acc.entries))
		for _, entry := range acc.entries {
			key := strings.ToLower(fmt.Sprintf("%d|%s", entry.EntryNum, entry.Name))
			if seen[key] {
				t.Fatalf("duplicate entry %s survived deduplication", key)
			}
			seen[key] = true
		}
	})
}

// decodeSyntheticIndexEntries turns fuzz bytes into index entries that are
// already well-formed, so the target exercises the merge rules rather than
// re-testing the parsers.
func decodeSyntheticIndexEntries(data []byte) []IndexEntry {
	names := []string{"a.txt", "A~1.TXT", "b.txt", "B~1.TXT", "", ".", "..", "Program Files"}

	var entries []IndexEntry
	for i := 0; i+4 <= len(data); i += 4 {
		fileName := &FileName{
			Name:      names[int(data[i+2])%len(names)],
			Namespace: data[i+1] % 4,
		}

		entry := IndexEntry{
			FileReference: uint64(data[i]),
			SequenceNum:   1,
			Deleted:       data[i+3]&1 != 0,
			FileName:      fileName,
		}
		if data[i+3]&2 != 0 {
			entry.FileName = nil // add must tolerate an entry with no name
		}

		entries = append(entries, entry)
	}

	return entries
}

// assertIndexEntriesWithin checks that no parsed entry claims more bytes than
// the buffer it came from.
func assertIndexEntriesWithin(t *testing.T, entries []IndexEntry, data []byte) {
	t.Helper()

	for _, entry := range entries {
		if int(entry.EntryLength) > len(data) {
			t.Fatalf("entry claims %d bytes of a %d byte buffer", entry.EntryLength, len(data))
		}
		if len(entry.Stream) > len(data) {
			t.Fatalf("entry stream is %d bytes of a %d byte buffer", len(entry.Stream), len(data))
		}
		// The name is measured in runes, not bytes: it is stored as UTF-16 and
		// returned as UTF-8, which expands by up to half again. Each rune still
		// costs at least one 2-byte code unit inside the buffer.
		if entry.FileName != nil && utf8.RuneCountInString(entry.FileName.Name) > len(data)/2 {
			t.Fatalf("entry name is %d runes from a %d byte buffer",
				utf8.RuneCountInString(entry.FileName.Name), len(data))
		}
	}
}

// The directory path does not end at the index parsers. ReadDir reaches an
// $INDEX_ROOT attribute, the $FILE_NAME inside every entry, and -- through
// size resolution and the MFT parent fallback -- whole MFT records. A panic in
// any of them ends the same walk, so each gets a target too.

func FuzzParseIndexRoot(f *testing.F) {
	f.Add(buildIndexRootValue(4096,
		buildIndexEntry(30, 1, buildFileNameAttrValue(5, 1, "seed.txt", NamespaceWin32, 4096, 1024, 0x20))))
	f.Add(buildIndexRootValue(4096))
	f.Add(make([]byte, 32)) // Header and node header, no entries
	f.Add(make([]byte, 31)) // One byte short of parsable
	f.Add([]byte{})

	// Node bounds pointing outside the attribute.
	bogus := buildIndexRootValue(4096)
	WriteUint32LE(bogus, 16, 0xFFFFFFFF) // Entry list offset
	f.Add(bogus)

	f.Fuzz(func(t *testing.T, data []byte) {
		root, err := parseIndexRoot(data)
		if err != nil {
			return
		}
		if root == nil {
			t.Fatal("parseIndexRoot returned no root and no error")
		}
		assertIndexEntriesWithin(t, root.Entries, data)
	})
}

func FuzzParseFileNameAttribute(f *testing.F) {
	f.Add(buildFileNameAttrValue(5, 1, "seed.txt", NamespaceWin32, 4096, 1024, 0x20))
	f.Add(buildFileNameAttrValue(5, 1, "", NamespaceDOS, 0, 0, 0))
	f.Add(make([]byte, 66)) // Header with a zero-length name
	f.Add(make([]byte, 65)) // One byte short of parsable
	f.Add([]byte{})

	// A name length that runs past the buffer.
	overrun := buildFileNameAttrValue(5, 1, "short", NamespaceWin32, 4096, 1024, 0x20)
	overrun[64] = 0xFF
	f.Add(overrun)

	f.Fuzz(func(t *testing.T, data []byte) {
		fn, err := ParseFileName(data)
		if err != nil {
			return
		}
		if fn == nil {
			t.Fatal("ParseFileName returned no name and no error")
		}
		// Each rune costs at least one 2-byte UTF-16 code unit in the buffer.
		if utf8.RuneCountInString(fn.Name) > len(data)/2 {
			t.Fatalf("name is %d runes from a %d byte buffer",
				utf8.RuneCountInString(fn.Name), len(data))
		}
	})
}

func FuzzParseMFTRecord(f *testing.F) {
	f.Add(buildTestMFTRecord(f, testRecordOpts{
		flags: MFTFlagInUse, name: "seed.txt", namespace: NamespaceWin32,
	}), uint32(DefaultMFTRecordSize))

	dir := buildTestMFTRecord(f, testRecordOpts{
		flags: MFTFlagInUse | MFTFlagDirectory, name: "dir", namespace: NamespaceWin32,
		extraAttrs: [][]byte{buildNamedResidentAttr(AttrTypeIndexRoot, 2, "$I30",
			buildIndexRootValue(4096))},
	})
	f.Add(dir, uint32(DefaultMFTRecordSize))

	f.Add(make([]byte, DefaultMFTRecordSize), uint32(DefaultMFTRecordSize))
	f.Add([]byte{}, uint32(DefaultMFTRecordSize))
	f.Add(make([]byte, 48), uint32(48))
	f.Add(dir, uint32(0))
	f.Add(dir, uint32(0xFFFFFFFF))

	f.Fuzz(func(t *testing.T, data []byte, recordSize uint32) {
		entry, err := ParseMFTRecord(data, 0, recordSize)
		if err != nil {
			return
		}
		if entry == nil {
			t.Fatal("ParseMFTRecord returned no entry and no error")
		}

		// Whatever the record claimed, the parse must not have invented
		// attributes that reach outside the buffer it was given.
		for _, attr := range entry.Attributes {
			if attr == nil {
				t.Fatal("parsed a nil attribute")
			}
			if attr.Resident != nil && len(attr.Resident.Value) > len(data) {
				t.Fatalf("resident attribute holds %d bytes of a %d byte record",
					len(attr.Resident.Value), len(data))
			}
		}

		// The directory-listing path calls these on every entry it meets, so
		// they must be total on anything that parsed.
		_ = entry.IsDirectory()
		_ = entry.IsInUse()
		_ = entry.FindAttribute(AttrTypeIndexRoot, "$I30")
		_ = entry.FindPrimaryDataAttribute()
		_, _ = entry.GetFileName()
		_, _ = entry.GetStandardInformation()
		_ = entry.DataStreams()
	})
}

// The codecs fsagen writes images with have to invert the parsers exactly, so
// their targets check round trips rather than only the absence of a panic.

func FuzzRunlistRoundTrip(f *testing.F) {
	f.Add([]byte{0x11, 0x08, 0x04, 0x00})
	f.Add([]byte{0x11, 0x10, 0x64, 0x01, 0x04, 0x11, 0x02, 0xCE, 0x00})
	f.Add([]byte{0x22, 0x80, 0x00, 0x00, 0x01, 0x00})
	f.Add([]byte{0x08, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00})
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		runs, err := DecodeRunlist(data)
		if err != nil {
			return
		}
		// Encoding is canonical, so a decoded list re-encodes to bytes that
		// decode to the same runs, and re-encoding those is a fixed point.
		encoded := EncodeRunlist(runs)
		back, err := DecodeRunlist(encoded)
		if err != nil {
			t.Fatalf("DecodeRunlist(EncodeRunlist(%+v)): %v", runs, err)
		}
		if !slices.Equal(back, normalizeRuns(runs)) {
			t.Fatalf("round trip of %+v = %+v", runs, back)
		}
		if again := EncodeRunlist(back); !bytes.Equal(again, encoded) {
			t.Fatalf("EncodeRunlist is not canonical: % x then % x", encoded, again)
		}
	})
}

func FuzzFixupRoundTrip(f *testing.F) {
	f.Add(testFixupRecord(1024, 1), uint16(0x0102))
	f.Add(testFixupRecord(512, 2), uint16(0))
	f.Add(testIndexBlock(f, 4096, 0, false, testIndexEnd(noSubNode)), uint16(7))
	f.Add([]byte{}, uint16(1))

	f.Fuzz(func(t *testing.T, data []byte, usn uint16) {
		buf := slices.Clone(data)
		if err := ProtectFixup(buf, usn); err != nil {
			if err := ApplyFixup(slices.Clone(data)); err == nil {
				t.Fatal("ApplyFixup accepted a record ProtectFixup rejected")
			}
			return
		}
		if err := ApplyFixup(buf); err != nil {
			t.Fatalf("ApplyFixup(ProtectFixup(x)): %v", err)
		}
		// Everything outside the update sequence array is restored.
		offset, count := int(ReadUint16LE(data, 4)), int(ReadUint16LE(data, 6))
		for i := range buf {
			if i >= offset && i < offset+2*count {
				continue
			}
			if buf[i] != data[i] {
				t.Fatalf("byte %d is %#x after the round trip, was %#x", i, buf[i], data[i])
			}
		}
	})
}

func FuzzParseIndexNode(f *testing.F) {
	f.Add(testIndexBlock(f, 4096, 0, false,
		testIndexEntry(30, 1, testFileNameKey(5, "seed.txt", FileAttrArchive), noSubNode),
		testIndexEnd(noSubNode)), uint32(AttrTypeFileName))
	f.Add(testIndexBlock(f, 4096, 3, true,
		testIndexEntry(30, 1, testFileNameKey(5, "seed.txt", FileAttrArchive), 1),
		testIndexEnd(2)), uint32(AttrTypeFileName))
	f.Add(testIndexBlock(f, 512, 0, false,
		testViewIndexEntry(appendUint32LE(nil, 1), []byte("data"), noSubNode),
		testIndexEnd(noSubNode)), uint32(0))
	f.Add([]byte{}, uint32(0))

	f.Fuzz(func(t *testing.T, data []byte, indexedType uint32) {
		block, err := parseIndexBlock(slices.Clone(data), indexedType)
		if err != nil {
			return
		}
		if len(block.Entries) == 0 || block.Entries[len(block.Entries)-1].Flags&IndexFlagLast == 0 {
			t.Fatal("a parsed node does not end with its end entry")
		}
		for _, e := range block.Entries {
			if len(e.Key)+len(e.Data) > len(data) {
				t.Fatalf("entry holds %d bytes of a %d byte block", len(e.Key)+len(e.Data), len(data))
			}
		}
	})
}

// FuzzParseBootSector feeds parseBootSector arbitrary sector-zero bytes. The
// seeds include the sector size and sectors-per-cluster pairs whose product
// reaches 2^32 and once wrapped the cluster size to 0 (NTFS-R1).
func FuzzParseBootSector(f *testing.F) {
	f.Add(buildTestBootSector(512, 8, 1<<20, 4))
	f.Add(buildTestBootSector(512, 0xF4, 1<<20, 1))
	for _, seed := range []struct {
		bytesPerSector uint16
		spc            uint8
	}{{512, 0xEB}, {2048, 0xEB}, {4096, 0xEC}, {4096, 0xEB}, {4096, 0xF4}} {
		f.Add(buildTestBootSector(seed.bytesPerSector, seed.spc, 1<<20, 4))
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		boot := make([]byte, BootSectorSize)
		copy(boot, data)
		v := &Volume{reader: &mockReaderAt{data: boot}}
		if err := v.parseBootSector(); err != nil {
			return
		}
		if v.bytesPerCluster == 0 || v.bytesPerCluster > MaxClusterSize ||
			v.bytesPerCluster != v.bytesPerSector*v.sectorsPerCluster {
			t.Fatalf("accepted cluster size %d (%d x %d)", v.bytesPerCluster, v.bytesPerSector, v.sectorsPerCluster)
		}
	})
}

// FuzzMFTEntryCount fuzzes the $MFT's own $DATA run list, which is where the
// record count comes from and so what sizes every MFT walk and every caller
// allocation made from the count. One flipped byte there used to report an MFT
// far larger than the disk, or — once the arithmetic wrapped — none at all.
//
// The invariant is the one the fix establishes: whatever the run list says, the
// count never exceeds the records the volume could physically hold, and the
// walk over it terminates.
func FuzzMFTEntryCount(f *testing.F) {
	f.Add(EncodeRunlist(soundMFTRuns()))
	f.Add(EncodeRunlist([]DataRun{{StartCluster: 4, LengthClusters: 1 << 40}}))
	f.Add(EncodeRunlist([]DataRun{{StartCluster: 4, LengthClusters: 1 << 62}}))
	f.Add(EncodeRunlist([]DataRun{{StartCluster: 1 << 30, LengthClusters: 1}}))
	f.Add([]byte{0x00})
	f.Add([]byte{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF})

	f.Fuzz(func(t *testing.T, runlist []byte) {
		runs, err := DecodeRunlist(runlist)
		if err != nil || len(runs) == 0 {
			return
		}

		// The forged $DATA has to fit in a 1024-byte MFT record beside the
		// $STANDARD_INFORMATION and $FILE_NAME the fixture builds. A longer run
		// list is a limit of the fixture, not of the bound under test.
		if len(runlist) > 128 {
			return
		}

		vol, err := Open(&mockReaderAt{data: buildForgedMFTImage(t, runs)})
		if err != nil {
			return
		}
		defer vol.Close()

		count, err := vol.MFTEntryCount()
		if err != nil {
			return
		}

		ceiling := vol.VolumeSize() / uint64(vol.MFTRecordSize())
		if count > ceiling {
			t.Fatalf("run list %x reports %d records, past the %d the %d byte volume holds",
				runlist, count, ceiling, vol.VolumeSize())
		}

		// A count inside the ceiling is small enough to walk, so the walk is
		// part of the invariant rather than a separate target.
		if err := vol.EachMFTEntry(func(uint64, *MFTEntry) error { return nil }); err != nil {
			t.Fatalf("walking %d records failed: %v", count, err)
		}
	})
}

// FuzzWalkMFTStrict damages one record of the walk fixture and holds the walks
// to their contract. The mutation never touches record 0, which holds the $MFT
// $BITMAP, so which records are live is known whatever the damage.
//
// Whatever the record holds, no walk panics or fails to end, and the three
// modes agree. A default walk delivers what it always did, and a walk given
// OnSkip delivers exactly the same records. OnSkip is called once for each live
// record not delivered whole, never for a free one, in entry order; together
// with the deliveries it covers every live record. A walk given
// StopOnReadError returns nil exactly when OnSkip reported nothing, and
// otherwise fails on the first record OnSkip reported.
func FuzzWalkMFTStrict(f *testing.F) {
	healthy := buildWalkSkipImage(f, walkSkipRecordSet(f))
	partialRecords := walkSkipRecordSet(f)
	partialRecords[walkSkipTarget] = walkSkipPartialRecord(f, walkSkipTarget)
	shortSIRecords := walkSkipRecordSet(f)
	shortSIRecords[walkSkipTarget] = walkSkipFileWithSI(f, walkSkipTarget, shortStandardInfoAttr())
	lostDataRecords := walkSkipRecordSet(f)
	lostDataRecords[walkSkipTarget] = buildTestMFTRecord(f, testRecordOpts{sequenceNum: 1, flags: MFTFlagInUse,
		name: "f40", namespace: NamespaceWin32, fileNameSize: testClusterSize})
	bases := [][]byte{healthy, buildWalkSkipImage(f, partialRecords), buildWalkSkipImage(f, shortSIRecords),
		buildWalkSkipImage(f, lostDataRecords)}

	// base, record, offset in the record, bytes to XOR there, zero its sector,
	// walk on a worker pool.
	f.Add(uint8(0), uint8(walkSkipTarget), uint16(0), []byte{}, false, false)
	f.Add(uint8(0), uint8(walkSkipTarget), uint16(UpdateSequenceStride-2), []byte{0xFF}, false, true)
	f.Add(uint8(0), uint8(walkSkipTarget), uint16(0), []byte{0x01}, false, false)
	f.Add(uint8(0), uint8(walkSkipDeleted), uint16(0), []byte{}, true, false)
	f.Add(uint8(1), uint8(walkSkipTarget), uint16(0), []byte{}, false, true)
	f.Add(uint8(0), uint8(walkSkipBlankFree), uint16(0), []byte{'F', 'I', 'L', 'E'}, false, false)
	f.Add(uint8(2), uint8(walkSkipTarget), uint16(0), []byte{}, false, true)
	f.Add(uint8(3), uint8(walkSkipTarget), uint16(0), []byte{}, false, false)
	// A byte of a healthy file's $FILE_NAME size set, so a file with no $DATA
	// gives its stream a size: the walk reports the stream lost (NTFS-W24).
	f.Add(uint8(0), uint8(22), uint16(224), []byte{'0'}, false, true)

	live := make(map[uint64]bool)
	for _, n := range walkSkipLive() {
		live[n] = true
	}

	f.Fuzz(func(t *testing.T, base, record uint8, offset uint16, xor []byte, zeroSector, parallel bool) {
		image := slices.Clone(bases[int(base)%len(bases)])
		entryNum := 1 + uint64(record)%(walkSkipRecords-1)
		recordStart := mftRecordOffset(walkSkipGeometry, entryNum)
		at := int(offset) % DefaultMFTRecordSize
		rec := image[recordStart : recordStart+DefaultMFTRecordSize]
		for i, b := range xor {
			if at+i >= len(rec) {
				break
			}
			rec[at+i] ^= b
		}
		if zeroSector {
			sector := at / UpdateSequenceStride * UpdateSequenceStride
			clear(rec[sector : sector+UpdateSequenceStride])
		}

		v, err := Open(&mockReaderAt{data: image})
		if err != nil {
			t.Fatalf("Open with record %d damaged: %v", entryNum, err)
		}
		defer v.Close()

		var cfg WalkConfig
		if parallel {
			cfg.Workers, cfg.BatchSize = 4, 8
		}
		walk := func(cfg WalkConfig, onSkip func(uint64, SkipReason, error) error) ([]uint64, []*MFTEntry, error) {
			var nums []uint64
			var entries []*MFTEntry
			if onSkip != nil {
				cfg.OnSkip = func(_ string, n uint64, reason SkipReason, err error) error { return onSkip(n, reason, err) }
			}
			err := v.WalkMFT(context.Background(), cfg, func(n uint64, e *MFTEntry) error {
				nums = append(nums, n)
				entries = append(entries, e)
				return nil
			})
			return nums, entries, err
		}

		plain, _, err := walk(cfg, nil)
		if err != nil {
			t.Fatalf("default walk: %v", err)
		}

		// OnSkip: record what was reported and check the order as it happens.
		type event struct {
			entryNum uint64
			skip     bool
			reason   SkipReason
		}
		var events []event
		var skips []uint64
		delivered, entries, err := walk(cfg, func(n uint64, reason SkipReason, err error) error {
			var me *MFTError
			if !errors.As(err, &me) || me.Entry != n {
				t.Fatalf("OnSkip(%d, %q) error %v does not name the record", n, reason, err)
			}
			events = append(events, event{n, true, reason})
			skips = append(skips, n)
			return nil
		})
		if err != nil {
			t.Fatalf("OnSkip walk: %v", err)
		}
		if !slices.Equal(delivered, plain) {
			t.Fatalf("OnSkip walk delivered %v, default walk %v", delivered, plain)
		}
		for _, n := range skips {
			if !live[n] {
				t.Fatalf("OnSkip reported record %d, which the $MFT $BITMAP marks free", n)
			}
		}
		if !slices.IsSorted(skips) || len(slices.Compact(slices.Clone(skips))) != len(skips) {
			t.Fatalf("OnSkip reported %v, want each record once in entry order", skips)
		}

		// Every live record is delivered or reported, and a record reported
		// partial is the only one also delivered, with part of it lost.
		reported := make(map[uint64]SkipReason)
		for _, e := range events {
			reported[e.entryNum] = e.reason
		}
		seen := make(map[uint64]bool)
		for i, n := range delivered {
			seen[n] = true
			reason, wasReported := reported[n]
			switch {
			case wasReported && reason != SkipPartialRecord:
				t.Fatalf("record %d was reported %q and still delivered", n, reason)
			case live[n] && partOfRecordLost(entries[i]) != (reason == SkipPartialRecord):
				t.Fatalf("live record %d delivered with part lost %v but reported %q", n, partOfRecordLost(entries[i]), reason)
			}
		}
		for n := range live {
			if _, ok := reported[n]; !ok && !seen[n] {
				t.Fatalf("live record %d was neither delivered nor reported", n)
			}
		}

		strict, strictEntries, err := walk(WalkConfig{StopOnReadError: true, Workers: cfg.Workers, BatchSize: cfg.BatchSize}, nil)
		if len(skips) == 0 {
			if err != nil || !slices.Equal(strict, plain) {
				t.Fatalf("StopOnReadError walk = %v delivering %v; OnSkip reported nothing, so want nil delivering %v", err, strict, plain)
			}
			for i, n := range strict {
				if live[n] && partOfRecordLost(strictEntries[i]) {
					t.Fatalf("StopOnReadError delivered live record %d with part of it lost", n)
				}
			}
			return
		}
		var me *MFTError
		if !errors.As(err, &me) || me.Entry != skips[0] {
			t.Fatalf("StopOnReadError walk = %v, want it to fail on record %d, the first OnSkip reported", err, skips[0])
		}
		if len(strict) > len(plain) || !slices.Equal(strict, plain[:len(strict)]) || (len(strict) > 0 && strict[len(strict)-1] >= skips[0]) {
			t.Fatalf("StopOnReadError walk delivered %v before failing on %d, want a prefix of %v before it", strict, skips[0], plain)
		}
	})
}

// partOfRecordLost reports whether a record the $MFT $BITMAP marks in use
// parsed with part of it lost, which a walk reports as SkipPartialRecord: its
// $ATTRIBUTE_LIST could not be resolved in full, or it is a file, in use by its
// own header and not an extension record, without a usable
// $STANDARD_INFORMATION, or one that is no directory and holds no unnamed
// $DATA though a $FILE_NAME gives it a size.
func partOfRecordLost(e *MFTEntry) bool {
	if e.AttributeListError() != nil {
		return true
	}
	if !e.IsInUse() || e.BaseRecordRef != 0 {
		return false
	}
	if _, err := e.GetStandardInformation(); err != nil {
		return true
	}
	unnamed := func(a *Attribute) bool { return attributeName(a) == "" }
	if e.IsDirectory() || slices.ContainsFunc(e.DataStreams(), unnamed) {
		return false
	}
	names, _ := e.FileNames() // a name that does not parse gives no size
	return slices.ContainsFunc(names, func(fn *FileName) bool { return fn.RealSize > 0 })
}

// FuzzRunListStaysInTheVolume fuzzes a stream's run list, declared size and
// valid data length (NTFS-W17 to W21). Whatever they say, nothing is read from
// or written to outside the volume, a read never comes back short without an
// error, every byte read past the valid data length is zero, a refused write
// writes nothing, and a fragment map returned with no error places the whole
// stream inside the volume.
func FuzzRunListStaysInTheVolume(f *testing.F) {
	const (
		clusterSize = 512
		clusters    = 16
		volumeBytes = clusters * clusterSize
		maxRead     = 4 * volumeBytes
	)
	f.Add(EncodeRunlist([]DataRun{{StartCluster: 2, LengthClusters: 4}}), uint64(4*clusterSize), uint64(4*clusterSize))
	f.Add(EncodeRunlist([]DataRun{{IsSparse: true, LengthClusters: 2}, {StartCluster: 9, LengthClusters: 2}}), uint64(3*clusterSize+7), uint64(3*clusterSize+7))
	f.Add(EncodeRunlist([]DataRun{{StartCluster: 2, LengthClusters: 1}}), uint64(4*clusterSize), uint64(4*clusterSize))
	f.Add(EncodeRunlist([]DataRun{{StartCluster: clusters - 1, LengthClusters: 2}}), uint64(2*clusterSize), uint64(2*clusterSize))
	f.Add(EncodeRunlist([]DataRun{{StartCluster: -1, LengthClusters: 1}}), uint64(clusterSize), uint64(clusterSize))
	f.Add(EncodeRunlist([]DataRun{{IsSparse: true, LengthClusters: 1 << 62}, {StartCluster: 2, LengthClusters: 1}}), uint64(clusterSize), uint64(clusterSize))
	f.Add(EncodeRunlist([]DataRun{{StartCluster: 2, LengthClusters: 1}}), uint64(1<<63), uint64(1<<63))
	f.Add(EncodeRunlist([]DataRun{{StartCluster: 2, LengthClusters: 4}}), uint64(4*clusterSize), uint64(clusterSize+3))
	f.Add(EncodeRunlist([]DataRun{{StartCluster: 2, LengthClusters: 1}}), uint64(4*clusterSize), uint64(7))

	f.Fuzz(func(t *testing.T, runlist []byte, size, initialized uint64) {
		runs, err := DecodeRunlist(runlist)
		if err != nil {
			return
		}
		// The volume, then as much again of the disk it sits on.
		disk := &volumeBoundDisk{t: t, data: bytes.Repeat([]byte{foreignByte}, 2*volumeBytes), end: volumeBytes}
		vol := &Volume{
			reader:          disk,
			writer:          disk,
			bytesPerSector:  clusterSize,
			bytesPerCluster: clusterSize,
			clusterCount:    clusters,
		}
		attr := &Attribute{
			Header:      AttributeHeader{Type: AttrTypeData},
			NonResident: &NonResidentAttribute{DataRuns: runs, RealSize: size, AllocatedSize: size, InitializedSize: initialized},
		}

		frags, err := vol.AttributeFragments(attr)
		if err == nil {
			var next int64
			for _, frag := range frags {
				if frag.FileOffset != next || frag.Length <= 0 {
					t.Fatalf("fragment %+v does not continue the map at %d", frag, next)
				}
				if !frag.Sparse && (frag.StartOffset < 0 || frag.EndOffset > volumeBytes) {
					t.Fatalf("fragment %+v lies outside the %d-byte volume, with no error", frag, volumeBytes)
				}
				next += frag.Length
			}
			if uint64(next) != size {
				t.Fatalf("fragments map %d of the stream's %d bytes, with no error", next, size)
			}
		}

		file := &File{volume: vol, size: size, dataAttr: attr}
		want := int(min(size, maxRead))
		got := make([]byte, want)
		n, err := file.ReadAt(got, 0)
		if (err == nil || errors.Is(err, io.EOF)) && n != want {
			t.Fatalf("ReadAt = %d of %d bytes and %v: a short read with no error", n, want, err)
		}
		if valid := int(min(initialized, uint64(n))); bytes.Count(got[valid:n], []byte{0}) != n-valid {
			t.Fatalf("ReadAt read nonzero bytes past the valid data length %d", initialized)
		}

		before := disk.writes
		written, err := vol.WriteDataRuns(runs, 0, bytes.Repeat([]byte{'W'}, want))
		switch {
		case err != nil && (written != 0 || disk.writes != before):
			t.Fatalf("WriteDataRuns refused the write with %v after writing %d bytes", err, written)
		case err == nil && written != want:
			t.Fatalf("WriteDataRuns = %d of %d bytes, with no error", written, want)
		}
	})
}

// volumeBoundDisk serves and stores data, and fails the test on any read or
// write that reaches end, where the volume stops and the rest of the disk
// begins. It counts the writes it takes.
type volumeBoundDisk struct {
	t      *testing.T
	data   []byte
	end    int64
	writes int
}

func (d *volumeBoundDisk) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 || off+int64(len(p)) > d.end {
		d.t.Fatalf("read of %d bytes at %d reaches past the volume's %d", len(p), off, d.end)
	}
	return copy(p, d.data[off:]), nil
}

func (d *volumeBoundDisk) WriteAt(p []byte, off int64) (int, error) {
	if off < 0 || off+int64(len(p)) > d.end {
		d.t.Fatalf("write of %d bytes at %d reaches past the volume's %d", len(p), off, d.end)
	}
	d.writes++
	return copy(d.data[off:], p), nil
}

// FuzzReadCompressedData fuzzes an LZNT1 compression unit together with the
// field that sizes it. The compression-unit field is log2 of the clusters per
// unit, so a damaged value either overflows the shift or asks for a unit buffer
// no volume could hold; the cluster bytes behind it are an arbitrary LZNT1
// stream.
//
// The invariant is that a read terminates, does not panic, and never reports
// more bytes than the caller asked for.
func FuzzReadCompressedData(f *testing.F) {
	const clusterSize = 512

	seed := func(compressionUnit uint16, plain []byte) {
		f.Add(compressionUnit, uint16(clusterSize), lznt1Compress(plain), int64(0), uint16(len(plain)))
	}
	seed(4, repeating(8192))
	seed(4, incompressible(8192))
	seed(1, repeating(1024))
	seed(0, repeating(512))
	seed(17, repeating(512))
	f.Add(uint16(4), uint16(clusterSize), []byte{0x00, 0x00}, int64(0), uint16(64))
	f.Add(uint16(4), uint16(clusterSize), []byte{0xFF, 0xBF}, int64(1), uint16(8192))

	f.Fuzz(func(t *testing.T, compressionUnit, clusterBytes uint16, compressed []byte, offset int64, want uint16) {
		// Keep the geometry to shapes a volume could have; the point of the
		// target is the compression unit and the stream, not the boot sector.
		if clusterBytes < 256 || clusterBytes > 4096 || clusterBytes&(clusterBytes-1) != 0 {
			return
		}
		if offset < 0 || len(compressed) > 1<<20 {
			return
		}

		clusters := (len(compressed) + int(clusterBytes) - 1) / int(clusterBytes)
		disk := make([]byte, (clusters+2)*int(clusterBytes))
		copy(disk[int(clusterBytes):], compressed)

		vol := &Volume{
			reader:          &mockReaderAt{data: disk},
			bytesPerCluster: uint32(clusterBytes),
			clusterCount:    uint64(len(disk)) / uint64(clusterBytes),
		}

		runs := []DataRun{{StartCluster: 1, LengthClusters: uint64(clusters)}}
		if sparse := (1 << (compressionUnit % 17)) - clusters; sparse > 0 {
			runs = append(runs, DataRun{LengthClusters: uint64(sparse), IsSparse: true})
		}

		out := make([]byte, want)
		n, err := vol.readCompressedData(&NonResidentAttribute{
			CompressionUnit: compressionUnit,
			DataRuns:        runs,
			RealSize:        uint64(want),
		}, offset, out)

		if n < 0 || n > len(out) {
			t.Fatalf("read reported %d bytes into a %d byte buffer (err %v)", n, len(out), err)
		}
	})
}
