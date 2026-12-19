# Changelog

All notable changes to libntfs are recorded here. Versions follow the git tags.

## v0.4.0

MFT walks can now promise not to lose part of a volume without saying so, and a
`$MFT` that continues in extension records is read whole.

A walk given `WalkConfig.StopOnReadError` either delivers every live MFT record
whole, live meaning the `$MFT`'s own `$BITMAP` marks it in use, or returns an
`*MFTError` naming the first record it could not deliver, after delivering
those before it. It never returns nil having stepped over a live record.
Without it, `WalkConfig.OnSkip` is called once for each live record not
delivered whole, in entry order. It receives the path when the walk knows one,
the record number, a `SkipReason` (`read-error`, `unaddressable`,
`corrupt-record`, `torn-record` or `partial-record`) and the error. Only
`partial-record` delivers the record afterwards, holding what could be read.
Free records are not skips. With neither option set, walks behave exactly as in
v0.3.6.

### Fixed

- **NTFS-W1.** A `$MFT` whose `$DATA` run list continues in extension records
  was read with the base record's runs only. `Open` resolved the `$MFT`'s
  `$ATTRIBUTE_LIST` before it knew any runs, so every extension record failed
  to read and the failure was discarded. Records past the first extent were
  then invisible to every walk and to `GetMFTEntry`, and `MFTDataRunsError`
  returned nil. `Open` now loads the base record's runs first, reads the
  extension records through them, and then uses the merged list. **On a volume
  whose `$MFT` continues in extension records (typically a large or aged one),
  callers of `WalkMFT`, `EachMFTEntry`, `EachMFTEntryContext`, `WalkFiles`,
  `Report`, `ReportContext`, `MFTEntryCount`, `GetMFTEntry` and `PathFor` now
  see the records past the first extent.** A report lists more files, and a
  comparison against output from v0.3.6 shows them as created. The old output
  was wrong; this is the fix.
- **NTFS-W3.** `MFTDataRunsError` checked only that the `$MFT` runs lie inside
  the volume. It now also reports a run list that maps less than the `$MFT`'s
  `$DATA` declares. The new `*MFTRunCoverageError`, which matches
  `ErrInvalidMFTRuns`, gives the records `[Addressable, Declared)` that no read
  can reach, joined with whatever stopped an extension record from being read.
  A caller that refuses a volume when `MFTDataRunsError` is non-nil now refuses
  these volumes too.
- **NTFS-W4.** An `$ATTRIBUTE_LIST` that could not be merged in full was passed
  over, and the entry was returned as if whole. That covers an extension record
  that is unreadable, torn or blank; an attribute the list names that is missing
  from its record; a list entry naming record 0; and a list that is itself
  unreadable, unparsable or cut short. The entry is still returned with what
  could be read, and the new `(*MFTEntry).AttributeListError` says what is
  missing.
- **NTFS-W5.** Tolerant `ReadDir` dropped, with no error, the names in an index
  block that the B-tree points at and `$BITMAP:$I30` marks in use, if the block
  had no INDX magic, as a zeroed block does. Such a block is now counted, so
  `ReadDir` returns a `*PartialDirError`. A block with no magic that the tree
  does not reach is still taken for one the directory has not filled.
- **NTFS-W6.** `VerifyReparseIndex` walked the MFT passing over records it
  could not read. A live record carrying a reparse point that `$R` did not list
  was never seen, and the index was called exact. Such a record now fails the
  check with a `*StrictError` (check `mft-walk`).

### Changed

- Every error from `GetMFTEntry` is now an `*MFTError` naming the record. A
  failed read used to be a bare `*IOError`, and it still matches one. A blank
  record matches the new `ErrMFTEntryBlank`, a BAAD one `ErrMFTEntryBAAD`, and a
  record the run list does not locate `ErrMFTEntryUnaddressable`. A torn record
  now matches `ErrInvalidMFTEntry` as well as `ErrUpdateSequence`. The text of
  a blank or BAAD error is unchanged. A read failure now starts with
  `MFT entry N: read:`, and an unaddressable or torn record carries its
  sentinel's text, so a caller matching on message text should use `errors.Is`
  or `errors.As` instead.
- `Options.Strict` adds two checks: `mft-coverage`, where `OpenWithOptions`
  refuses a `$MFT` whose run list maps less than it declares, and
  `attribute-list`, where `(*Volume).Open` refuses a record whose
  `$ATTRIBUTE_LIST` was not merged in full.
- `VerifyReparseIndex` needs the `$MFT` `$BITMAP`, which every volume Windows
  or ntfs-3g formats carries. Without it the check fails with `mft-walk`.
- `WalkConfig` now holds a func field, `OnSkip`, so two values can no longer be
  compared with `==`.
- `EachMFTEntry` and `ReportContext` now run as `WalkMFT` and
  `ReportWithConfig` with a zero `WalkConfig`. Their results are unchanged.

### Added

- **NTFS-W2.** `WalkConfig.StopOnReadError` and `WalkConfig.OnSkip`, with
  `SkipReason` and the constants `SkipReadError`, `SkipUnaddressable`,
  `SkipCorruptRecord`, `SkipTornRecord` and `SkipPartialRecord`. `WalkMFT`,
  `WalkFiles` and the new `ReportWithConfig` honour them. `WalkFiles` and
  `ReportWithConfig` file each record under its name, so with either option
  set they also refuse or report, as `corrupt-record`, a live record one of
  whose `$FILE_NAME`s does not parse. Otherwise they would file it under a
  guessed path (the 8.3 name, or `/$ORPHAN`), or, in a report, leave it out,
  and file its children under the guess too. Those children now go under
  `/$ORPHAN`. The type and `SkipReadError`'s value match libfat and libxfat.
- `(*Volume).MFTRecordInUse`, the `$MFT` `$BITMAP`'s answer for one record.
  Together with `GetMFTEntry` and `AttributeListError` it tells a free record
  from an unreadable or a partial one.
- `(*Volume).ReportWithConfig` and `(*MFTEntry).AttributeListError`.
- `MFTRunCoverageError`, `ErrIncompleteAttributeList`, `ErrInvalidMFTBitmap`,
  and `ErrMFTEntryBlank`, `ErrMFTEntryBAAD` and `ErrMFTEntryUnaddressable`, the
  last three wrapping `ErrInvalidMFTEntry`.

### Documented

- The README's new section "Walks that account for every record" covers the
  contract, the reasons and which of them deliver the record, the bitmap rule
  and its limit, and the three-way lookup by record number.

### Tests

- A `$MFT` split across two extents, with its extension record in the first
  extent (read whole) and in the second (reported, and refused as
  `mft-coverage`), and a run list shorter than its allocation.
- Every way an `$ATTRIBUTE_LIST` merge comes up short, resident and
  non-resident, with the strict refusal.
- Every skip reason through `WalkMFT`, `WalkFiles` and `ReportWithConfig`,
  sequential and on a worker pool. Each checks that the default walk is
  unchanged, that `StopOnReadError` refuses, that `OnSkip` is called once with
  path, record, reason and error, and that an `OnSkip` error comes back
  unchanged.
- Unaddressable records in a sparse run and past the runs, free records that
  stay silent, and an `$MFT` bitmap that is missing, short, or does not mark
  record 0.
- A live directory whose long name does not parse, a file inside it, and a
  file with no name left: the path walks report both damaged records and file
  the child under `/$ORPHAN`, while `WalkMFT` delivers them.
- `MFTRecordInUse`'s three outcomes, and concurrent walks with separate
  `OnSkip` callbacks under `-race`.
- The reachable zeroed INDX block, and the torn reparse-point record.
- Fuzz target `FuzzWalkMFTStrict`, and `TestCorpusStrictWalkIsClean` for a
  real volume.

## v0.3.6

Compressed streams decode at the right unit size, WOF-compacted files stop
reading as zeros, and a damaged `$MFT` run list can no longer report more
records than the disk holds.

### Fixed

- Compressed streams were decoded with the wrong unit size. The
  compression-unit field in a non-resident attribute header is log2 of the
  clusters per unit (Windows writes 4, meaning 16 clusters), but it was read
  as the count itself, so each unit was decoded at a quarter of its size and
  the run list was split at the wrong cluster. The field is now read as a
  shift, bounded first: 0 or above 16, or a unit larger than 1 MiB, fails with
  the new `ErrInvalidCompressionUnit`, which wraps `ErrCompressedData`.
- A file compacted by the Windows Overlay Filter (CompactOS,
  `compact /exe:`) read as zeros of its full size with no error, because its
  unnamed `$DATA` stream is sparse and the content sits compressed in the
  `WofCompressedData` stream (NTFS-U1). Reading the unnamed stream now fails
  with the new `ErrWOFCompressed`, naming the algorithm. `ReadSupport` and
  `Streams` report it unreadable with the new `WOFCompressed` flag, and
  `WofCompressedData` stays readable through `OpenStream`.
- A damaged `$MFT` run list could make `MFTEntryCount` report far more
  records than the volume holds, or wrap to a small count and hide the table.
  The arithmetic is now checked, and the count is capped at volume bytes over
  record size. The run list is checked against the volume during `Open`; when
  it does not lie inside the volume, the volume still opens and the new
  `(*Volume).MFTDataRunsError` returns an error matching the new
  `ErrInvalidMFTRuns`. The cumulative run
  index that every MFT lookup uses saturates rather than wraps.
- A boot sector whose total sectors times bytes per sector overflows 64 bits
  is rejected with `ErrInvalidBootSector` instead of wrapping to a tiny
  volume size.

### Changed

- `Options.Strict` adds two checks, both failing with a `*StrictError` like
  every other strict check: `mft-runs`, where `OpenWithOptions` refuses a
  volume whose `$MFT` run list lies outside it, and `compression-unit`, where
  reading a compressed stream refuses any compression unit but 4, as the Linux
  driver does.
- The strict `directory-flag` check also refuses an index key that carries
  only the Win32 `0x10` bit when the record it names is a file. Default
  `ReadDir` lists such an entry as a directory, so strict mode used to let a
  file listed as a directory through.
- `ReadSupport` and `Streams` now report a compressed stream unreadable when
  `ReadAt` would refuse its compression unit, with that error as
  `BlockingError`. They used to call it readable.
- The `Streams` entries of an `NTFSReport` carry `support.wof_compressed`. Adding a
  field leaves `ReportSchemaVersion` at 1.

### Added

- `ParseWOFExternalInfo`, `WOFInfo`, `WOFAlgorithm` (with `String` and
  `ChunkSize`), and the constants `WOFCompressedDataStream`,
  `WOFCurrentVersion`, `WOFProviderWIM`, `WOFProviderFile`,
  `WOFFileProviderCurrentVersion`, `WOFXpress4K`, `WOFLZX`, `WOFXpress8K` and
  `WOFXpress16K`.
- `FileReadSupport.WOFCompressed`.
- `(*Volume).MFTDataRunsError`, `ErrInvalidMFTRuns` (wraps
  `ErrInvalidDataRun`), `ErrInvalidCompressionUnit` and `ErrWOFCompressed`.
- `StandardCompressionUnit` (4). `CompressionUnitSize` and
  `MaxCompressionBufferSize` keep their values (16 and 65536) and are now
  derived from it.

### Documented

- `(*Attribute).ReadSupport` reports only what the attribute can say for
  itself; `(*File).ReadSupport` and `Streams` also apply the compression-unit,
  strict-mode and WOF verdicts.
- The README's account of CI fuzzing now matches the workflows, and the
  minimum sector size is given as 256 bytes, which the boot-sector check
  accepts.

### Tests

- Compression-unit decoding over a full and a short final unit, out-of-range
  units, the strict check, and agreement between `ReadAt`, `ReadSupport` and
  `Streams`.
- Strict `directory-flag` on a file record whose key carries only `0x10`.
- WOF detection, the read error, listing, the readable `WofCompressedData`
  stream, damaged reparse data, and unaffected symlinks and plain files.
- `$MFT` run-list bounds: the capped and overflowing counts, walks over a
  forged run list, `MFTDataRunsError`, strict refusal, the saturating run
  index, and the wrapping volume size.
- Fuzz targets `FuzzMFTEntryCount` and `FuzzReadCompressedData`.

## v0.3.5

Follow-up fixes to v0.3.4.

### Fixed

- **NTFS-R1.** `Open` panicked with an integer divide by zero on some boot
  sectors: a 4096-byte sector with a sectors-per-cluster byte of 0xEC or 0xEB,
  or a 2048-byte sector with 0xEB. The cluster size was multiplied in 32 bits,
  so it wrapped to 0 at 2^32 before the volume size was divided by it. It is
  now computed in 64 bits and rejected with `ErrInvalidBootSector` when it is 0
  or above `MaxClusterSize`, before anything uses it. A sector size that is not
  a power of two from 256 to 4096 is rejected too.
- **NTFS-R2.** `TimeToFiletime` returned 0 instead of clamping to
  `math.MaxUint64` for a Unix time within 11644473600 seconds of
  `math.MaxInt64`, where adding the 1601 epoch offset overflowed.

### Changed

- **NTFS-R3.** `ReadDir` now decides whether an INDX block is live the way NTFS
  does: the B-tree must reach it from `$INDEX_ROOT` through sub-node VCNs, and
  `$BITMAP:$I30` must mark it in use. The entries of a block whose bit is set
  but which no node points at, as a merge can leave behind, now come back
  `Deleted`; they used to be listed as live, and only strict mode reported the
  block (`bitmap-unreachable`). Blocks are still scanned in physical order, so
  their names stay available for recovery. With no `$BITMAP`, reachability
  alone decides, so a directory whose root reaches no INDX block now lists that
  block's names as `Deleted` rather than live. When the walk cannot read part
  of the tree, a block it did not reach is judged by its bitmap bit alone, as
  before.
- **NTFS-R4.** The tolerant `ReadDir` takes either `0x10` or `0x10000000` in an
  index key as marking a directory, while strict mode's `directory-flag` check
  takes only `0x10000000` (`FileAttrDupFileNameIndexPresent`), which Windows and
  ntfs-3g write in a directory's `$FILE_NAME`. The difference is deliberate; it
  is now documented on both, and the strict error says `directory $FILE_NAME
  lacks 0x10000000`.

### Tests

- **NTFS-T1.** `WalkIndex` is now tested over a depth-2 tree (collation order,
  sub-nodes before their parent entry, depth and VCN of each entry), over a
  freed block that nothing reaches (skipped), and over a two-level `$R` view
  index in ULONGS order (raw 12-byte keys).
- Tests for R1 to R4, and the fuzz target `FuzzParseBootSector`.
- The fixtures behind `TestReadDirMergesNamesSplitAcrossRootAndAllocation`,
  `TestReadDirReportsPartialOnCorruptIndexRecord` and
  `TestRecursiveWalkSurvivesCorruptSubtree` had a leaf `$INDEX_ROOT` that never
  pointed at their INDX block; their roots now point at it.

## v0.3.4

This release readies libntfs to be the reader behind fsagen, which generates
NTFS images byte by byte and checks them by reading them back. libntfs stays a
parser: what it gains on the writing side are pure codecs over bytes (fixups,
runlists, FILETIME, reparse buffers, `$UpCase` collation), never builders of
records, attributes, indexes or volumes.

### Changed — breaking

- `FileName.FileAttributes` is now `uint32`, which is what `$FILE_NAME` stores
  at 0x38. Code assigning it to or from a `uint64` needs a conversion.
- `MaxClusterSize` is now 2 MiB, the largest cluster Windows formats.
- Entries of an INDX block that `$BITMAP:$I30` marks free now come back from
  `ReadDir` with `Deleted` set; they used to be listed as live.
- The unexported `parseDataRuns` and `parseFileNameAttribute` are now exported
  as `DecodeRunlist` and `ParseFileName`, and the constants
  `IndexRecordHeaderSize`, `ReparseHeaderSize` and `SymlinkFlagRelative` are
  exported under those names.

### Fixed

- FILETIME conversion covered only 1970 to 2262. `NTFSTimeToTime` returned the
  zero time for anything before the Unix epoch, and `TimeToNTFSTime` went
  through `UnixNano`, which returns 0 before 1970 and overflows after 2262. Both
  now cover the whole FILETIME range; 0 still means "not set".
- `$FILE_NAME` was read with a 64-bit `FileAttributes`, which folded the reparse
  tag (or packed EA size) at 0x3C into the attributes and never set
  `FileName.ReparseValue`. Both fields are now read as the 32-bit values they
  are.
- `ReadDir` ignored `$BITMAP:$I30` and listed every INDX block it found as live,
  including blocks the directory had released. Free blocks' names are now
  `Deleted`, and a free block that fails to parse no longer counts as skipped. A
  directory with no `$BITMAP` is read as before.
- Volumes with clusters larger than 64 KiB were refused. The boot sector encodes
  such a cluster as a negative power of two (0xF8 is 256 sectors), which the
  parser rejected as more than 128 sectors. Clusters up to 2 MiB now open, and
  index VCNs on them address 512-byte units as NTFS defines.
- `$ATTRIBUTE_LIST` resolution matched extension attributes by type and name
  only, so two `$FILE_NAME`s in one extension record both resolved to the first,
  and a resident extension attribute was dropped whenever the base record held
  one of the same type. A file with many hard links lost names. Attributes are
  now matched by attribute ID, and each resident extension attribute is kept.

### Added

- Codecs: `ApplyFixup` and `ProtectFixup` (update sequence arrays),
  `DecodeRunlist` and `EncodeRunlist` (mapping pairs, minimal signed widths as
  Windows writes them), `ParseFileName`, `FiletimeToTime` and `TimeToFiletime`.
- `$UpCase` and collation: the `UpCase` type with `Compare`, `ToUpper` and
  `Bytes`; `DefaultUpCase` (the table Windows 8+ and mkntfs write);
  `ParseUpCase`; `(*Volume).UpCase`; `CollateULong` and `CollateULongs`; and
  `ErrInvalidUpCase`.
- Reparse encoders: `EncodeSymlinkReparse` and `EncodeMountPointReparse`, which
  produce the buffers `ParseReparsePoint` decodes.
- `(*MFTEntry).FileNames` returns every `$FILE_NAME`, extension records
  included.
- `DirEntry` gained `MFTChangeTime`, `Namespace`, `ParentReference` and
  `FileName`.
- Index access: `(*File).ReadIndexRoot`, `ReadIndexBlock`, `IndexBitmap` and
  `WalkIndex`, over `$I30` and the view indexes alike, and the `IndexBlock`
  type. `IndexEntry` gained `Key` and `Data`.
- `Options.Strict`, `(*Volume).IsStrict`, `(*Volume).VerifyReparseIndex`,
  `ErrStrictViolation` and `StrictError`: opt-in checks that turn tolerated
  damage into errors naming the record, index and VCN. See the README's "Strict
  mode". The default stays tolerant.
- Constants: `RecordSize`, `IndexBlockSize`, `UpCaseSize`, `FirstUserEntry`,
  `SystemEntryCount`, `AttrTypeEnd`, `FileAttrViewIndex`, `MFTFlagIsExtend`,
  `MFTFlagViewIndex`, and the `$AttrDef` flags `AttrDefIndexable` to
  `AttrDefAlwaysLog`.
- Fuzz targets `FuzzRunlistRoundTrip`, `FuzzFixupRoundTrip` and
  `FuzzParseIndexNode`.

### Documented

- `ReadDir`'s times and sizes come from the directory index's copy of
  `$FILE_NAME`, not from the file's own record.
- `OpenPath` matches names with `strings.EqualFold`, not `$UpCase`.

## v0.3.3

### Changed — breaking for callers that set `Options.BaseOffset`

**Every disk offset the library reports is now image-absolute: it includes
`Options.BaseOffset`.** It used to be relative to the volume.

A volume opened at the start of its reader — `Open`, `OpenReadOnly`, or
`OpenWithOptions` with `BaseOffset` left at zero — is completely unaffected.
Every number it reports is the number it reported before. **If you have never
set `BaseOffset`, nothing in this section applies to you.**

For a volume opened with a non-zero `BaseOffset`, these now return a value
larger by exactly that base:

- `FileFragment.StartOffset` and `FileFragment.EndOffset`, from
  `(*File).Fragments` and `(*Volume).AttributeFragments`
- `NTFSReport.StartOffset`, `NTFSReport.EndOffset` and `NTFSMeta.Offset`
- `(*Volume).ClusterToOffset`
- `IOError.Offset`

and these now _expect_ an image-absolute offset rather than a volume-relative
one:

- `(*Volume).ReadAt` and `(*Volume).WriteAt`, which reject an offset below
  `BaseOffset` with `ErrInvalidOffset`
- `(*Volume).OffsetToCluster`

Stream-relative offsets are a separate axis and are unchanged: `(*File).ReadAt`,
`(*File).WriteAt`, `(*Volume).ReadDataRuns`, `FileFragment.FileOffset`, and the
`$LogFile` and `$UsnJrnl` walks.

**Why.** The old behaviour made `BaseOffset` a way to _find_ a volume; it is now
also a way to _describe_ where the volume's contents sit. An offset reported
relative to the volume cannot be intersected with a range expressed in
whole-disk coordinates, and nothing about the mismatch is visible at the point
of use — the intersection succeeds and is quietly wrong. This also aligns
libntfs with libext, libfat, libhfs, libxfat and libxfs, so a consumer joining
reports from several of them does not have to special-case this one.

**To migrate.** If you were adding the partition start to libntfs offsets
yourself, stop. If you need the volume-relative value, subtract the new
`(*Volume).BaseOffset`.

### Added

- `(*Volume).BaseOffset` returns where the volume begins inside the reader it
  was opened over, so the two coordinate spaces can be converted between.
- `Capabilities` and `(*Volume).Capabilities` report what NTFS can record, as
  distinct from what a particular volume happens to record. Every field's doc
  comment says which of the two it is.
- `(*Volume).HasChangeJournal` answers `Capabilities.ChangeJournal` with the
  error kept, so a deleted `$UsnJrnl` can be told apart from an `$Extend`
  directory too damaged to read.
- `NTFSReport` gained `SchemaVersion`, `LibraryVersion` and `Generated`
  (`schema_version`, `library_version`, `generated`), so a report stays readable
  by a tool built against a different version of this library.
- `Version` and `ReportSchemaVersion` constants. `ReportSchemaVersion` is 1, the
  first published schema, and also the schema in which the offsets above became
  image-absolute.

### Fixed

- `(*Volume).OffsetToCluster` no longer divides by zero on a volume with no
  geometry, and no longer wraps a below-base offset into a cluster number near
  2^64. Both now return zero.
- `OpenWithOptions` rejects a `BaseOffset` that is not a whole number of the
  volume's own sectors, which would otherwise place every sector-aligned read
  off a sector boundary in the image.

### Unchanged

The read-only guarantee introduced in v0.3.2 is untouched. `bindHandles` and the
handle wrappers were deliberately not modified, and `go test -run ReadOnly`
passes every subtest.
