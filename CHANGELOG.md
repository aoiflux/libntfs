# Changelog

All notable changes to libntfs are recorded here. Versions follow the git tags.

## v0.5.1

A forged image can no longer make the library hold large amounts of memory in
error values. No exported name changes, and an undamaged volume reads as before.

### Security

- **The error `AttributeListError` returns has a fixed upper bound.** It joined
  one error for every `$ATTRIBUTE_LIST` entry that could not be merged, and the
  record cache kept it while the volume was open. Records can share the clusters
  of one list, so a small forged image was enough: 200 records sharing a 256 KiB
  list held over 300 MB. Anyone who opens untrusted images with v0.4.0 or v0.5.0
  is affected; older versions were not checked. Wrong file data is not known to
  have been returned.
- **Security IDs lost from `$Secure` take less memory.** Each one kept its own
  description of the damage, 356 to 684 bytes for as few as 32 bytes of a forged
  `$SDS`. Only the first 256 are now described in full. Memory still grows with
  the number of lost IDs, more slowly.

### Changed

- `AttributeListError` joins the first 8 failures and the first of each kind not
  among them, 17 at most, then says how many more there were. `errors.Is` and
  `errors.As` find every kind they found before, including
  `ErrForeignExtensionRecord` and `*IOError`, wherever it was in the list. A
  caller that unwraps the error to list every failure no longer sees them all.
- An `$ATTRIBUTE_LIST` longer than 256 KiB, the most NTFS allows, is refused
  without being read, with an error matching `ErrInvalidAttribute`. The limit
  was 64 MiB.
- Every lost security ID still has its own `*SecurityDescriptorError` with its
  offset and reason. Past the first 256, `Err` says that the details were left
  out; it still matches `ErrInvalidSecurityDescriptor` and holds the
  `*StreamError` of a stretch that would not read.

## v0.5.0

A file compacted by the Windows Overlay Filter (CompactOS, `compact /exe`) now
reads as its content instead of being refused, and `Volume.Open` opens every
live file `WalkFiles` delivers, including the ones nothing names.

### Changed

- **`Read`, `ReadAt` and `ReadAll` return the content of a WOF-compacted file**,
  in all four formats, where they failed with `ErrWOFCompressed`. `ReadSupport`,
  `Streams` and reports give `Readable` true for its unnamed stream and keep
  `WOFCompressed` true, so a report of a volume with such files changes. A
  caller that took `ErrWOFCompressed` for "a WOF file" should test
  `WOFCompressed`. `ErrWOFCompressed` now means the content cannot be had: it is
  in a WIM archive, the reparse point names an unknown version or format, or one
  of the file's two streams is missing.
- `Fragments` still maps a WOF file's unnamed stream, which is a hole. **A caller
  that checks where a file's content lies must check the fragments of
  `OpenStream("WofCompressedData")` for one.**
- `Volume.Open` opens a live record with no usable `$FILE_NAME`, where it
  failed. Windows keeps records 12 to 15 in use with none. `Name` is the record
  number in decimal, as in the record's `WalkFiles` path, and `GetFileName` still
  returns its error. A `$FILE_NAME` with an empty name counts as none; `Name`
  was empty for it.
- Under `Options.Strict`, `Volume.Open` refuses a record whose only
  `$FILE_NAME`s do not parse with a `*StrictError` (check `file-name`).
- An extension record with no usable name is still refused, now with
  `ErrExtensionRecord`. One with a name opens as before.
- A WOF file whose record has lost its unnamed stream fails with an error
  matching both `ErrDataStreamLost` and `ErrWOFCompressed`.

### Added

- `ErrInvalidWOFStream`, which wraps `ErrWOFCompressed`: the compressed stream is
  damaged. A read returns the bytes before the bad chunk with it, never zeros or
  a short file. A disk error keeps its own type.
- `ErrExtensionRecord`.

### Fixed

- `LinuxExtendedAttributes` returned nothing, and no error, for POSIX extended
  attributes WSL2 set on a Windows drive. WSL2 stores each as an NTFS attribute
  of its own (`LX.USER.ORIGIN`), and only `LXXATTR` was read. Names come back in
  lower case, since NTFS keeps them in capitals. A damaged attribute no longer
  hides the ones after it.

### Documented

- The `LXXATTR` layout is inferred, and has not been checked against a file WSL
  wrote. The documentation said it matched.
- `WriteAt` still refuses a WOF-compacted file, with `ErrWriteUnsupported`.

### Tests

- LZX was checked against the SHA-1 Windows recorded for 11,968 files in two
  `Winre.wim` archives, and against 168 WOF files Windows wrote; XPRESS against
  ntdll's own codec, in both directions, and on WOF files Windows wrote.
- A file Windows compacted in each of the four formats, and one of 4,311,744,517
  bytes with 8-byte chunk offsets, match the SHA-256 each had before. The exact
  4 GiB point where offsets widen is checked on synthetic volumes only.
- Fuzz targets for both decoders, the offset table and whole WOF files.
- `TestCorpusOpensEveryLiveRecord`, `TestCorpusReadsWOFFiles` and
  `TestCorpusWOFHashes` check a real volume. `make_corpus.ps1` writes a file in
  each WOF format, and takes `-RawPath` for its temporary copy of the volume.

## v0.4.0

MFT walks can now promise not to lose part of a volume without saying so, and a
`$MFT` that continues in extension records is read whole. The change journal,
`$Secure` and `$LogFile` walks make the same promise, and no walk, listing,
read or lookup now returns nil, a short value or "not found" after losing part
of what it read. A file no longer takes on attributes from an extension record another
file now owns, and a live file whose `$STANDARD_INFORMATION` is lost is
reported rather than delivered as if it had no timestamps. Nothing is read from
outside the volume any more, a file whose runs end early no longer reads as a
shorter file, and a fragment map that does not place the whole stream says so.
Nothing is written outside the volume either, and a refused in-place write
writes nothing. Bytes past a stream's valid data length read as zeros, as
Windows reads them, and a deduplicated, HSM or placeholder file whose content is
not all in its stream is refused, as a WOF-compacted file already was. A file
whose record has lost its unnamed `$DATA` no longer reads as empty, or as one of
its alternate streams. The `$LogFile` walk delivers each record of a healthy
log once, where it delivered hundreds twice and missed some, and the log's open
attribute table is built from its newest checkpoint, with no name passing from
an older one to the attribute that reused its slot.

A walk given `WalkConfig.StopOnReadError` either delivers every live MFT record
whole, live meaning the `$MFT`'s own `$BITMAP` marks it in use, or returns an
`*MFTError` naming the first record it could not deliver, after delivering
those before it. It never returns nil having stepped over a live record.
Without it, `WalkConfig.OnSkip` is called once for each live record not
delivered whole, in entry order. It receives the path when the walk knows one,
the record number, a `SkipReason` (`read-error`, `unaddressable`,
`corrupt-record`, `torn-record` or `partial-record`) and the error. Only
`partial-record`, a record that parsed with part of it lost (an
`$ATTRIBUTE_LIST` not resolved in full, a file without a usable
`$STANDARD_INFORMATION` or without its unnamed `$DATA`, or in a report a file
whose `$DATA` fragment map is incomplete), delivers the record afterwards,
holding what could be read. Free
records are not skips. With neither option set, walks behave exactly as in
v0.3.6.

`USNWalkConfig` and `SecurityWalkConfig` give the same two options to the change
journal and `$Secure`. A USN walk given `StopOnReadError` either accounts for
every byte of `$J` as a delivered record or zero padding, or returns a
`*StreamError` naming the first stretch that is neither. `OnSkip` receives each
such stretch's offset, length, reason and error. A `$Secure` walk judges `$SDS`
against `$SII`, the index of every security ID in use. With `StopOnReadError` it
delivers every ID `$SII` lists or returns the `*SecurityDescriptorError` of the
first it cannot, and `OnSkip` receives each such ID. Without a usable `$SII`,
either option fails the walk with `ErrInvalidSecurityIndex` before anything is
delivered.

`LogWalkConfig` gives the same two options to `$LogFile`. A log walk given
`StopOnReadError` either delivers every record the log holds whole, or returns a
`*StreamError` naming the first stretch of the log that held, or may have held,
a record it cannot deliver, after delivering those before it. `OnSkip` receives
each such stretch's offset, length, reason and error. A circular log always
holds bytes that are not records, and the walk tells them from lost records by
the layout the log file service writes, checked on nine logs Windows wrote: the
stale bytes after a page's last record, the end of a record a newer pass over
the ring overwrote, and pages never written are not stretches. Without a usable
restart area, either option fails the walk with `ErrInvalidLogRestartArea`
before anything is delivered. All nine logs were shut down cleanly; a log from a
running machine is walked by the same rules, and the `LogWalkConfig`
documentation lists the damage that reads exactly as a healthy log does. Every
walk, with or without options, now fails rather than returning nil when a read
fails or a run list ends before its stream does.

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
- **NTFS-W7.** `(*Volume).EachUSNRecord` stopped at the first chunk of `$J`
  that would not read, or where a run list shorter than the journal ended, and
  returned nil, so the journal seemed simply to end there. It now returns a
  `*StreamError` naming the stretch, after delivering every record before it.
  A chunk that fails is read again a cluster at a time, so the records in the
  clusters that do read are delivered first.
- **NTFS-W8.** `(*Volume).EachLogRecord` did the same with `$LogFile`, and now
  returns a `*StreamError` naming the page where the log stopped.
- **NTFS-W9.** `EachSecurityDescriptor` read `$SDS` in one piece. One cluster
  that would not read failed the whole walk before anything was delivered, even
  though every `$SDS` entry has a mirror copy. A run list shorter than `$SDS`, or
  an unreadable mirror half, passed with nil, and a descriptor the scan of
  `$SDS` stepped over was missed. `$SDS` is now read in chunks. A descriptor
  whose first copy is lost is taken from its mirror, and every ID `$SII` lists
  is read from where `$SII` places it. Once every descriptor it could read has
  been delivered, the walk returns a `*StreamError` for each stretch of `$SDS`
  it could not read.
- **NTFS-W10.** `SecurityDescriptorByID`, and so `File.SecurityDescriptor`,
  returned `ErrSecurityDescriptorNotFound` for an ID whose descriptor was
  damaged, so damage read as absence. An ID `$SII` lists whose descriptor
  neither copy yields now returns a `*SecurityDescriptorError` naming the ID,
  the reason and the `$SDS` offset. When `$SII` itself is unusable, "not found"
  is given only if all of `$SDS` could be read.
- **NTFS-W11.** The opt-in `SetMFTParentFallback` scan passed over MFT records
  it could not read, so `ReadDir` could miss a child that only such a record
  named, and still return nil. A lost in-use record, judged by the `$MFT`
  `$BITMAP`, now makes every listing that uses the fallback return a
  `*PartialDirError`. So does an unusable bitmap, since the scan then cannot
  tell lost records from free ones.
- **NTFS-W12.** `ReadDir` fills in the size of an entry the index lists as 0
  from the file's own record. When that record could not be read, the 0 was
  returned as the size, with no error. The entry is still listed at 0, but
  `ReadDir` now returns a `*PartialDirError` saying so, unless the record is
  free, judged as for W11.
- **NTFS-W13.** A data run pointing past the end of the image read as the end
  of the file: `ReadAll` returned the bytes before it and nil, and `ReadAt`
  returned `io.EOF`. Both now return an `*IOError` matching
  `io.ErrUnexpectedEOF`, from where the image ran out.
- **NTFS-W14.** An attribute value read through its runs came back short, with
  no error, when a later run would not read or the runs ended before the size
  the attribute declares. `IndexBitmap` returned 4096 bytes of the 8192 it
  declares, so every index block past the cut read as free. The value is now
  read whole or not at all. That covers `IndexBitmap`, `ExtendedAttributes`,
  `EAInformation`, `ReparsePoint`, the `$UpCase` table and the `$MFT`
  `$BITMAP`. A short run list returns an error matching
  `ErrStreamUnaddressable`, and a failed read returns its `*IOError`.
- **NTFS-W15.** An `$ATTRIBUTE_LIST` was merged with whatever the extension
  records it names held, and nothing checked that each record names the file
  back. Once another file took over a deleted file's extension record, the
  deleted file was listed with the newcomer's names, streams and extents. A
  damaged list could do the same to a live file, or to the `$MFT`'s own runs.
  An extension record is now merged only when its header names the file, and,
  while the file is in use, carries its sequence number. Any other is left out
  and reported in `AttributeListError`, matching the new
  `ErrForeignExtensionRecord`; for the `$MFT`, in `MFTDataRunsError`. **On a
  healthy volume, a deleted file whose extension records were reused now shows
  fewer names, streams or extents than in v0.3.6, and a non-nil
  `AttributeListError`.** What it showed before belonged to another file.
- **NTFS-W16.** A live file whose `$STANDARD_INFORMATION` was missing,
  non-resident or too short to parse was delivered by every walk as whole, and
  read as a file with no timestamps or file attributes, so a comparison saw its
  times change to zero. Given `StopOnReadError` or `OnSkip`, `WalkMFT`,
  `WalkFiles` and `ReportWithConfig` now refuse it, or report it as
  `partial-record` with an error matching the new
  `ErrInvalidStandardInformation` and then deliver it. A file here is a record
  its own header marks in use that is not an extension record. Separately,
  `GetStandardInformation` returned `ErrAttributeNotFound` for a non-resident
  `$STANDARD_INFORMATION`, and `File.SecurityDescriptor` returned
  `ErrSecurityDescriptorNotFound` for any damaged one. Both now return an error
  matching `ErrInvalidStandardInformation`.
- **NTFS-W17.** `File.Fragments` and `AttributeFragments` returned nil for a
  map that did not place the whole stream: runs that end before the declared
  size, a run past the volume's last cluster (even one before cluster 0, mapped
  to a negative image offset), a run whose length overflows the stream's
  offsets (mapped to wrapped offsets), and a declared size past what a stream
  can hold (an empty map). They now return the fragments the run list gives
  together with an error matching the new `ErrIncompleteFragments`, which also
  names the cause, and the overflowing run ends the map. A report given
  `StopOnReadError` or `OnSkip` refuses such a file, or reports it as
  `partial-record` and delivers it; a default report lists the same fragments
  as before, apart from the overflow case.
- **NTFS-W18.** A read of a file whose runs end before its declared size read
  as the end of the file, so `ReadAll` returned a shorter file and nil.
  Compressed files did the same. `File.ReadAt` now fails there with an error
  matching `ErrStreamUnaddressable`, after the bytes the runs do hold. A
  non-resident `$SECURITY_DESCRIPTOR` cut short the same way was parsed with a
  zeroed tail; it is now read whole or not at all. A file declaring more bytes
  than a stream can hold read as empty; it now fails with `ErrInvalidAttribute`.
- **NTFS-W19.** Reads went past the volume's last cluster into whatever follows
  it on the disk, the next partition on a partitioned one, and returned those
  bytes as the file's. `ReadDataRuns` now reads the part of a run inside the
  volume and then fails with an error matching `ErrInvalidCluster`; a run
  starting before cluster 0 fails the same way, and one whose length overflows
  fails with `ErrInvalidDataRun`. `ReadClusters` checked only the first
  cluster, and a count large enough overflowed its buffer size; it now refuses
  any range not wholly inside the volume. An MFT record a `$MFT` run places
  past the volume is now unaddressable (`ErrMFTEntryUnaddressable`), so a
  guaranteed walk reports it as `unaddressable` rather than parsing foreign
  bytes. The change journal and `$Secure` walks report a stretch on such a run
  as `unaddressable`, matching `ErrInvalidCluster`, and carry on past it.
- **NTFS-W20.** In-place writes followed a run list with nothing to bound them:
  `WriteDataRuns`, which `File.WriteAt` uses, wrote a run past the volume's
  last cluster into whatever follows it on the disk, and a run length that
  overflowed wrapped the offsets. A write refused part way, by a sparse run, a
  negative cluster or runs that end early, had already written its first runs,
  and runs that end early returned `io.EOF`. `WriteDataRuns` now checks every
  run the write covers before it writes anything. It refuses a run that leaves
  the volume with `ErrInvalidCluster`, an overflow or a negative cluster with
  `ErrInvalidDataRun`, runs that end early with `ErrStreamUnaddressable`, and a
  sparse run with `ErrWriteUnsupported`, which now also matches
  `ErrSparseData`.
- **NTFS-W21.** Bytes past a non-resident stream's valid data length
  (`InitializedSize`) were read from the disk. Those clusters were allocated
  but never written, so they hold whatever was there before, possibly another
  file's data; Windows reads them as zeros. `File.ReadAt`, compressed or not,
  and the reader behind every non-resident attribute value now return zeros
  there without reading the disk, though the runs must still reach those bytes.
  `File.WriteAt` refuses a write that ends past the valid data length with
  `ErrWriteUnsupported`: its bytes would never read back, and raising the
  length is a metadata update it does not make. **This changes what a healthy
  volume returns** for a file whose valid data length is below its size, as a
  preallocated file's (a virtual disk, a database, a download in progress)
  often is: such a file now reads as Windows reads it.
- **NTFS-W22.** Only a WOF-compacted file was refused. Every other file whose
  unnamed `$DATA` does not hold its content read that stream as the content,
  all zeros or part zeros, with no error. Its unnamed stream is now refused for
  a deduplicated, HSM, HSM2 or Single Instance Storage file and a container
  layer's (WCI) placeholder, all of which keep the content in another store or
  layer. It is also refused for a cloud files placeholder, under any provider's
  tag, and a ProjFS, Azure File Sync or Windows 8.1 OneDrive placeholder, when
  its stream has a hole where content not yet fetched belongs. Finally it is
  refused for any file with a reparse point that Windows marks offline or recall
  on data access, and any file marked recall on data access. A read then fails
  with the new `ErrContentElsewhere`; `ReadSupport`, `Streams` and reports give
  `Readable` false and `ContentElsewhere` true; and `File.WriteAt` refuses it
  with `ErrWriteUnsupported`. A placeholder whose content is all present still
  reads, and named streams are untouched.
- **NTFS-W23.** A file whose `$REPARSE_POINT` could not be read was taken for an
  ordinary file, though the reparse point it lost might have been WOF, dedup or
  a placeholder. Its unnamed stream is now refused with the read's error, as is
  one whose reparse point is too short to parse (`ErrInvalidReparsePoint`).
- **NTFS-W24.** A file whose record holds no unnamed `$DATA` read as an empty
  file even when its `$FILE_NAME` gave it a size: `ReadAll` returned nothing
  and nil, `Fragments` no fragments and `Streams` no unnamed stream. A file
  that kept an alternate stream, such as the `Zone.Identifier` a download
  carries, read that stream as its content, and `WriteAt` wrote into it. A file
  whose unnamed `$DATA` sat in an extension record that could not be read did
  the same. Windows gives every file an unnamed stream, so when a `$FILE_NAME`
  gives it a size, or the `$ATTRIBUTE_LIST` was not resolved in full, the
  stream is now taken as lost. Reads and writes fail with the new
  `ErrDataStreamLost`, `ReadSupport` says the file is unreadable, `Fragments`
  returns the error with `ErrIncompleteFragments`, and `Streams` and reports
  list the unnamed stream as unreadable, at the size the `$FILE_NAME` gives.
  `ReadDir` reports the entry's size as unresolved with a `*PartialDirError`,
  and `WalkMFT`, `WalkFiles` and `ReportWithConfig` given `StopOnReadError` or
  `OnSkip` refuse such a live file or report it as `partial-record`. A file
  refused under W22 or W23 whose record has no unnamed stream, such as a
  placeholder with none, is treated the same way: it no longer reads as empty
  or as an alternate stream. A placeholder is also now judged by its unnamed
  stream, not by the first `$DATA` its record holds. A record with no unnamed
  stream and nothing saying it had one, such as `$Secure`'s, reads as before.
- **NTFS-W25.** `LogAttributeTable` gathered the names from every checkpoint in
  the log into one map keyed by table slot. An attribute that reused a slot in
  a later checkpoint therefore took the name an earlier one had there: on a
  Windows 10 volume, `$MFT`'s unnamed `$BITMAP` resolved as `$BITMAP:$SII`. A
  checkpoint dumps the open attribute table and then the names of its
  attributes, so each names dump now names only its own table dump (W28 says
  how it is found), and a name stays with the attribute it was dumped for. An
  attribute still open in a checkpoint whose names dump the log does not hold
  keeps its earlier name; any other entry from that checkpoint has none. The
  fault predates v0.4.0; only a log Windows wrote showed it.
- **NTFS-W26.** The `$LogFile` walk read every record page for whatever parsed
  as a record, which a circular log defeats. On nine logs Windows wrote it
  delivered hundreds of records twice per log, from the copies of recent pages
  the log keeps ahead of its ring, and delivered bytes that were never a
  record: stale bytes past a page's last record, and records assembled from a
  page that did not continue them. It missed the record that wraps from the
  ring's last page to its first, and the record after a page whose last record
  left too little room for another, since it carried the page's stale tail
  into the next. It also took an LSN's round from the wrong bits. The walk now
  follows the layout the log file service writes: the restart area places the
  ring, a record's LSN gives its offset and round, page headers say where
  records end, and the restart area's current LSN names the newest record. Each
  record is delivered once, the ring's in file order and then those only the
  copies hold, oldest first. A log with no readable restart area is still read
  page by page.
- **NTFS-W28.** `LogAttributeTable` applied the open attribute table dumps in
  the order the walk delivered them, and gave each names dump to the table dump
  read just before it. Where the ring had wrapped, an older checkpoint then won
  over a newer one, as it did on eight of the nine logs, and a names dump whose
  own table dump the log had lost named the one before it. Dumps are now
  applied in LSN order, and each names dump names the table dump its
  `ClientPreviousLSN` links it to, as all 452 names dumps in the nine logs do.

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
- **Calls that returned nil, a short value or "not found" on a damaged volume
  now return an error (W7 to W14, W16 to W19, W24).** On a healthy volume
  nothing changes. A caller that treated those results as complete will now
  see:
  - an error from `(*Volume).EachUSNRecord`, `EachLogRecord` and
    `EachSecurityDescriptor` once their records have been delivered;
  - a `*SecurityDescriptorError` that does not match
    `ErrSecurityDescriptorNotFound`, from `SecurityDescriptorByID` and
    `File.SecurityDescriptor`;
  - an error matching `ErrInvalidStandardInformation`, not
    `ErrAttributeNotFound` or `ErrSecurityDescriptorNotFound`, from
    `GetStandardInformation` and `File.SecurityDescriptor` for a damaged
    `$STANDARD_INFORMATION`;
  - a `*PartialDirError` whose `Skipped` is 0 from `ReadDir`;
  - an `*IOError` matching `io.ErrUnexpectedEOF`, not `io.EOF`, from
    `ReadAt` and `ReadAll`;
  - an error, not a short value, from the attribute reads listed under W14;
  - an error matching `ErrStreamUnaddressable`, not `io.EOF`, from `ReadAt`
    and `ReadAll` on a file whose runs end before its size, compressed or not;
  - an error matching `ErrInvalidCluster` from `ReadAt`, `ReadAll`,
    `ReadDataRuns` and `ReadClusters` where a run or range leaves the volume,
    and `ErrMFTEntryUnaddressable` from `GetMFTEntry` for a record placed
    there;
  - an error matching `ErrIncompleteFragments`, alongside the fragments, from
    `Fragments` and `AttributeFragments`;
  - an error matching `ErrDataStreamLost` from `ReadAt`, `ReadAll`, `WriteAt`
    and `Fragments` on a file whose record has lost its unnamed `$DATA`, which
    `HasData` now reports false even when the file keeps an alternate stream.
- `Volume.ReadAt` and `Volume.WriteAt` still read and write the raw volume at
  any offset; they are the only calls not bounded by the volume's cluster
  count.
- **Two more changes reach healthy volumes, besides W1.** A file whose valid
  data length is below its size now reads as zeros past it (W21). The unnamed
  stream of a deduplicated, HSM, Single Instance Storage or container-layer
  file, or of a placeholder whose content is not all present, now fails to read
  with `ErrContentElsewhere`, where it read as zeros (W22). A report lists that
  stream as unreadable, with `content_elsewhere` true in its JSON; the field is
  left out when false, so a report of a volume with no such file is unchanged.
- `WriteDataRuns` writes nothing when it refuses a write; it used to write the
  runs before the one it refused. Runs that end before the write does now give
  `ErrStreamUnaddressable` rather than `io.EOF` (W20). `File.WriteAt` also
  refuses a write past the valid data length (W21), and a write to a stream
  that is not the file's content (W22, W23).
- A file whose `$REPARSE_POINT` cannot be read or parsed now fails to read its
  unnamed stream with that error (W23).
- `File.ReadAt` and `ReadAll` now refuse a file whose content is not to be had
  (W22 to W24) at any offset. A read at or past its size used to return
  `io.EOF`, and `ReadAll` of one whose size was 0 returned nothing.
- `SkipPartialRecord` now also covers a live file without a usable
  `$STANDARD_INFORMATION` (W16), or without its unnamed `$DATA` (W24). Its
  `err` then matches `ErrInvalidStandardInformation` or `ErrDataStreamLost`
  rather than `ErrIncompleteAttributeList`, or several when several parts are
  lost, so a caller that read every partial record as an incomplete merge
  should check which. The parent-link fallback and `VerifyReparseIndex` read
  only names and reparse points, and are not affected.
- `EachSecurityDescriptor` now delivers the descriptors it could read before
  it reports what it could not; before, any read failure in `$SDS` delivered
  nothing.
- `SkipReason` now also names what the change journal, `$Secure` and
  `$LogFile` walks pass over, and gains `SkipTruncatedRecord`. A caller that
  maps reasons should treat one it does not know as damage, as before.
- **The `$LogFile` walk's output changes on healthy logs (W26).**
  `EachLogRecord`, `EachLogRecordContext` and their `Volume` forms deliver each
  record once, where they delivered hundreds twice, and now include the record
  that wraps from the ring's last page to its first. Records come in ring
  order, then those only the copies of recent pages hold, oldest first; sort by
  `LSN` for a timeline, as before. A caller that counted records will see
  fewer, and `GroupLogTransactions` over them sees each operation once. On a
  damaged log, a record whose length runs over the next record is passed over,
  and the record it ran over is delivered.
- `LogAttributeTable` can resolve an attribute differently on a log whose ring
  has wrapped, since the newest checkpoint now wins (W28).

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
- `USNWalkConfig`, with `EachUSNRecordWithConfig` for a buffer and
  `(*Volume).EachUSNRecordWithConfig` for a volume. `OnSkip` receives each
  lost stretch's offset and length in `$J`.
- `SecurityWalkConfig` and `(*Volume).EachSecurityDescriptorWithConfig`, whose
  `OnSkip` receives each lost security ID.
- `StreamError`, a lost stretch of a stream with its offset, length and
  reason; `ErrStreamUnaddressable`, which wraps `ErrInvalidDataRun`;
  `SecurityDescriptorError`; `ErrInvalidSecurityIndex`; and the reason
  `SkipTruncatedRecord` (`truncated-record`), for a record the end of the
  journal cuts off.
- `ErrForeignExtensionRecord` (W15), and `ErrInvalidStandardInformation` (W16),
  which wraps `ErrInvalidAttribute`.
- `ErrIncompleteFragments` (W17), which wraps `ErrInvalidDataRun`.
- `ErrContentElsewhere` and `FileReadSupport.ContentElsewhere` (W22), the file
  attribute `FileAttrRecallOnDataAccess`, and the reparse tags
  `ReparsePointHSM2`, `ReparsePointWCI1`, `ReparsePointProjFS`,
  `ReparsePointStorageSync` and `ReparsePointOneDrive`, which `TagName` now
  names.
- `ErrDataStreamLost` (W24).
- **NTFS-W27.** `LogWalkConfig`, with `EachLogRecordWithConfig` for a buffer
  and `(*Volume).EachLogRecordWithConfig` for a volume, whose `OnSkip`
  receives each lost stretch's offset and length in `$LogFile`; and
  `ErrInvalidLogRestartArea`, which wraps `ErrInvalidLogRecord`.

### Documented

- The README's new section "Walks that account for every record" covers the
  contract, the reasons and which of them deliver the record, the bitmap rule
  and its limit, and the three-way lookup by record number. It ends with a
  table of what every other walk promises.
- The README's change journal and access control sections give each walk's
  reasons and what `err` matches. The transaction log section says how its
  walk tells a lost record from the bytes every circular log holds that are not
  records, and what damage no walk can see; the error handling section covers
  reads that come back short.
- The layout rules the `$LogFile` walk follows are set out at the top of
  `logring.go`, each with what proved it.
- The README says what a record delivered whole holds, how a report flags an
  incomplete fragment map, and that the volume `Name` is still filled best
  effort, empty when `$Volume` cannot be read.
- The README's fragmentation section gives the `ErrIncompleteFragments`
  contract, and the error handling section covers reads that the volume's
  bounds or a short run list stop. `ErrInvalidCluster`'s doc now says what it
  covers.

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
- The change journal: every stretch reason from a buffer and from a volume (an
  unreadable cluster and a short run list), a healthy journal that reports
  nothing, and a journal split into two pieces at every byte that still reads
  whole (`TestUSNWalkSplitsAnywhere`, which replaces
  `TestWalkUSNRecordsCarriesAcrossChunkBoundary` along with the internal
  function it called).
- The transaction log: an unreadable page and a short run list now fail, and a
  readable log delivers all its records.
- Logs laid out as the log file service writes them: a record across pages, the
  record that wraps from the ring's last page to its first, a short page tail,
  sessions that cross rounds, and records only a copy holds, each delivered once
  (W26). Every stretch reason from a buffer and from a volume, among them the
  newest session's lost page, an older round where the newest wrote, a record
  whose length runs over the next and one no longer where its LSN says; each
  refused by `StopOnReadError`, an `OnSkip` error that stops the walk, a default
  walk that passes over damage, healthy logs that report nothing, an unusable
  restart area refused, and concurrent walks with separate callbacks (W27).
- `LogAttributeTable` on a ring that has wrapped, which takes the newest
  checkpoint, and a names dump whose own table dump the log lost (W28).
- Fuzz target `FuzzEachLogRecordStrict`. The default walk delivers no record
  twice and `OnSkip` never changes what it delivers. Every stretch lies inside
  the log, past its restart pages. With no stretch, the strict walk delivers
  every record the undamaged log held; otherwise it stops at the first stretch
  having delivered exactly what came before. Four inputs it failed on are kept
  as seeds.
- `buildLogRecord` no longer invents the previous and undo-next LSNs a record
  names, since the walk now checks that a record named there lay where its LSN
  says; the log tests build their logs with a restart area and each record at
  the offset its LSN gives.
- `TestCorpusLogWalkIsWhole`: on a real volume the default, `StopOnReadError`
  and `OnSkip` log walks deliver the same records, each once, and report
  nothing.
- `$Secure`: an unreadable first copy read from its mirror, an unreadable
  mirror and a short run list that fail, a descriptor the scan steps over found
  through `$SII`, damaged told from absent, every reason, `$SII` as the
  authority, an unusable `$SII` (missing, key and header disagreeing, an ID
  listed twice), and concurrent walks with separate callbacks.
- `ReadDir`: lost records in the parent-link fallback and in the zero-size
  check, a free record that stays silent in both, and a missing `$MFT`
  `$BITMAP`, which the fallback reports and the size check takes as a blank
  record never written.
- Reads past the end of the image, and an `IndexBitmap` whose second run will
  not read or whose runs end early.
- Extension records that name another file, none, or the file under another
  sequence number, for a live file and for the `$MFT` (`mft-coverage`); for a
  deleted file, records taken over as a base and by another file, and one not
  reused, which still merges though the file's sequence number has moved on.
  `TestCorpusAttributeListResolves` checks a Windows-written file with 24 hard
  links, which `make_corpus.ps1` now creates, and needs the corpus regenerated.
- A live file's `$STANDARD_INFORMATION` cut short, non-resident and missing,
  through every walk; one that has also lost an extension record, reported
  once; an extension record and a record free by its header, which have none
  to lose; the parent-link fallback and `VerifyReparseIndex`, which a lost one
  does not fail; and `GetStandardInformation` and `File.SecurityDescriptor`
  telling damage from absence. `FuzzWalkMFTStrict` adds a seed with one cut
  short and holds the walk to the new rule.
- Fuzz targets `FuzzEachUSNRecordAccounts` and `FuzzSecurityWalkAccounts`.
  `OnSkip` never changes what is delivered. Stretches of `$J` are never empty,
  never overlap and come in order, and every ID `$SII` lists is delivered or
  skipped exactly once. `StopOnReadError` returns nil exactly when `OnSkip`
  would not be called. The default `$Secure` walk fails exactly when part of
  `$SDS` would not read, and `SecurityDescriptorByID` agrees with the walk.
- Runs that end before the stream, read plain and compressed, and a
  non-resident `$SECURITY_DESCRIPTOR` cut short (W18). Runs that start past the
  volume, cross its end, start before cluster 0 or overflow, through
  `ReadDataRuns`, `ReadAt`, `ReadClusters`, a `$MFT` record past the volume and
  a `$J` run past it (W19). Every incomplete fragment map, and reports with and
  without the options, including a file that has also lost its
  `$STANDARD_INFORMATION` (W17).
- Fuzz target `FuzzRunListStaysInTheVolume`: a fragment map returned with no
  error tiles the stream exactly and stays inside the volume, a read that
  returns no error is never short, and no read reaches past the volume. It also
  fuzzes the valid data length, past which every byte read must be zero, and
  writes, which never reach past the volume and write nothing when refused.
- Writes through runs that cross the volume's end, lie past it, start before
  cluster 0, overflow, end early or turn sparse, directly and through
  `File.WriteAt` on an image, each leaving the disk byte for byte as it was, and
  a healthy write across two runs (W20). Reads past the valid data length,
  plain, compressed and as an attribute value, a short run list past it, and
  writes across it and below it (W21). Each kind of file whose content is
  elsewhere, through reads, `ReadSupport`, `Streams` and writes; placeholders
  whose content is all present, a file offline with no reparse point, and a
  symbolic link, which still read; a named stream on a deduplicated file (W22);
  and reparse points that are unreadable, have no runs, or are too short to
  parse (W23).
- A file with no `$DATA` whose `$FILE_NAME` gives a size, one with only an
  alternate stream, and one whose unnamed `$DATA` was in a torn extension
  record, through reads, `ReadSupport`, `Streams`, `Fragments`, `Size`, writes,
  reports, `ReadDir` sizes and every walk; placeholders with no unnamed stream;
  and files with no `$DATA` and nothing saying they had one, which still read
  as empty, or as their first named stream in record order (W24).
  `FuzzWalkMFTStrict` adds seeds for a lost stream and holds the walk to the
  new rule.
- `buildTestMFTRecord` now gives its `$FILE_NAME` sizes of 0, as Windows writes
  for a new file, rather than 4096: with no `$DATA` beside them, 4096 is the
  damage W24 reports.
- The past-the-image tests now cut the image inside the volume, since a run
  past the volume is now refused before the image is read.
- `TestCorpusReportMatchesWalk` matches files by record rather than by name. A
  report lists a hard-linked file once, under one of its names, so the corpus's
  new hard links failed it; and a name found anywhere in the report could hide
  a file missing from it.
- Checkpoints that reuse a slot for another attribute or leave it unnamed, a
  names dump after a table dump the log clipped, and a checkpoint whose names
  dump the log lacks (W25). `TestCorpusResolvesTargetAttribute` accepts
  `$ATTRIBUTE_LIST`, which a Windows 10 system volume holds open.
- The corpus tests passed on six NTFS volumes Windows wrote: the system and
  recovery volumes of Windows 10 20H2 and Windows Server 2016, and two Windows
  10 data volumes. The strict walk skipped none of the 93,604 and 106,265
  records on the two system volumes, and the `$LogFile` walks reported nothing
  on any of the six, delivering 413,338 and 407,228 log records on the system
  volumes, each once.
- `TestCorpusMatchesFsagenSums` checks a volume fsagen wrote against the
  `SHA256SUMS` it keeps beside it: every file and stream listed reads back by
  its path with that SHA-256, every live file a strict `WalkFiles` delivers is
  listed, and the symlinks and junctions number what fsagen made. It runs when
  `LIBNTFS_TEST_IMAGE` names an fsagen image with its run records in
  `<image>.fsagen`, and first checks their digests, so records from another run
  fail rather than compare. `TestCompareFsagenSums` proves each difference it
  reports on a volume built in memory.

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
