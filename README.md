<div align="center">

<img src="assets/logo.svg" alt="libntfs" width="520">

<h1>libntfs</h1>

**Thread-safe NTFS parsing in pure Go, for forensics, tooling and systems work.**

[![Go Reference](https://pkg.go.dev/badge/github.com/aoiflux/libntfs.svg)](https://pkg.go.dev/github.com/aoiflux/libntfs)
[![CI](https://github.com/aoiflux/libntfs/actions/workflows/ci.yml/badge.svg)](https://github.com/aoiflux/libntfs/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/aoiflux/libntfs)](https://github.com/aoiflux/libntfs/releases)
[![Go version](https://img.shields.io/github/go-mod/go-version/aoiflux/libntfs)](go.mod)
[![License: MIT](https://img.shields.io/github/license/aoiflux/libntfs)](LICENSE)

[Quick start](#quick-start) ·
[Features](#feature-support) ·
[API](#api-highlights) ·
[Errors](#error-handling) ·
[Examples](#examples) ·
[Changelog](CHANGELOG.md)

</div>

libntfs reads NTFS volumes and disk images with strong validation, typed errors,
and an API designed for tooling, forensics workflows, and systems integration.

## Why libntfs

- **A reader first.** `OpenReadOnly` gives a volume that cannot write, whatever
  the handle behind it supports.
- **Safe to share.** The public API is thread-safe and suits concurrent reads.
- **No dependencies.** Go standard library only.
- **Built for damage.** Strong bounds checking and corruption-aware parsing.
- **Loud failures.** Typed errors let a caller tell one cause from another.
- **Ready to try.** [Practical examples](#examples) for listing, traversal, and
  extraction.

## Installation

```bash
go get github.com/aoiflux/libntfs
```

Requires Go 1.25 or later.

## Quick Start

```go
package main

import (
    "fmt"
    "log"
    "os"

    "github.com/aoiflux/libntfs"
)

func main() {
    img, err := os.Open("disk.img") // or raw device path
    if err != nil {
        log.Fatal(err)
    }
    defer img.Close()

    vol, err := libntfs.OpenReadOnly(img)
    if err != nil {
        log.Fatal(err)
    }
    defer vol.Close()

    f, err := vol.GetRootDirectory()
    if err != nil {
        log.Fatal(err)
    }

    entries, err := f.ReadDir()
    if err != nil {
        log.Fatal(err)
    }

    for _, e := range entries {
        kind := "FILE"
        if e.IsDirectory {
            kind = "DIR "
        }
        fmt.Printf("[%s] %s (%d bytes)\n", kind, e.Name, e.Size)
    }
}
```

## Guide

| I want to | Read |
|---|---|
| Open evidence without any risk of writing to it | [Read-Only and Write Modes](#read-only-and-write-modes) |
| Know whether a file can be read, and read it | [Reading and writing file content](#reading-and-writing-file-content) |
| List a whole volume with paths, or get a JSON report | [Paths, Walks, and Reports](#paths-walks-and-reports) |
| Be told about every record a walk could not deliver | [Walks that account for every record](#walks-that-account-for-every-record) |
| Refuse a volume that is not exactly well formed | [Strict mode](#strict-mode) |
| Parse an extracted `$MFT` with no volume | [Parsing a Standalone $MFT](#parsing-a-standalone-mft) |
| Read alternate data streams, owners and permissions | [Alternate Data Streams and Access Control](#alternate-data-streams-and-access-control) |
| Find where a file's bytes sit on the disk | [File Layout and Fragmentation](#file-layout-and-fragmentation) |
| Read links, extended attributes and WSL metadata | [Extended Attributes and Reparse Points](#extended-attributes-and-reparse-points) |
| Build a timeline of file changes | [USN Change Journal](#usn-change-journal) |
| Look at individual metadata operations | [Transaction Log ($LogFile)](#transaction-log-logfile) |
| Handle a failure by its cause | [Error Handling](#error-handling) |

## Read-Only and Write Modes

libntfs is a reader. Writing exists only to patch bytes back into an image you
own, and it is off unless you deliberately switch it on.

`Open` promotes whatever it is given: if the reader also implements
`io.WriterAt` — and an `*os.File` opened for writing does — the volume is
writable. That is convenient for image repair and wrong for evidence, so
read-only is a separate entry point rather than a flag you have to remember:

```go
vol, err := libntfs.OpenReadOnly(img)
```

Three states, all distinguishable:

| Opened with | `IsReadOnly()` | `IsWritable()` | Writes return |
| --- | --- | --- | --- |
| `OpenReadOnly`, or `Options{ReadOnly: true}` | `true` | `false` | `ErrReadOnlyMode` |
| `Open` over a reader that is not an `io.WriterAt` | `false` | `false` | `ErrReadOnlyVolume` |
| `Open` over a reader that is an `io.WriterAt` | `false` | `true` | — |

Read-only mode is a guarantee, not a convention. The handle the volume keeps
cannot be asserted back to an `io.WriterAt`, so no code path inside or outside
the library can recover the ability to write, and every write entry point is
refused before the handle is touched.

`ErrReadOnlyMode` wraps `ErrReadOnlyVolume`, so code matching the general case
keeps working and code that needs to tell the two apart can:

```go
_, err := vol.WriteAt(patch, offset)

switch {
case errors.Is(err, libntfs.ErrReadOnlyMode):
    // Opened read-only on purpose.
case errors.Is(err, libntfs.ErrReadOnlyVolume):
    // The handle itself cannot write.
}
```

For a partition inside a whole-disk image, say where it starts instead of
wrapping the reader:

```go
vol, err := libntfs.OpenWithOptions(img, libntfs.Options{
    ReadOnly:   true,
    BaseOffset: partitionOffset,
})
```

`BaseOffset` does two things. It shifts every read, so the library finds the
volume; and it is added to every disk offset the library reports, so a fragment
offset locates bytes in the image rather than within the partition. That is what
lets those offsets be intersected with ranges expressed in whole-disk
coordinates, and `(*Volume).ReadAt` takes the same space so an offset can be
handed straight back to it. `(*Volume).BaseOffset` returns the value in use.

Wrapping the reader in an `io.SectionReader` still works but is not equivalent: a
section reader cannot say where the partition sits, so the offsets reported are
relative to the section.

Every method that can modify a volume lives in `write.go` behind a single gate.
No read path reaches it.

## Feature Support

### Implemented

**Volumes and records**

| Feature | Details |
|---|---|
| Read-only mode | Refuses every write regardless of the handle behind it |
| Base offset | Opens a partition inside a whole-disk image; every reported offset includes it |
| Boot sector | Parsed and validated, for sectors from 256 to 4096 bytes and clusters up to 2 MiB |
| MFT | Cache-backed entry lookup, and a `$MFT` run list checked against the volume so a damaged one cannot report more records than the disk holds |
| Standalone `$MFT` | Records parse without a volume |
| Update sequences | Fixups are validated |
| Attributes | Resident and non-resident, with data runs and sparse runs |
| Capabilities | Introspection that separates what NTFS cannot record from what this volume happens not to have |

**File content**

| Feature | Details |
|---|---|
| Access | Files and directories by MFT entry and by path |
| Alternate data streams | Enumerated and read |
| NTFS compression | LZNT1 streams, with the compression unit read as the log2 shift NTFS stores |
| CompactOS (Windows Overlay Filter) | A compacted file reads as its content, in all four formats: XPRESS4K, XPRESS8K, XPRESS16K and LZX |
| Fragment maps | Both axes: where a region sits in the stream and where its bytes sit on the volume, holes included |

**Names, directories and paths**

| Feature | Details |
|---|---|
| Directory indexes | `$INDEX_ROOT` and `$INDEX_ALLOCATION`, honouring B-tree reachability and `$BITMAP:$I30` |
| Deleted entries | Recovered from index slack and from freed or unreachable INDX blocks, flagged through `DirEntry.Deleted` |
| Any index B-tree | Node-by-node access to `$I30` and the view indexes (`$R`, `$SII`, `$SDH`, `$O`, `$Q`) |
| Paths | Rebuilt from an MFT record, including for deleted and orphaned entries, and a whole-volume walk that carries paths and parent references |
| Hard links | Every `$FILE_NAME` of a file, including those held in extension records, each checked to name the file back |
| Namespaces | DOS, Win32, WinDOS and POSIX |
| Collation | Through the volume's `$UpCase`, and the default table Windows and mkntfs write |

**Metadata and journals**

| Feature | Details |
|---|---|
| Security | Owner, group, DACL and SACL, with `$Secure` lookup |
| Extended attributes | `$EA` and `$EA_INFORMATION`, including WSL metadata |
| Reparse points | Targets resolved for symlinks, junctions and WSL symlinks |
| WSL POSIX metadata | Mode, owner, group and POSIX timestamps, from both the WSL2 `LXATTRB` layout and WSL1's separate attributes, plus POSIX extended attributes |
| USN change journal | From a volume or an extracted `$J` file |
| `$LogFile` | From a volume or an extracted `$LogFile`, including records split across page boundaries |

**For tools and image generators**

| Feature | Details |
|---|---|
| Strict mode | Opt-in; turns tolerated damage into errors naming the record, index and VCN |
| Pure codecs | Fixups, runlists, FILETIME, reparse buffers and `$UpCase` |
| Typed errors | Context wrappers, including path traversal errors |

### Current limitations

- **Encrypted file data:** detection only (returns `ErrEncryptedData`)
- **WOF-compacted files** are read, never written. One whose content is in a WIM
  archive is not on the volume, and reading it returns `ErrWOFCompressed`
- **Content held outside the file's own stream** (deduplication, HSM, Single
  Instance Storage, container layers, and placeholders not yet fetched):
  detection only. Reading the unnamed stream returns `ErrContentElsewhere`
- **A file that lost its unnamed `$DATA`** from its record is caught only when its
  `$FILE_NAME` gives the stream a size or its `$ATTRIBUTE_LIST` was not resolved
  in full (`ErrDataStreamLost`). Windows often leaves that size at 0, and a record
  with no unnamed stream and nothing saying it had one reads as before
- **`$LogFile` is read, not replayed:** records are decoded and handed over, but
  reconstructing file content from redo data, undoing to a consistent state, and
  replaying transactions are out of scope
- **The `$LogFile` walk's layout rules** were proven on logs Windows shut down
  cleanly. A log from a running machine, such as a checkpoint of a live virtual
  machine, is walked by the same rules; until one has been tested, a walk given
  `StopOnReadError` or `OnSkip` may report a stretch there, such as a page torn by
  the write the snapshot interrupted, that NTFS's own recovery would accept
- **`$LogFile` dirty page and transaction table entries** are exposed raw rather than
  decoded; the open attribute table is decoded, so `LogRecord.TargetAttribute`
  resolves to a file and stream through `(*Volume).LogAttributeTable`
- **Log operations above 0x22** are undocumented and reported as hex. One (0x25)
  occurs on real volumes and is described in [logfile.go](logfile.go), but not named
- **Standalone `$MFT` records** expose metadata and data run maps, but their content
  cannot be read: that requires cluster access, which only a Volume provides
- **Write support** is off unless a volume is deliberately opened for it, and is
  limited to in-place overwrite: no file growth or truncation, no sparse,
  compressed, or encrypted streams, and a resident value cannot change length
- **The codecs encode values only:** libntfs builds no records, attributes, index
  B-trees or volumes
- **Strict mode** does not check SID or Unicode collations

## API Highlights

The full reference is on
[pkg.go.dev](https://pkg.go.dev/github.com/aoiflux/libntfs). Open a group to see
its main calls.

<details open>
<summary><b>Volume: open, look up, verify</b></summary>

```go
OpenReadOnly(reader io.ReaderAt) (*Volume, error)
OpenWithOptions(reader io.ReaderAt, opts Options) (*Volume, error)
Open(reader io.ReaderAt) (*Volume, error)
(*Volume).IsReadOnly() bool
(*Volume).IsWritable() bool
(*Volume).Open(entryNum uint64) (*File, error) // by record number, also for a live record with no name
(*Volume).OpenPath(filePath string) (*File, error)
(*Volume).GetRootDirectory() (*File, error)
(*Volume).IsStrict() bool
(*Volume).UpCase() (UpCase, error)
(*Volume).VerifyReparseIndex() error
```

</details>

<details>
<summary><b>MFT records</b></summary>

```go
ParseMFTRecord(buf []byte, entryNum uint64, recordSize uint32) (*MFTEntry, error)
ParseMFTRecordInto(entry *MFTEntry, buf []byte, entryNum uint64, recordSize uint32) error
(*Volume).GetMFTEntry(entryNum uint64) (*MFTEntry, error)
(*Volume).MFTEntryCount() (uint64, error)
(*Volume).MFTDataRunsError() error
(*Volume).MFTRecordInUse(entryNum uint64) (bool, error)
(*Volume).EachMFTEntry(fn func(entryNum uint64, e *MFTEntry) error) error
(*Volume).EachMFTEntryContext(ctx context.Context, fn func(entryNum uint64, e *MFTEntry) error) error
(*MFTEntry).FileNames() ([]*FileName, error)
(*MFTEntry).AttributeListError() error
```

</details>

<details>
<summary><b>Paths, walks and reports</b></summary>

```go
(*Volume).PathFor(entryNum uint64) (string, error)
(*Volume).WalkFiles(ctx context.Context, cfg WalkConfig, fn func(path string, parentRef uint64, parentSeq uint16, e *MFTEntry) error) error
(*Volume).WalkMFT(ctx context.Context, cfg WalkConfig, fn func(entryNum uint64, e *MFTEntry) error) error
(*Volume).Report() (*NTFSReport, error)
(*Volume).ReportContext(ctx context.Context) (*NTFSReport, error)
(*Volume).ReportWithConfig(ctx context.Context, cfg WalkConfig) (*NTFSReport, error)
WalkConfig.StopOnReadError, WalkConfig.OnSkip, SkipReason
```

</details>

<details>
<summary><b>Files and directories</b></summary>

```go
(*File).Read(p []byte) (int, error)
(*File).ReadAt(p []byte, offset int64) (int, error)
(*File).ReadAll() ([]byte, error)
(*File).ReadDir() ([]DirEntry, error)
(*File).ReadSupport() FileReadSupport
```

</details>

<details>
<summary><b>Index B-trees</b></summary>

```go
(*File).ReadIndexRoot(name string) (*IndexRoot, error)
(*File).ReadIndexBlock(name string, vcn int64) (*IndexBlock, error)
(*File).IndexBitmap(name string) ([]byte, error)
(*File).WalkIndex(name string, fn func(e IndexEntry, depth int, vcn int64) error) error
```

</details>

<details>
<summary><b>Codecs: pure functions over bytes, no Volume needed</b></summary>

```go
ApplyFixup(buf []byte) error
ProtectFixup(buf []byte, usn uint16) error
DecodeRunlist(buf []byte) ([]DataRun, error)
EncodeRunlist(runs []DataRun) []byte
ParseFileName(data []byte) (*FileName, error)
FiletimeToTime(v uint64) time.Time
TimeToFiletime(t time.Time) uint64
DefaultUpCase() UpCase
ParseUpCase(b []byte) (UpCase, error)
(UpCase).Bytes() []byte
(UpCase).ToUpper(c uint16) uint16
(UpCase).Compare(a, b string) int
CollateULong(a, b []byte) int
CollateULongs(a, b []byte) int
EncodeSymlinkReparse(substitute, print string, relative bool) ([]byte, error)
EncodeMountPointReparse(substitute, print string) ([]byte, error)
```

</details>

<details>
<summary><b>Record identity</b></summary>

```go
(*File).EntryNumber() uint64
(*File).SequenceNumber() uint16
(*File).FileReference() uint64
MakeFileReference(entryNum uint64, sequence uint16) uint64
FileReferenceEntry(ref uint64) uint64
FileReferenceSequence(ref uint64) uint16
```

</details>

<details>
<summary><b>Writing: needs a volume opened writable</b></summary>

```go
(*File).Write(p []byte) (int, error)
(*File).WriteAt(p []byte, offset int64) (int, error)
(*Volume).WriteAt(p []byte, offset int64) (int, error)
(*Volume).WriteDataRuns(runs []DataRun, offset int64, buf []byte) (int, error)
```

</details>

<details>
<summary><b>Data streams</b></summary>

```go
(*File).Streams() []StreamInfo
(*File).OpenStream(name string) (*File, error)
(*MFTEntry).DataStreams() []*Attribute
```

</details>

<details>
<summary><b>Layout on disk</b></summary>

```go
(*File).Fragments() ([]FileFragment, error)
(*File).IsFragmented() bool
(*Volume).AttributeFragments(attr *Attribute) ([]FileFragment, error)
```

</details>

<details>
<summary><b>Extended attributes, reparse points and WSL metadata</b></summary>

```go
ParseExtendedAttributes(buf []byte) ([]ExtendedAttribute, error)
EachExtendedAttribute(buf []byte, fn func(ExtendedAttribute) error) error
ParseEAInformation(buf []byte) (*EAInfo, error)
(*File).ExtendedAttributes() ([]ExtendedAttribute, error)
(*File).EAInformation() (*EAInfo, error)
ParseReparsePoint(buf []byte) (*ReparsePoint, error)
(*File).ReparsePoint() (*ReparsePoint, error)
(*ReparsePoint).Target() (substituteName, printName string, ok bool)
ParseWOFExternalInfo(data []byte) (WOFInfo, error)
ParseLinuxAttributes(buf []byte) (*LinuxAttributes, error)
(*File).LinuxAttributes() (*LinuxAttributes, error)
ParseLinuxExtendedAttributes(buf []byte) ([]LinuxExtendedAttribute, error)
(*File).LinuxExtendedAttributes() ([]LinuxExtendedAttribute, error)
```

</details>

<details>
<summary><b>USN change journal</b></summary>

```go
ParseUSNRecord(buf []byte) (*USNRecord, int, error)
EachUSNRecord(buf []byte, fn func(*USNRecord) error) error
EachUSNRecordContext(ctx context.Context, buf []byte, fn func(*USNRecord) error) error
EachUSNRecordWithConfig(ctx context.Context, buf []byte, cfg USNWalkConfig, fn func(*USNRecord) error) error
(*Volume).OpenUSNJournal() (*File, error)
(*Volume).EachUSNRecord(fn func(*USNRecord) error) error
(*Volume).EachUSNRecordContext(ctx context.Context, fn func(*USNRecord) error) error
(*Volume).EachUSNRecordWithConfig(ctx context.Context, cfg USNWalkConfig, fn func(*USNRecord) error) error
USNWalkConfig.StopOnReadError, USNWalkConfig.OnSkip, StreamError
```

</details>

<details>
<summary><b>$LogFile</b></summary>

```go
ParseLogRestartPage(buf []byte) (*LogRestartArea, error)
ParseLogRecord(buf []byte) (*LogRecord, int, error)
EachLogRecord(buf []byte, fn func(*LogRecord) error) error
EachLogRecordContext(ctx context.Context, buf []byte, fn func(*LogRecord) error) error
EachLogRecordWithConfig(ctx context.Context, buf []byte, cfg LogWalkConfig, fn func(*LogRecord) error) error
(*Volume).OpenLogFile() (*File, error)
(*Volume).LogRestartArea() (*LogRestartArea, error)
(*Volume).EachLogRecord(fn func(*LogRecord) error) error
(*Volume).EachLogRecordContext(ctx context.Context, fn func(*LogRecord) error) error
(*Volume).EachLogRecordWithConfig(ctx context.Context, cfg LogWalkConfig, fn func(*LogRecord) error) error
LogWalkConfig.StopOnReadError, LogWalkConfig.OnSkip, ErrInvalidLogRestartArea
GroupLogTransactions(records []*LogRecord) []LogTransaction
(*Volume).LogAttributeTable() (*LogAttributeTable, error)
(*LogAttributeTable).Resolve(record *LogRecord) (LogOpenAttributeEntry, bool)
ParseLogOpenAttributeTable(buf []byte) ([]LogOpenAttributeEntry, error)
ParseLogAttributeNames(buf []byte) (map[uint32]string, error)
ParseLogRestartTable(buf []byte) (*LogRestartTable, error)
(*LogRecord).RestartTable() (*LogRestartTable, error)
```

</details>

<details>
<summary><b>Security descriptors</b></summary>

```go
ParseSecurityDescriptor(buf []byte) (*SecurityDescriptor, error)
(*File).SecurityDescriptor() (*SecurityDescriptor, error)
(*Volume).SecurityDescriptorByID(securityID uint32) (*SecurityDescriptor, error)
(*Volume).EachSecurityDescriptor(fn func(securityID uint32, sd *SecurityDescriptor) error) error
(*Volume).EachSecurityDescriptorWithConfig(ctx context.Context, cfg SecurityWalkConfig, fn func(securityID uint32, sd *SecurityDescriptor) error) error
SecurityWalkConfig.StopOnReadError, SecurityWalkConfig.OnSkip, SecurityDescriptorError
```

</details>

<details>
<summary><b>Attributes</b></summary>

```go
(*Attribute).ReadSupport() FileReadSupport
```

</details>

### Directory listings

`ReadDir` returns both allocated and recoverable deleted names. Use
`DirEntry.Deleted` to distinguish deleted entries. An INDX block is live, as
NTFS has it, only when the B-tree reaches it from `$INDEX_ROOT` and the
directory's `$BITMAP:$I30` marks it in use (with no `$BITMAP`, reachability
alone decides). Names still sitting in a block that is not live -- one the
bitmap marks free, or one a merge left with its bit set but nothing pointing at
it -- come back `Deleted` too. When part of the tree cannot be read, a block the
walk did not reach may sit below the damage, so it is judged by its bitmap bit
alone.

A `DirEntry`'s times, sizes and attributes come from the copy of `$FILE_NAME` the
directory index keeps, which NTFS updates only when the name changes, so they can
lag the file itself; `(*File).GetMetadata` returns the current
`$STANDARD_INFORMATION`. `DirEntry.FileName` carries that whole index copy.

`OpenPath` matches each component with `strings.EqualFold`, not through the
volume's `$UpCase`. Use `(*Volume).UpCase` and `UpCase.Compare` for NTFS's own
collation.

On a damaged volume `ReadDir` returns the entries it could parse *together with*
a `*PartialDirError`, so both return values can be non-nil. A walk over a whole
volume can then record the loss and descend into what survived, instead of
losing the subtree:

```go
entries, err := dir.ReadDir()

var partial *libntfs.PartialDirError
if errors.As(err, &partial) {
    log.Printf("directory %d: %d names recovered, %d index records lost",
        partial.EntryNum, partial.Recovered, partial.Skipped)
} else if err != nil {
    return err // Nothing could be read at all
}

for _, entry := range entries {
    // ...
}
```

A nil slice with a non-nil error means nothing could be read; the error wraps
`ErrCorruptIndex` or `ErrNotDirectory`. Code that only wants complete listings
can keep testing `err != nil` and ignore the entries. `ListFiles` and
`ListDirectories` follow the same contract.

A listing can be short in two more ways, and both also return a
`*PartialDirError`, its `Err` naming the record behind it:

- The index lists an entry with size 0, as Windows leaves some files, and the
  entry's own record, which holds the real size, was lost. The entry is still
  listed, at the 0 the index gave.
- `SetMFTParentFallback` is on, and a record it scans for parent links was
  lost. That record could name any directory as its parent, so every listing
  that uses the fallback reports it.

As for the walks below, a record counts as lost only when the `$MFT` `$BITMAP`
marks it in use. Without a usable bitmap, the size check presumes a blank
record, or one past the `$MFT` run list, was never written, and the fallback
reports `ErrInvalidMFTBitmap`, since it cannot tell a lost record from a free
one at all.

### Strict mode

By default libntfs reads past damage, as above. A caller that needs to know a
volume is exactly well formed, such as a tool checking images it generated, can
set `Options.Strict`:

```go
v, err := libntfs.OpenWithOptions(dev, libntfs.Options{ReadOnly: true, Strict: true})
```

Every check then fails the call with a `*StrictError` naming the MFT record, the
index and the INDX block VCN, and matching `ErrStrictViolation`:

- `ReadDir` and `WalkIndex` check the index B-tree: each block reached once, on a
  block boundary, with valid INDX header, update sequence and VCN; `$BITMAP`
  present and marking exactly the blocks reached; node flags consistent; keys in
  collation order (`$UpCase` for `$I30`, ULONG or ULONGS for view indexes). A
  partial listing is an error rather than a `*PartialDirError`.
- `ReadDir` checks each live entry against its record: in use, matching sequence
  number, a `$FILE_NAME` with the same parent and name, and the record's directory
  flag, `$I30` index and the entry's directory attribute in agreement. The
  directory attribute is `0x10000000` (`FileAttrDupFileNameIndexPresent`), which
  Windows and ntfs-3g write. A key with only the Win32 `0x10` bit lists as a
  directory by default but fails this check, whether the record it names is a
  directory or a file.
- `(*Volume).Open` checks that the record's `$ATTRIBUTE_LIST` was merged in
  full (check `attribute-list`; by default `(*MFTEntry).AttributeListError`
  reports it), and that every non-resident `$DATA`'s runs cover exactly its
  allocated size, with the real size inside it.
- `OpenWithOptions` checks that the `$MFT`'s own run list lies inside the volume
  (check `mft-runs`) and, with any part held in `$MFT` extension records merged
  in, maps the whole size the `$MFT` declares (check `mft-coverage`). By default
  the volume opens anyway and `(*Volume).MFTDataRunsError` reports it;
  `MFTEntryCount` never exceeds what the volume could hold.
- Reading a compressed stream requires compression unit 4
  (`StandardCompressionUnit`), as the Linux driver does (check
  `compression-unit`). `ReadSupport` and `Streams` report the same verdict.

`(*Volume).VerifyReparseIndex` runs the same checks over `$Extend\$Reparse:$R`
and compares its keys with every reparse point on the volume, whatever `Strict`
says. A live record it cannot read fails the check (`mft-walk`), since it may
carry a reparse point `$R` is missing.

`Strict` does not change what a walk delivers. A walk takes its own per-call
`WalkConfig.StopOnReadError` instead; see
[Walks that account for every record](#walks-that-account-for-every-record).

### Reading and writing file content

Use `ReadSupport` to check whether the primary `$DATA` stream is readable, and
whether it is resident, sparse, compressed, encrypted, WOF-compacted, or not
where the content is, before calling `Read`, `ReadAt`, or `ReadAll`. `Readable`
is false, with the error a read would return in `BlockingError`, for an
encrypted stream, a compressed one whose compression unit cannot be decoded,
and the unnamed stream of a file whose content is not all in it and cannot be
read from where it is.

A file compacted by the Windows Overlay Filter, which Windows calls CompactOS
and `compact /exe` applies, reads as its content. Its unnamed stream holds none
of it: `ReadAt` decodes the chunks it needs from the `WofCompressedData` stream.
`Readable` and `WOFCompressed` are then both true, and three things follow from
the second:

- `Fragments` maps the unnamed stream, which is a hole. The clusters holding the
  content are those of `OpenStream("WofCompressedData")`.
- `OpenStream("WofCompressedData")` still reads the compressed bytes.
- `WriteAt` is refused with `ErrWriteUnsupported`.

A damaged chunk ends the read with `ErrInvalidWOFStream`, after the bytes before
it. A sector that will not read gives the disk's own error instead.

A file's content is not all in its unnamed stream when a reparse point, or
Windows' own file attributes, put it elsewhere. The stream then holds zeros, or
part of the content and zeros, so libntfs refuses it rather than return those
as the content:

| File | Unnamed stream refused | Error |
|---|---|---|
| WOF-compacted (CompactOS) | When its content is in a WIM archive, its reparse point names a format or version libntfs does not know, or either of its streams is missing | `ErrWOFCompressed`, and `WOFCompressed` is true |
| WOF-compacted, damaged | When the size it declares could not fit in its compressed stream | `ErrInvalidWOFStream`, which matches `ErrWOFCompressed` |
| Deduplicated, HSM, HSM2 or Single Instance Storage | Always; the content is in another store | `ErrContentElsewhere`, and `ContentElsewhere` is true |
| Container layer (WCI) placeholder | Always; the content is in a layer below | `ErrContentElsewhere` |
| Cloud files (any provider), ProjFS, Azure File Sync or Windows 8.1 OneDrive placeholder | When its stream has a hole inside its size, where content not yet fetched belongs | `ErrContentElsewhere` |
| Any file with a reparse point that Windows marks offline or recall on data access, and any file marked recall on data access | Always | `ErrContentElsewhere` |
| Any file whose `$REPARSE_POINT` cannot be read or parsed | Always; where the content is cannot be told | The read's error, such as `ErrInvalidReparsePoint` or `ErrInvalidCluster` |

A placeholder whose content has all been fetched reads normally, and so does
every named stream. A user can mark any file offline, so the offline flag
counts only beside a reparse point. A compressed placeholder's holes are how
its compression units are stored, so only its file attributes can say whether
it is whole.

Every file Windows creates has an unnamed stream, even an empty one. A file
whose record holds none is refused with `ErrDataStreamLost` when something
says it had one: a `$FILE_NAME` giving the stream a size, or an
`$ATTRIBUTE_LIST` not resolved in full, which may have held it (the error then
also matches `ErrIncompleteAttributeList`). Reading it as empty would be wrong,
and so would reading its first alternate stream, which is what a record with no
unnamed stream otherwise reads. `Size` gives the size the `$FILE_NAME` gives,
`Streams` and reports list the missing stream as unreadable at that size, and
`Fragments` returns the error with `ErrIncompleteFragments`. A file the table
above refuses is treated the same way when its record has no unnamed stream. A
record with no unnamed stream and nothing saying it had one, such as
`$Secure`'s or `$UsnJrnl`'s, reads as before: `Open` reads the first named
stream the record holds as the file. Read such a file's streams with
`OpenStream(name)`, since which one comes first is the record's layout, not
the file's meaning.

Past a non-resident stream's valid data length (`InitializedSize`), every byte
reads as zero, as Windows reads it, without the disk being read: those clusters
were allocated but never written, so they still hold whatever was there before.
The runs must still reach those bytes, as they must every byte of a stream.

`WriteAt` needs a volume opened writable and overwrites both non-resident and
resident streams in place. A non-resident stream is written to its clusters; a
resident one, whose content sits inside the MFT record, is patched by rewriting
that record with its update sequence reapplied and evicting the cached entry.
Neither path changes a file's length, and a resident value cannot grow, since
that would mean resizing the attribute and shifting every attribute after it in
the record. A write past the valid data length is refused with
`ErrWriteUnsupported`, since raising that length is a metadata update and the
bytes would otherwise never read back, as is a write to a stream that is not
the file's content. `WriteDataRuns`, which `WriteAt` uses, checks every run a
write covers before it writes anything, so a refused write leaves the volume as
it was. It refuses a run that leaves the volume with `ErrInvalidCluster`, an
overflowing run or negative cluster with `ErrInvalidDataRun`, runs that end
early with `ErrStreamUnaddressable`, and a sparse run with
`ErrWriteUnsupported`.

For alternate or named `$DATA` streams, use `Streams()` or
`OpenStream(name)` and its `ReadSupport()`. `(*Attribute).ReadSupport()` reports
only what the attribute can say for itself: it does not apply the
compression-unit, strict-mode or WOF verdicts, which need the volume.

## Paths, Walks, and Reports

### Where a record was

NTFS stores the tree upwards. A file record names its parent; nothing names its
children except the directory index, which a deleted file has already fallen out
of. `OpenPath` answers "what is at this path"; `PathFor` answers the question a
report actually asks, "where was this record":

```go
path, err := vol.PathFor(entryNum)
```

It works for deleted and orphaned entries, because a deleted file's record still
names its parent long after the parent has stopped naming it. An entry whose
parent chain cannot be followed to the root — a missing or unparsable ancestor,
a cycle, or a chain longer than 64 links — is reported under `/$ORPHAN/<entry>`
with a nil error, since a partial answer beats dropping evidence from a report.

### Walking a volume with paths attached

`WalkFiles` is `WalkMFT` with identity attached, and it builds the parent map
once instead of re-walking ancestors per entry:

```go
err := vol.WalkFiles(ctx, libntfs.WalkConfig{}, func(
    path string, parentRef uint64, parentSeq uint16, e *libntfs.MFTEntry,
) error {
    fmt.Printf("%s\tentry=%d seq=%d parent=%d/%d deleted=%v\n",
        path, e.RecordNumber, e.SequenceNum, parentRef, parentSeq, !e.IsInUse())
    return nil
})
```

`parentSeq` is the field worth not skipping. NTFS reuses MFT records, so a
parent reference whose sequence number no longer matches the parent record means
`path` describes where that record sits *now*, not where this file was. Compare
it against the parent's `SequenceNum` to spot it.

`WalkMFT` parses records on a bounded worker pool and delivers them one at a
time in ascending entry order, so a parallel walk returns exactly what a
sequential one returns and the callback needs no locking. It is sequential by
default; opt into the pool with `WalkConfig{Workers: libntfs.WorkersAuto}` when
the underlying reader actually serves concurrent reads concurrently.

### Walks that account for every record

By default a walk passes over a record it cannot read or parse, since a walk
over a whole volume routinely meets free records that read as blank. A caller
comparing two states of a volume cannot afford that: a record one walk missed
reads as a deleted or a created file. Two `WalkConfig` options close the gap,
for `WalkMFT`, `WalkFiles` and `ReportWithConfig`:

```go
// Fail rather than step over anything.
err := vol.WalkFiles(ctx, libntfs.WalkConfig{StopOnReadError: true}, fn)

// Or compare what can be read, and list what could not.
err = vol.WalkFiles(ctx, libntfs.WalkConfig{
    OnSkip: func(path string, entryNum uint64, reason libntfs.SkipReason, err error) error {
        log.Printf("record %d skipped (%s): %v", entryNum, reason, err)
        return nil // An error here stops the walk and is returned unchanged.
    },
}, fn)
```

A record counts only when it is *live*, meaning the `$MFT`'s own `$BITMAP`
marks it in use. A free record that does not parse is free space, not an
omission, and a free record that does parse, such as a deleted file, is
delivered as always. With `StopOnReadError`, a walk either delivers every live
record whole or returns an `*MFTError` naming the first one it could not, after
delivering those before it. `OnSkip` is called once per live record not
delivered whole, in entry order, from the goroutine that runs the callback, and
never when `StopOnReadError` is set. Nothing accumulates on the volume, so
concurrent walks each see only their own skips. With neither set, a walk
behaves as it always has.

| Reason | What happened | `err` matches | Record delivered |
|---|---|---|---|
| `SkipReadError` (`read-error`) | Its bytes could not be read | `*IOError` | No |
| `SkipUnaddressable` (`unaddressable`) | The `$MFT` run list does not locate it: a sparse run, past the runs, or a run that reaches past the volume's last cluster | `ErrMFTEntryUnaddressable` | No |
| `SkipCorruptRecord` (`corrupt-record`) | Read but does not parse: blank, BAAD, or a bad signature, header or attribute. `WalkFiles` and reports also use it for a record one of whose `$FILE_NAME`s does not parse | `ErrMFTEntryBlank`, `ErrMFTEntryBAAD`, `ErrInvalidMFTEntry`, or for a name `ErrInvalidAttribute` | No |
| `SkipTornRecord` (`torn-record`) | Its update sequence check failed, as an interrupted write leaves it | `ErrUpdateSequence` | No |
| `SkipPartialRecord` (`partial-record`) | Parsed, but part of it is lost: its `$ATTRIBUTE_LIST` could not be resolved in full, or it is a file whose `$STANDARD_INFORMATION` is missing or does not parse, or whose unnamed `$DATA` is missing though its `$FILE_NAME` gives it a size. Reports also use it for a file whose `$DATA` fragment map is incomplete | `ErrIncompleteAttributeList`, `ErrInvalidStandardInformation`, `ErrDataStreamLost`, in a report `ErrIncompleteFragments`, or several of them | Yes, once `OnSkip` returns nil, holding what could be read |

Records before a skip are always delivered. `path` is the path `WalkFiles` or a
report would have delivered the record under, which only a partial record has;
for every other reason it is `""`, because NTFS keeps a file's name in its own
record. A file under a skipped directory is delivered under `/$ORPHAN`.

`WalkFiles` and reports file each record under its name, so they also refuse
or report a live record if any of its `$FILE_NAME`s does not parse. A path
built from the names that are left would be a guess, such as the 8.3 name, and
a comparison by path would read that guess as a move. `WalkMFT` reads no
names, so it delivers such a record. No reason
covers a record visited twice: a walk visits each record once, and a file's hard
links are names inside one record. Treat a reason you do not recognise as
damage, since later releases may add some.

Setting either option costs one read of the `$MFT` `$BITMAP` per volume. If the
bitmap is missing, unreadable, shorter than the `$MFT` declares, or does not
mark the `$MFT` itself in use, the walk fails with `ErrInvalidMFTBitmap` before
anything is delivered. A record and its bitmap bit that both read as zeros look
free; nothing else on the volume can tell those apart.

To prove a record is really absent in one state before calling a file added or
deleted, ask the bitmap and the record together:

```go
inUse, err := vol.MFTRecordInUse(n) // the $MFT $BITMAP's answer
entry, readErr := vol.GetMFTEntry(n)
switch {
case err != nil:
    // the bitmap is unusable (ErrInvalidMFTBitmap)
case !inUse:
    // free
case readErr != nil:
    // in use but unreadable
case entry.AttributeListError() != nil:
    // in use, but holding only part of its attributes
default:
    // in use; entry.SequenceNum identifies this use of the record
}
```

A record delivered whole holds every attribute its `$ATTRIBUTE_LIST` names,
each taken from an extension record that names the file back, and, if it is a
file, a usable `$STANDARD_INFORMATION`, so its timestamps and file attributes
are real. Only a file has one to lose: a record its own header marks in use
that is not an extension record. An extension record that names another file,
as a deleted file's often do once reused, is left out of the merge and
reported in `AttributeListError` (`ErrForeignExtensionRecord`); its attributes
are the other file's.

A report also maps each file's `$DATA` onto the volume. When that map is
incomplete (the runs end before the stream does, or a run reaches past the
volume), a report given either option refuses or reports the file as a partial
record with `ErrIncompleteFragments`, and lists the fragments the run list
gives. A default report lists them with no error, as before. The
volume's `Name` is still filled best effort: it is empty when `$Volume` cannot
be read.

The other walks keep their own versions of this guarantee:

| Walk | Strict and reporting options | Default walk |
|---|---|---|
| `ReadDir`, `ListFiles`, `ListDirectories` | `Options.Strict` | Lists what it could read and returns a `*PartialDirError` for the rest, including fallback and size losses (the `ReadDir` notes under [API Highlights](#api-highlights)) |
| `EachUSNRecordWithConfig` | `USNWalkConfig` ([USN Change Journal](#usn-change-journal)) | Passes over records that do not parse; a failed read or a short run list returns a `*StreamError` |
| `EachSecurityDescriptorWithConfig` | `SecurityWalkConfig` ([Alternate Data Streams and Access Control](#alternate-data-streams-and-access-control)) | Delivers every descriptor it could read, then returns a `*StreamError` for each stretch of `$SDS` it could not |
| `EachLogRecordWithConfig` | `LogWalkConfig` ([Transaction Log](#transaction-log-logfile)) | Delivers each record the log holds once, placed by its restart area, passing over what it cannot deliver; a failed read or a short run list returns a `*StreamError` |

No walk returns nil after stopping early: a read that fails, or a run list
that ends before the stream does, is always an error.

### Reports

`Report` produces a flat listing of every file and directory, deleted and
orphaned entries included, ready to marshal as JSON. Each entry carries its own
identity so two reports of the same volume can be diffed on something sturdier
than the path string:

```go
report, err := vol.ReportContext(ctx)
```

`NTFSFile` carries `EntryNumber`, `SequenceNumber`, `ParentReference`,
`ParentSequence`, the four `$STANDARD_INFORMATION` timestamps, `FileAttributes`,
`HardLinkCount`, `Streams`, and `Fragments`. Diffing on `EntryNumber` alone
reports a deleted file whose record was reused as a modified one; diffing on
`Filename` alone reports a rename as a delete plus a create.

A report lists each record once. A file with several hard links appears under
one of its names, with `HardLinkCount` saying how many it has; `ReadDir` on each
directory, or the record's `FileNames`, gives the others. `WalkFiles` likewise
hands over each record once, with one path.

A report walks the MFT twice — once to map every record's name and parent, once
to describe the files — which on a volume with tens of millions of records is
the longest thing this library does. Use `ReportContext` to cancel it. A
cancelled report returns the context's error and no partial listing, since a
truncated report that looks complete is worse than none. `ReportWithConfig`
takes a `WalkConfig`, so a report can run on the worker pool and refuse, or
list, the records it could not read, as described above.

## Parsing a Standalone $MFT

`ParseMFTRecord` parses one MFT record from a raw buffer with no volume, which
covers `$MFT` files extracted by tools such as KAPE, FTK Imager, or icat.
Unparsable records are normal in an extracted table, so skip them and continue.

```go
mft, err := os.Open("$MFT")
if err != nil {
    log.Fatal(err)
}
defer mft.Close()

buf := make([]byte, libntfs.DefaultMFTRecordSize)
for entryNum := uint64(0); ; entryNum++ {
    if _, err := io.ReadFull(mft, buf); err != nil {
        break // io.EOF or io.ErrUnexpectedEOF ends the table
    }

    entry, err := libntfs.ParseMFTRecord(buf, entryNum, libntfs.DefaultMFTRecordSize)
    if err != nil {
        continue // Unallocated, bad, or corrupt record
    }

    name, err := entry.GetFileName()
    if err != nil {
        continue
    }

    si, err := entry.GetStandardInformation()
    if err != nil {
        continue
    }

    fmt.Printf("%d\t%s\t%s\n", entryNum, si.ModifyTime.Format(time.RFC3339), name.Name)
}
```

`ParseMFTRecord` applies the update sequence fixups in place, so pass a copy if
you need the original bytes. Resident attributes parse fully; non-resident
attributes have their data runs decoded but not resolved, since reading content
needs the volume the records came from.

For a multi-million-record sweep, `ParseMFTRecordInto` parses into an entry you
own, so the loop stops allocating a fresh one per record:

```go
entry := &libntfs.MFTEntry{}
for entryNum := uint64(0); ; entryNum++ {
    if _, err := io.ReadFull(mft, buf); err != nil {
        break
    }
    if err := libntfs.ParseMFTRecordInto(entry, buf, entryNum, libntfs.DefaultMFTRecordSize); err != nil {
        continue
    }
    // Consume entry before the next iteration overwrites it.
}
```

Each call invalidates the previous one's results, so copy anything you intend to
keep.

To walk the MFT of a live volume instead, use `MFTEntryCount` to get the bound
and tolerate per-entry errors, or let `EachMFTEntry` do both. It passes over
records it cannot parse silently; to refuse or list the live ones, use `WalkMFT`
with `StopOnReadError` or `OnSkip`, as described under
[Walks that account for every record](#walks-that-account-for-every-record).

```go
err := vol.EachMFTEntry(func(entryNum uint64, e *libntfs.MFTEntry) error {
    name, err := e.GetFileName()
    if err != nil {
        return nil // Keep going: no usable $FILE_NAME on this record
    }
    fmt.Printf("%d\t%s\n", entryNum, name.Name)
    return nil
})
```

## Alternate Data Streams and Access Control

Every `$DATA` stream on a file is reachable, not just the default one. Because
`OpenStream` hands back a `File`, the ordinary read API works on an alternate
stream, compression and sparse handling included.

```go
f, err := vol.OpenPath("/Users/bob/download.exe")
if err != nil {
    log.Fatal(err)
}

for _, s := range f.Streams() {
    name := s.Name
    if name == "" {
        name = "(unnamed)"
    }
    fmt.Printf("%-20s %d bytes\n", name, s.Size)
}

zone, err := f.OpenStream("Zone.Identifier")
if err == nil {
    data, _ := zone.ReadAll()
    fmt.Printf("%s", data)
}
```

Security descriptors resolve through `$Secure`, so a file answers who could
reach it:

```go
sd, err := f.SecurityDescriptor()
if err != nil {
    log.Fatal(err)
}

fmt.Printf("owner: %s\n", sd.Owner)
if sd.DACL == nil {
    // An absent DACL grants everyone full access; an empty one denies everyone.
    fmt.Println("dacl: absent (grants everyone)")
} else {
    for _, ace := range sd.DACL.ACEs {
        fmt.Printf("%s %s %v\n", ace.TypeName(), ace.Trustee, ace.RightsNames())
    }
}
```

`(*SID).WellKnownName` maps the common SIDs to names such as
`BUILTIN\Administrators`. `$Secure:$SDS` is read and indexed on first use and
cached for the life of the volume, so per-file lookups are cheap.

`$Secure:$SII` lists every security ID the volume holds and where its
descriptor sits in `$SDS`, so the library judges `$SDS` against it. Windows
writes `$SDS` twice, each 256 KiB block followed by its mirror, and a
descriptor whose first copy will not read or parse is taken from the mirror.
A damaged descriptor is never mistaken for an absent one:

- `SecurityDescriptorByID` returns `ErrSecurityDescriptorNotFound` only for
  an ID `$SII` does not list. For a listed ID whose descriptor cannot be read,
  it returns a `*SecurityDescriptorError` naming the ID, the reason and the
  `$SDS` offset. When `$SII` itself is unusable, "not found" means no part of
  `$SDS` carries the ID, and is given only when all of `$SDS` could be read;
  otherwise the error names the lost stretches, since the ID may have been in
  one.
- `EachSecurityDescriptor` delivers every descriptor it could read, then
  returns a `*StreamError` for each stretch of `$SDS` that would not read or
  lies past its run list, joined with `errors.Join` when there are several.

To account for each ID, use `EachSecurityDescriptorWithConfig`. It works like
the MFT walks, with the security ID as the identity:

```go
err := vol.EachSecurityDescriptorWithConfig(ctx, libntfs.SecurityWalkConfig{
    OnSkip: func(securityID uint32, reason libntfs.SkipReason, err error) error {
        log.Printf("security ID %d lost (%s): %v", securityID, reason, err)
        return nil // An error here stops the walk and is returned unchanged.
    },
}, fn)
```

With `StopOnReadError`, the walk returns the `*SecurityDescriptorError` of the
first listed ID it cannot deliver, after delivering the IDs before it, in
ascending order. `OnSkip` is called once per such ID, and never with
`StopOnReadError` set. Both options need a usable `$SII`; without one the walk
fails with `ErrInvalidSecurityIndex` before delivering anything, because it
could not tell which IDs should exist.

The reason describes the copy `$SII` points at; an ID is reported only when its
mirror copy failed too. `err` is always the ID's `*SecurityDescriptorError`.

| Reason | What happened to the copy `$SII` points at | `errors.As` / `errors.Is` finds |
|---|---|---|
| `SkipReadError` | It could not be read | The stretch's `*StreamError`, and the read's `*IOError` |
| `SkipUnaddressable` | It lies past the `$SDS` run list, or on a run that reaches past the volume | The stretch's `*StreamError`, and `ErrStreamUnaddressable` or `ErrInvalidCluster` |
| `SkipCorruptRecord` | It was read but does not hold that ID's descriptor | `ErrInvalidSecurityDescriptor` |

An ID is never delivered after it is skipped. `File.SecurityDescriptor`
returns the same error `SecurityDescriptorByID` does.

## File Layout and Fragmentation

`Fragments` maps a stream onto the volume, reporting both where each region sits
in the stream and where its bytes sit on disk:

```go
frags, err := file.Fragments()
if err != nil {
    log.Fatal(err)
}

for _, f := range frags {
    if f.Sparse {
        fmt.Printf("hole   stream %d..%d\n", f.FileOffset, f.FileOffset+f.Length)
        continue
    }
    fmt.Printf("extent stream %d..%d -> image %d..%d\n",
        f.FileOffset, f.FileOffset+f.Length, f.StartOffset, f.EndOffset)
}
```

`StartOffset` and `EndOffset` are image-absolute: they include `BaseOffset`, so
they locate bytes in the reader the volume was opened over, and `EndOffset` is
exclusive. A sparse hole has no location at all and reports zero for both, which
is unambiguous because nothing real is ever at zero — the boot sector is there.

Fragments tile the stream with no gaps, so a byte range of the file maps onto the
disk by walking them. Sparse holes are reported rather than dropped, because
dropping one would silently shift every later fragment's position in the stream.
The last fragment is clamped to the stream's real size, so allocation slack at
the tail of the final cluster is not reported as content.

Because the layout comes from the stream the handle was opened on, an alternate
data stream maps with no extra work:

```go
ads, err := file.OpenStream("Zone.Identifier")
if err != nil {
    log.Fatal(err)
}
frags, err := ads.Fragments()
```

A resident stream, whose content lives inside the MFT record, reports a single
fragment with `Resident` set and `StartOffset` pointing at those bytes. Read it
through `(*File).ReadAt` rather than off the disk directly: the record carries
update sequence fixups, so the last two bytes of each sector hold the record's
sequence number rather than content.

`IsFragmented` reports whether the stream is split across more than one region of
the disk. A hole is not fragmentation — a file stored in one run with a hole
punched in it is not scattered across the disk.

For a compressed stream the data runs describe compression units rather than
decompressed bytes, so the fragments describe physical allocation only. Gate on
`IsCompressed` before treating fragment offsets as stream offsets.

A map that does not place the whole stream on the volume still comes back, as
the run list gives it, together with an error matching
`ErrIncompleteFragments`. The error also carries the cause:
`ErrStreamUnaddressable` when the runs end before the stream's declared size,
`ErrInvalidCluster` when a run reaches past the volume's last cluster (the
bytes there belong to whatever follows the volume on the disk), and
`ErrInvalidDataRun` when a run's length overflows the stream's offsets, which
ends the map at that run.

```go
frags, err := file.Fragments()
if errors.Is(err, libntfs.ErrIncompleteFragments) {
    // frags is what the run list says; it does not place the whole stream.
}
```

`(*Volume).AttributeFragments` does the same for any attribute, which is how to
map streams that are not reachable as a `File` — `$Bitmap`, `$Secure:$SDS`,
`$UsnJrnl:$J`.

## Extended Attributes and Reparse Points

Extended attributes are where the Windows Subsystem for Linux keeps POSIX
metadata that no Windows tool surfaces: `LXATTRB` holds mode, owner, and the
POSIX timestamps, `LX.<NAME>` or `LXXATTR` holds user extended attributes, and
`$LXUID`, `$LXGID`, and `$LXMOD` carry those fields for files created by WSL1.

```go
eas, err := file.ExtendedAttributes()
if err != nil {
    log.Fatal(err)
}

for _, ea := range eas {
    fmt.Printf("%s: %d bytes (need-EA: %v)\n", ea.Name, len(ea.Value), ea.NeedEA())
}
```

A `$EA` is frequently non-resident, and is read through its data runs when it is.
`ParseExtendedAttributes` and `ParseEAInformation` need no volume, so attribute
bytes carved out of a standalone `$MFT` parse the same way.

A reparse point turns an ordinary directory entry into a redirection. `Target`
resolves the ones that name a path — symbolic links, mount points (junctions),
and WSL symlinks — and reports `ok == false` for the tags that do not, such as
deduplication, WOF-compressed files, and cloud placeholders:

```go
reparse, err := file.ReparsePoint()
if err != nil {
    log.Fatal(err)
}

if reparse != nil {
    if target, _, ok := reparse.Target(); ok {
        fmt.Printf("%s -> %s\n", reparse.TagName(), target)
    } else {
        fmt.Printf("%s (%d bytes of opaque data)\n", reparse.TagName(), len(reparse.Data))
    }
}
```

Both buffer shapes are handled: Microsoft-owned tags, whose data follows the
header directly, and third-party tags, which carry a 16-byte owner GUID first.
`Data` holds the tag-specific bytes with the header and any GUID stripped.

libntfs does not follow reparse points. A directory carrying one is reported as a
directory, and `ReadDir` lists its own index rather than the target's. A file
whose reparse point keeps its content elsewhere has its unnamed stream refused;
see [Reading and writing file content](#reading-and-writing-file-content) for
which tags do.

### WSL POSIX metadata

`LinuxAttributes` decodes what WSL stores in those extended attributes into
typed fields:

```go
attrs, err := file.LinuxAttributes()
if err != nil {
    log.Fatal(err)
}

if attrs != nil {
    fmt.Printf("%s %d:%d  %s\n",
        attrs.ModeString(), attrs.UID, attrs.GID, attrs.ModifyTime)
}
```

This is metadata no Windows tool surfaces and no NTFS structure otherwise
records. The POSIX timestamps are tracked separately from the NTFS ones in
`$STANDARD_INFORMATION` and can disagree with them, which is occasionally the
interesting part.

WSL2 writes one `LXATTRB` attribute; WSL1 wrote the same fields as separate
`$LXUID`, `$LXGID`, `$LXMOD`, and `$LXDEV` attributes. Both are read, and
`FromLegacyAttributes` reports which. A POSIX zero timestamp reads as the zero
time rather than 1970, so an absent timestamp does not become a 1970 entry in a
timeline.

POSIX extended attributes — the `user.*` and `security.*` names `getfattr` shows
— are stored apart from those:

```go
xattrs, err := file.LinuxExtendedAttributes()
if err != nil {
    log.Fatal(err)
}

for _, x := range xattrs {
    fmt.Printf("%s = %q\n", x.Name, x.Value)
}
```

Most files have none, so an empty result is the normal case rather than a
failure. If one is damaged, the others are returned with an error matching
`ErrInvalidExtendedAttribute`.

Microsoft documents neither of the two forms libntfs reads:

- WSL2 stores one set on a Windows drive as an NTFS extended attribute of its
  own, `LX.USER.ORIGIN` for `user.origin`. This is checked against a file WSL2
  wrote. NTFS keeps these names in capitals, so libntfs gives them in lower case,
  and any capitals the name had are lost.
- `LXXATTR` packs several into one attribute. Its layout is inferred and has not
  been checked against a file WSL wrote. Every field is bounds-checked, so a wrong
  layout should surface as an error, but validate it against your own data before
  relying on it.

## USN Change Journal

The journal records every create, delete, rename, and write, which makes it the
densest activity timeline on a volume. Read it from a volume:

```go
err := vol.EachUSNRecord(func(r *libntfs.USNRecord) error {
    fmt.Printf("%d\t%s\t%s\t%v\n",
        r.USN, r.Timestamp.Format(time.RFC3339), r.Name, r.ReasonNames())
    return nil
})
```

`$J` is routinely gigabytes, so the volume walk reads it in chunks and skips the
sparse region at its front using the stream's data runs rather than scanning
through it.

An extracted `$J` file parses with no volume at all:

```go
data, err := os.ReadFile("$J")
if err != nil {
    log.Fatal(err)
}

err = libntfs.EachUSNRecord(data, func(r *libntfs.USNRecord) error {
    if r.Reason&libntfs.USNReasonFileDelete != 0 {
        fmt.Printf("deleted: %s (entry %d)\n", r.Name, r.FileReference)
    }
    return nil
})
```

Zero bytes, which are the journal's sparse front and the padding at the end of
each page, are passed over. So are bytes that do not parse as a record, so a
partially damaged journal still yields the records around the damage. A read
that fails, or a run list that ends before the journal does, is different: the
volume walk stops there and returns a `*StreamError` naming the stretch, after
delivering every record before it. Up to v0.3.6 it stopped and returned nil.
Version 4 extent records carry no timestamp or file name and report that rather
than inventing one.

To account for every byte, use `EachUSNRecordWithConfig`, in either form. Its
`OnSkip` is called once per *stretch*: bytes that hold no record, from where
the damage starts to the next record, the next zero bytes, or the end of the
journal. It receives the stretch's offset and length, so a caller can name the
lost range of USNs:

```go
err := vol.EachUSNRecordWithConfig(ctx, libntfs.USNWalkConfig{
    OnSkip: func(offset, length int64, reason libntfs.SkipReason, err error) error {
        log.Printf("$J bytes %d..%d lost (%s): %v", offset, offset+length, reason, err)
        return nil // An error here stops the walk and is returned unchanged.
    },
}, fn)
```

With `StopOnReadError`, the walk returns the first stretch's `*StreamError`,
after delivering every record before it, so a nil return means every byte of
the journal was a delivered record or zero. `OnSkip` is called between records,
in journal order, and never with `StopOnReadError` set. A stretch takes the
reason of its first bytes:

| Reason | What starts the stretch | `err` matches |
|---|---|---|
| `SkipReadError` | A read that failed; it is retried a cluster at a time, so the stretch covers only the clusters that would not read | `*IOError` |
| `SkipUnaddressable` | The run list ends before the journal's size, or a run reaches past the volume | `ErrStreamUnaddressable` or `ErrInvalidCluster` |
| `SkipCorruptRecord` | Bytes that are not zero and do not parse as a record | `ErrInvalidUSNRecord` |
| `SkipTruncatedRecord` | A record the end of the journal cuts off | `ErrInvalidUSNRecord`, `io.ErrUnexpectedEOF` |

`err` is always a `*StreamError` carrying the offset, length and reason. The
buffer form reads nothing, so only the last two reasons occur there.

`$J` on a real volume is one of the longest reads here, so both walks have an
`EachUSNRecordContext` variant that stops on cancellation and returns the
context's error. Records already handed to the callback stay handed over.

`USNRecord` carries JSON tags, so journal evidence serialises directly with no
parallel DTO:

```json
{
  "usn": 4660,
  "file_reference": 42,
  "file_sequence": 7,
  "parent_reference": 5,
  "parent_sequence": 3,
  "timestamp": "2025-06-01T12:00:00Z",
  "reason": 8192,
  "name": "evidence.txt"
}
```

`FileReference` and `ParentReference` are record numbers with the sequence
number split out beside them, matching `NTFSFile.SequenceNumber` and
`NTFSFile.ParentSequence` in a volume report, so a report and the journal can be
joined on the pair.

## Transaction Log ($LogFile)

`$LogFile` records the metadata operations NTFS was about to perform. It is finer
grained than the USN journal — it captures the individual attribute writes behind
each change — and being circular, it covers a short window in far more detail
than anything else on the volume.

Start with the restart area, which says how recent the log's contents are:

```go
restart, err := vol.LogRestartArea()
if err != nil {
    log.Fatal(err)
}

fmt.Printf("current LSN %d, %d bytes of log, opened %d times\n",
    restart.CurrentLSN, restart.FileSize, restart.RestartOpenCount)
```

Two copies are written, in the first two pages. The second is used when the first
cannot be read, which is exactly the redundancy NTFS keeps them for.

Then walk the records:

```go
err := vol.EachLogRecord(func(r *libntfs.LogRecord) error {
    if !r.IsClientRecord() {
        return nil // A client restart marker, not an operation
    }
    fmt.Printf("LSN %d  txn %d  %s / %s  vcn %d\n",
        r.LSN, r.TransactionID,
        r.RedoOperationName(), r.UndoOperationName(), r.TargetVCN)
    return nil
})
```

An extracted `$LogFile` parses with no volume at all, the same way `$J` does:

```go
data, err := os.ReadFile("$LogFile")
if err != nil {
    log.Fatal(err)
}

err = libntfs.EachLogRecord(data, func(r *libntfs.LogRecord) error { ... })
```

Two things are worth knowing before building on this.

**The log is circular.** It holds the most recent operations and overwrites the
oldest, so records arrive in whatever order the ring currently holds rather than
oldest-first, and records that survive only in the copies of recent pages the
log keeps ahead of its ring come last. Sort by `LSN` for a timeline.

**libntfs reads the log; it does not replay it.** `RedoData` and `UndoData` are
handed over as NTFS wrote them — for an `UpdateResidentValue`, the attribute
bytes after and before the change. Interpreting them depends entirely on the
operation, and reconstructing file content from redo data, undoing to a
consistent state, and replaying transactions are deliberately out of scope.

Records split across a page boundary are reassembled, including the one that
runs off the ring's last page on to its first. The log's data area is one
logical byte stream chopped into fixed-size pages, each with its own header and
update sequence, so a record can start near the end of one page and finish in
the next. Each record is delivered once: a record's LSN says where it lies, and
the walk delivers it only from there, or from a copy of its page when the ring
no longer holds it.

**Walking it whole.** A healthy log, being circular, holds bytes that do not
parse: stale bytes after each page's last record, and the end of a record whose
start the ring overwrote. The walk follows the layout the log file service
writes, checked on nine logs Windows wrote, so it tells those from a record the
log has lost. `EachLogRecordWithConfig` takes the same two options as the other
walks:

```go
err := vol.EachLogRecordWithConfig(ctx, libntfs.LogWalkConfig{
    OnSkip: func(offset, length int64, reason libntfs.SkipReason, err error) error {
        fmt.Printf("lost %d bytes of $LogFile at %d: %s: %v\n", length, offset, reason, err)
        return nil
    },
}, func(r *libntfs.LogRecord) error {
    return nil
})
```

`OnSkip` is called once for each stretch of the log that held, or may have
held, a record the walk cannot deliver: a page that will not read
(`SkipReadError`) or lies past the run list (`SkipUnaddressable`), a page whose
update sequence fails (`SkipTornRecord`), a page whose records are not where
their LSNs and header say, or that the newest session should have written but
did not (`SkipCorruptRecord`), and a record cut short (`SkipTruncatedRecord`).
`StopOnReadError` returns the first stretch as a `*StreamError` instead, after
every record before it, so a nil return means every record the log holds was
delivered whole. Either option refuses at once, with `ErrInvalidLogRestartArea`,
a log whose restart area cannot be read or does not describe its ring. The
default walk passes over stretches but still returns a `*StreamError` for a
read that fails or a run list that ends before `$LogFile` does; up to v0.3.6 it
stopped there and returned nil.

Some damage reads exactly as a healthy log does, and the `LogWalkConfig`
documentation lists it: for example, pages at the far end of what the log has
written that read as never written look like pages it never reached.

### Transactions

A single user-visible action is several log records sharing a transaction ID, and
reading them individually loses the fact that they belong together.
`GroupLogTransactions` restores it:

```go
var records []*libntfs.LogRecord
err := vol.EachLogRecord(func(r *libntfs.LogRecord) error {
    records = append(records, r)
    return nil
})

for _, t := range libntfs.GroupLogTransactions(records) {
    fmt.Printf("txn %d  lsn %d..%d  committed=%v  %v\n",
        t.ID, t.FirstLSN, t.LastLSN, t.Committed, t.Operations())
}
```

`Committed` and `Forgotten` say how a transaction ended. Neither being set means
the log's window does not contain the end of it, which for the oldest
transactions in a circular log is the normal case rather than a sign of
interrupted work.

### Naming what a record touched

A log record does not carry the file it operated on. NTFS names a file once, when
it opens an attribute, records that in the open attribute table, and every later
record carries only an offset into that table. Read without it, a log is a list
of operations with no subject: `UpdateResidentValue on attribute 0x18`.

NTFS periodically dumps that table into the log so recovery can rebuild it, which
is what makes this recoverable from the log alone:

```go
table, err := vol.LogAttributeTable()
if err != nil {
    log.Fatal(err)
}

err = vol.EachLogRecord(func(r *libntfs.LogRecord) error {
    entry, ok := table.Resolve(r)
    if !ok {
        return nil // The log wrapped past the dump covering this attribute
    }
    fmt.Printf("LSN %d  %s  ->  MFT entry %d %s\n",
        r.LSN, r.RedoOperationName(), entry.RecordNumber, entry.AttributeTypeName())
    return nil
})
```

`entry.Name` carries the stream name where there is one — `$I30` on a directory
index, `$SDS` on `$Secure`, `$Q` on `$Quota` — taken from the
`AttributeNamesDump` written with the same checkpoint. A slot freed after one
checkpoint is reused by the next, so a name never passes to the attribute that
took its slot later. On two Windows 10 volumes this resolved over 99% of the
records that name an attribute.

The entry layout is not from a published specification. It was derived from a
real volume and cross-checked field by field; the reasoning is recorded in
[logtable.go](logtable.go) so it can be argued with. Two fields per entry remain
unidentified and are deliberately not exposed — `Raw` carries the whole entry for
anyone who wants to go further.

`ParseLogRestartTable` gives the same treatment to the dirty page and transaction
tables, whose per-entry layouts libntfs does not decode: the header is parsed and
the entries handed over raw, with `EntrySize` saying how to slice them.

One shape to know about: an `AttributeNamesDump` is a table dump but *not* a
restart table — its data is a bare run of names with no table header. `IsTableDump`
covers both; `IsRestartTableDump` and `RestartTable` exclude it, and
`AttributeNames` reads it.

## Error Handling

libntfs uses standard wrapping semantics so errors.Is and errors.As work
reliably.

```go
import (
    "errors"
    "fmt"

    "github.com/aoiflux/libntfs"
)

f, err := vol.OpenPath("/Windows/System32/nope.dll")
if err != nil {
    if errors.Is(err, libntfs.ErrFileNotFound) {
        // caller-level not-found logic
    }

    var pErr *libntfs.PathError
    if errors.As(err, &pErr) {
        fmt.Printf("op=%s path=%s component=%s\n", pErr.Op, pErr.Path, pErr.Component)
    }
}

_ = f
```

Damaged structures are reported rather than fatal. `ErrCorruptIndex` and
`ErrTruncatedRecord` both wrap `ErrInvalidIndex`, so a caller can match the
specific cause or the whole family:

```go
entries, err := dir.ReadDir()
if errors.Is(err, libntfs.ErrInvalidIndex) {
    // entries still holds whatever survived; see PartialDirError above.
}
```

A record that cannot be had says why. Every error from `GetMFTEntry` is an
`*MFTError` naming the record. It matches `ErrMFTEntryBlank`, `ErrMFTEntryBAAD`
or `ErrMFTEntryUnaddressable`, which all wrap `ErrInvalidMFTEntry`, or
`ErrUpdateSequence` for a torn record, or it carries the `*IOError` of a failed
read. `MFTDataRunsError` matches `ErrInvalidMFTRuns`. When the `$MFT` run list
maps less than the `$MFT` declares, it also matches `*MFTRunCoverageError`,
whose `Addressable` and `Declared` bound the records no read reaches.

`Volume.Open` opens a live record that nothing names, as Windows leaves records
12 to 15, under its record number, the last part of the path `WalkFiles` gives
it. `File.GetFileName` still returns `ErrAttributeNotFound`, so the stand-in can
be told from a name. It refuses an extension record with no usable name with
`ErrExtensionRecord`. An extension record that has a name does open, but holds
only part of a file, so pass over any record whose `BaseRecordRef` is not 0 when
opening every record of a walk.

A record that parses but is not whole says so too. `AttributeListError`
matches `ErrIncompleteAttributeList`, and also `ErrForeignExtensionRecord` when
an extension record its list names belongs to another file. The error describes
the first few failures and counts the rest, but `errors.Is` and `errors.As` find
every kind that occurred.
`GetStandardInformation` returns `ErrAttributeNotFound` only when the record has
no `$STANDARD_INFORMATION`; one that is non-resident or too short matches
`ErrInvalidStandardInformation`, which wraps `ErrInvalidAttribute`, and so does
the error `File.SecurityDescriptor` returns for it.

A read never comes back short in silence. A data run that points past the end
of the image fails with an `*IOError` matching `io.ErrUnexpectedEOF`, not
`io.EOF`, so `ReadAll` and `ReadAt` cannot mistake a truncated image for the
end of the file. A file whose runs end before its declared size fails there
with `ErrStreamUnaddressable`, compressed or not, rather than reading as a
shorter file. An attribute value, such as a directory's `$BITMAP:$I30` or a
non-resident `$SECURITY_DESCRIPTOR`, is read whole or not at all, and fails the
same way.

Nothing is read from outside the volume. A run, a cluster range passed to
`ReadClusters`, or an MFT record that reaches past the volume's last cluster
fails with `ErrInvalidCluster` (`ErrMFTEntryUnaddressable` for the record)
instead of returning bytes that belong to whatever follows the volume on the
disk. `Volume.ReadAt` is the exception: it reads the raw volume at any offset
on purpose. A fragment map that cannot place the whole stream matches
`ErrIncompleteFragments`.

Nothing is written outside the volume either. `WriteDataRuns` and
`File.WriteAt` check the whole write before writing any of it, and refuse it
with the same errors a read would give; `Volume.WriteAt`, like `Volume.ReadAt`,
works on the raw volume on purpose.

A read does not take a stream for the file's content when it is not.
`ErrContentElsewhere` marks a file whose content is elsewhere, and
`ErrWOFCompressed` a WOF-compacted one whose content cannot be had from the
volume. `ErrInvalidWOFStream`, which wraps it, marks one whose compressed data
is damaged. A file whose `$REPARSE_POINT` cannot be read fails with that read's
error, since its reparse point may have been one that moves the content.
`ErrDataStreamLost` marks a file whose record has lost its unnamed stream, which
would otherwise read as empty or as an alternate stream. Bytes past the valid
data length read as zero rather than as what is on the disk.

A stream walk that loses part of its stream returns a `*StreamError` with the
stream, the byte offset and length of what was lost, and a `SkipReason`. A
security descriptor that `$SII` lists but `$SDS` does not yield is a
`*SecurityDescriptorError`, and `ErrInvalidSecurityIndex` means `$SII` itself
cannot be used.

The read-only sentinels nest like the index ones. `ErrReadOnlyMode`, returned by a
volume opened read-only on purpose, wraps `ErrReadOnlyVolume`, which is what a
volume whose handle simply cannot write returns. Match `ErrReadOnlyVolume` to
catch any refused write, `ErrReadOnlyMode` to catch only the deliberate one. See
[Read-Only and Write Modes](#read-only-and-write-modes).

## Platform Notes

Raw volume access usually requires elevated privileges.

Windows:

- Run terminal as Administrator
- Use paths like `\\.\C:` or `\\.\PhysicalDrive0`

Linux:

- Use block-device paths like `/dev/sda1`
- Prefer read-only/forensic-safe workflows

You can also use disk image files directly on all platforms.

> [!WARNING]
> On any platform, open evidence with `OpenReadOnly`. A device or image handle
> opened for writing is an `io.WriterAt`, and `Open` promotes one to a writable
> volume without asking.

## Examples

| Example | What it does |
|---|---|
| [basic](examples/basic) | Open volume, show metadata, list root directory |
| [traverse](examples/traverse) | Recursive traversal and size statistics |
| [extract](examples/extract) | Extract a file from NTFS to local output |
| [windows_drive](examples/windows_drive) | Windows-focused raw-drive workflow |
| [bench](examples/bench) | End-to-end traversal and sampled read throughput benchmark |
| [finfo](examples/finfo) | Structured metadata for a specific file path (offsets, size, fragments, timestamps) |
| [attrinfo](examples/attrinfo) | Extended attributes and reparse point for a path or MFT entry, with a recursive hunt for WSL metadata and links |
| [overwrite](examples/overwrite) | Guarded in-place overwrite at logical file offsets with user-supplied end-bound checks |
| [mftdump](examples/mftdump) | MFT record timeline from either a standalone `$MFT` file or a full volume |
| [streams](examples/streams) | Data streams and access control for a path or MFT entry, with alternate-stream hunting and extraction |
| [usnjrnl](examples/usnjrnl) | USN change journal timeline from a volume or an extracted `$J` |
| [logdump](examples/logdump) | `$LogFile` transaction log from a volume or an extracted `$LogFile`, with operation filtering, LSN sorting, and transaction grouping |
| [report](examples/report) | JSON report of the volume's files, optionally limited to the first N |

See [examples/README.md](examples/README.md) for how to use each. Run one with:

```bash
cd examples/basic
go run . <ntfs_volume_or_image>
```

## Performance Notes

- MFT cache reduces repeated metadata reads
- Internal buffer pooling reduces allocation pressure
- Concurrent readers are supported by design

## Development

Run checks:

```bash
go test ./...
go vet ./...
```

The attribute parsers are fed bytes lifted straight off a disk image, which in a
forensic context is untrusted input by definition. Each has a fuzz target:

```bash
go test -run '^$' -fuzz FuzzParseExtendedAttributes -fuzztime 60s
go test -run '^$' -fuzz FuzzParseReparsePoint -fuzztime 60s
go test -run '^$' -fuzz FuzzParseDataRuns -fuzztime 60s
```

Thirty-eight targets cover every parser fed image bytes; `go test -list 'Fuzz.*' .`
lists them. CI replays every seed and every committed crasher under
`testdata/fuzz` as ordinary subtests on each push, on Linux, Windows and macOS.
The Fuzz workflow (`.github/workflows/fuzz.yml`) fuzzes every target, 10 minutes
each by default, when run by hand, and carries the generated corpus between
runs.

The directory-listing path is covered end to end, since a panic anywhere along
it ends a whole-volume walk: `FuzzParseMFTRecord` and
`FuzzParseFileNameAttribute` for the records and names a listing is built from,
`FuzzParseIndexRoot`, `FuzzParseIndexEntries`,
`FuzzParseIndexEntriesRecoverDeleted` and `FuzzParseIndexRecord` for the index
structures themselves.

`FuzzDirEntryAccumulator` is the odd one out: it takes already-parsed index
entries rather than image bytes, and asserts that the positions the directory
listing records for deduplication always address a live entry. That invariant
is not reachable from any parser input, which is exactly why it needs a target
of its own.

`Report()` is covered by a golden-file test, since its JSON is the library's
widest output surface:

```bash
go test -run TestReportGolden           # compare against testdata/report.golden.json
go test -run TestReportGolden -update   # rewrite it after an intended change
```

Most tests build NTFS structures byte by byte, which proves the parsers against
bytes libntfs itself wrote. That is not enough on its own: a parser and its
fixtures can share a wrong assumption indefinitely and agree with each other the
whole time. Two bugs found this way were invisible to the synthetic suite —
every directory on a real volume was reported as a file, and index-slack recovery
emitted phantom deleted files with mojibake names.

So point the tests at a real volume image. Any raw NTFS image will do, since
these tests assert invariants rather than filenames:

```bash
LIBNTFS_TEST_IMAGE=/path/to/ntfs.dd go test -run TestCorpus ./...
```

They check that `ReadDir`'s directory flag agrees with the MFT record for every
entry, that every file's fragments tile its stream exactly and land inside the
volume, that the first and last byte of every file read back and one past the end
reports EOF, that `Report` and the directory walk agree on what exists, that
`$Secure` resolves, and that walking every MFT record is clean.

An image [fsagen](https://github.com/aoiflux/fsagen) wrote can also be checked
against what is on it. fsagen keeps its run records in `<image>.fsagen`, and
when they are there, `TestCorpusMatchesFsagenSums` reads every file and stream
their `SHA256SUMS` lists and compares the SHA-256, then checks that every live
file a strict walk delivers is listed:

```bash
fsagen --manifest scene.yaml --image scene.img --image-fs ntfs --partition none
LIBNTFS_TEST_IMAGE=scene.img go test -run TestCorpus ./...
```

fsagen writes NTFS as mkntfs does, so this checks libntfs against a known
answer, not against what Windows writes.

A volume with WOF-compacted files checks their decoding too:
`TestCorpusReadsWOFFiles` reads them whole, up to 4 GiB of content, and
`TestCorpusWOFHashes` compares those listed in a `wof-sha256.txt` in the volume's
root, which `make_corpus.ps1` writes before Windows compresses them. On Windows,
the XPRESS decoder is also compared with the one in ntdll.

For the fixture-specific tests — named files carrying one of each shape,
including WSL metadata — generate the small purpose-built volume instead, from an
**elevated** PowerShell prompt:

```powershell
.\testdata\make_corpus.ps1
```

The script creates a VHD, formats it NTFS, writes the fixtures — fragmented,
sparse, compressed, WOF-compacted, and resident files, an alternate data stream,
a symlink, a junction, a deleted entry, and WSL metadata if a distribution is
installed — and copies the raw volume out to `testdata/ntfs-corpus.img.gz`, which
git ignores. On Linux, `mkntfs` produces an equivalent image without elevation, but that is ntfs-3g
writing the structures rather than Windows, which is the point of the fixture.

## Project Status

Beta. Core parsing functionality is implemented and tested, with ongoing
hardening around edge cases and malformed metadata.

## License

MIT. See [LICENSE](LICENSE).
