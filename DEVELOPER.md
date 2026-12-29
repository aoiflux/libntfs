# Developer Guide

## Building the Library

```bash
# Clone the repository
git clone https://github.com/aoiflux/libntfs
cd libntfs

# Run tests
go test -v ./...

# Run benchmarks
go test -bench=. -benchmem

# Build examples
cd examples/basic
go build
```

## Architecture Overview

### Core Components

1. **Volume** (`volume.go`)
   - Main entry point for NTFS access
   - Manages boot sector parsing
   - Handles MFT initialization
   - Provides thread-safe access via `sync.RWMutex`
   - Maintains MFT entry cache
   - Binds the read and write handles: `Open` promotes an `io.WriterAt`,
     `OpenReadOnly` wraps the reader so it cannot be asserted back to one
   - `bytesInVolume` is the one check that a cluster range lies inside the
     volume. `readRun` (under `ReadDataRuns`), `ReadClusters`,
     `mftEntryVolumeOffset` and the fragment map all use it, so nothing past
     the volume's last cluster is read or mapped as the volume's, and
     `writeExtents` (under `WriteDataRuns`) uses it too, so nothing is written
     there. `Volume.ReadAt` and `Volume.WriteAt` stay raw on purpose

2. **MFT** (`mft.go`)
   - Parses MFT entries; every failure is an `*MFTError` naming the record and
     matching a sentinel (`ErrMFTEntryBlank`, `ErrMFTEntryBAAD`,
     `ErrMFTEntryUnaddressable`, `ErrUpdateSequence`) or carrying the `*IOError`
   - Handles update sequence arrays (fixups); `ApplyFixup` and `ProtectFixup`
     are the exported codec
   - Merges `$ATTRIBUTE_LIST` extension records, matching by attribute ID, and
     reports what it could not merge on the entry (`AttributeListError`).
     `listFailures` bounds that error, since records can share one forged list:
     it describes the first few failures and the first of each kind, and counts
     the rest. A new error callers can test for belongs in its table.
     `extensionOwnerError` merges only a record whose header names the file
     back, with the sequence number too while the file is in use; any other is
     another file's (`ErrForeignExtensionRecord`)
   - Implements data run resolution
   - Provides MFT entry caching
   - `volume.go` bootstraps the `$MFT` in two steps: the base record's runs
     first, then its `$ATTRIBUTE_LIST` read through them, then the coverage
     check against the declared size
   - `mftbitmap.go` loads the `$MFT`'s own `$BITMAP` on first use; it is the
     only authority on whether a record is live. `recordLost` is the one rule
     for code that is not a walk (`ReadDir`'s size check and the parent-link
     fallback): ask the bitmap, and without one presume a blank or
     unaddressable record was never written

3. **Attributes** (`attributes.go`)
   - Parses resident and non-resident attributes
   - Handles data run parsing; `DecodeRunlist` and `EncodeRunlist` are the
     exported codec
   - Supports all standard NTFS attribute types
   - Parses complex structures like $INDEX_ROOT
   - `readAttributeValue` reads a value whole or returns an error; it never
     hands back fewer bytes than the attribute declares

4. **File** (`file.go`)
   - Provides file and directory operations
   - Implements Read/ReadAt interfaces
   - Directory traversal and listing; every way a listing can be short (index
     damage, an unresolvable size, a parent-link fallback loss) is joined into
     one `PartialDirError`
   - Path-based file access

5. **Binary** (`binary.go`)
   - Low-level binary parsing utilities
   - Little-endian integer reading
   - UTF-16 string conversion
   - FILETIME conversion over the full range (`FiletimeToTime`, `TimeToFiletime`)

6. **Paths and walks** (`path.go`, `walk.go`)
   - Reconstructs a path from an MFT record by following parent references
   - Builds the whole-volume parent index shared by `WalkFiles` and `Report`
   - Owns the `/$ORPHAN` fallback, the cycle check, and the depth bound
   - Every MFT walk delivers through one `mftWalk.deliver`, sequential and
     parallel alike: it passes over a failed record, or with
     `StopOnReadError`/`OnSkip` classifies a live one into a `SkipReason` and
     refuses or reports it. A new walk should go through `walkMFT`, not loop
     over `GetMFTEntry` itself
   - `mftWalkView` says what a walk hands on, and so what else it accounts
     for: `pathOf` makes a lost `$FILE_NAME` damage, and `toCaller` makes a
     live file's lost `$STANDARD_INFORMATION` a `SkipPartialRecord`. The
     public walks set `toCaller`; the library's own (the parent-link fallback,
     `VerifyReparseIndex`) read only the attributes they need and leave it
     unset, so a lost timestamp cannot fail them. `fragmentsLost` is set only
     by reports, which hand each file's fragment map on: `reportFragments` is
     the one place that map is built, for the entry and for the check
   - `File.ReadAt` treats runs that end before the declared size as a loss
     (`runsEndError`, `ErrStreamUnaddressable`), never as the end of the file

7. **Indexes** (`index.go`)
   - Reads any index B-tree node by node: `ReadIndexRoot`, `ReadIndexBlock`,
     `IndexBitmap`, `WalkIndex`
   - Index VCNs count clusters, or 512-byte units when a block is smaller than
     a cluster

8. **Collation** (`upcase.go`)
   - `$UpCase` table, `DefaultUpCase`, `Volume.UpCase`, ULONG(S) collation

9. **Strict mode** (`strict.go`)
   - Checks run only when `Options.Strict` is set, plus `VerifyReparseIndex`
   - Every failure is a `*StrictError` naming record, index and VCN, including
     the `$MFT` run-list and coverage checks in `volume.go`, the
     attribute-list check in `file.go` and the compression-unit check in
     `compression.go`
   - Walks are not configured by `Options.Strict`; they take
     `WalkConfig.StopOnReadError` per call

10. **Compression** (`compression.go`, `wof.go`, `wofread.go`, `huffman.go`,
   `xpress.go`, `lzx.go`)
   - LZNT1 decoding per compression unit; the unit field is a log2 shift,
     bounded before it is taken
   - `compressionUnitError` is the one verdict `ReadAt`, `ReadSupport` and
     `Streams` share
   - WOF (CompactOS) is detected from the reparse point. `readWOF` decodes the
     chunks a read needs from `WofCompressedData`, which stays readable itself
   - `newWOFSource` checks, without a read, that a declared size's offset table
     could fit in the stream; nothing may be allocated from that size before it
   - XPRESS follows [MS-XCA] and LZX follows [MS-PATCH] as WIM archives use it,
     with x86 call translation always on. Both were written from the format's
     description: wimlib and ntfs-3g-system-compression are copyleft, so their
     code must not be copied or translated here
   - A chunk decodes to exactly its content's length or fails with
     `ErrInvalidWOFStream`; disk errors keep their own type
   - A WOF file that reads still takes no write: `WriteAt` asks `writeError`,
     not `blockingError`
   - A `File` keeps the last chunk a read used part of, which any write to the
     volume (`Volume.writes`) invalidates
   - `resolveContent` (`content.go`) is the one verdict on where a file's
     content is: an unnamed stream lost from the record (`dataStreamLost`),
     WOF, dedup, HSM, SIS, container-layer and placeholder reparse points, the
     offline and recall-on-data-access file attributes, and an unreadable
     reparse point. `ReadAt`, `ReadAll`, `WriteAt`, `ReadSupport`, `Streams`
     and reports all take it from there, so they cannot disagree; a refused
     file with no unnamed stream (`contentStreamMissing`) never falls back to
     a named one
   - `File.ReadAt` reads below the valid data length (`readStored`) and
     zero-fills past it (`readUnwritten`) without reading the disk;
     `readAttributeValue` does the same for attribute values

11. **Writes** (`write.go`)
   - The only file that can modify a volume
   - Every entry point passes through `checkWritable`, so read-only mode and a
     non-writable handle are refused in one place
   - `writeExtents` places a whole write on the volume before `WriteDataRuns`
     writes any of it, so a refused write changes nothing
   - Nothing in the read API calls into it; keep it that way

12. **Stream walks** (`streams.go`, `usn.go`, `logfile.go`, `logring.go`, `secure.go`)
   - `readStreamChunks` is the one chunked reader for `$J`, `$LogFile` and
     `$SDS`. A failed chunk is retried a cluster (or log page) at a time, and
     each piece that will not read, or lies past the run list, goes to a `lose`
     callback with a `SkipReason`. A new stream walk should use it rather than
     loop over `ReadAt`, so that no walk ends early with nil
   - `usnWalk` turns what `$J` loses into stretches for `USNWalkConfig`
   - `$Secure` is read once into a `securityTable`. `$SII` is the authority on
     which security IDs exist; a listed ID that the scan of `$SDS` did not
     yield is read from where `$SII` places it, then from its mirror 256 KiB
     away, and only then counted as damaged
   - `logWalk` (`logring.go`) walks `$LogFile` by the layout the log file
     service writes, set out at the top of the file: a record's LSN gives its
     offset and round, page headers name where records end, and the restart
     area's current LSN names the newest record. The default walk and the
     `LogWalkConfig` options place records with the same code; they differ in
     what `report` does with a stretch, and a default walk stops at a page that
     will not read. Each rule was checked on nine logs Windows
     wrote; a change to one must pass `TestCorpusLogWalkIsWhole` on real logs,
     since the fixtures only hold what the tests' own builder writes
   - Only a log with no readable restart area falls back to
     `eachLogRecordByPageScan`, which reads each page for whatever parses, and
     a walk given either option refuses such a log instead
   - `LogAttributeTable` (`logtable.go`) applies table dumps in LSN order and
     pairs each names dump with its table dump by `ClientPreviousLSN`, since a
     circular log returns its records in ring order

## Thread Safety

All public APIs are thread-safe:

- **Volume-level operations**: Protected by `Volume.mu` (RWMutex)
- **MFT cache**: Protected by `Volume.mftCacheMu` (RWMutex)
- **Buffer pool**: Uses `sync.Pool` for lock-free buffer management
- **Concurrent reads**: Multiple goroutines can read simultaneously

### Example: Concurrent File Reading

```go
volume, _ := libntfs.Open(disk)
defer volume.Close()

var wg sync.WaitGroup
files := []string{"/file1.txt", "/file2.txt", "/file3.txt"}

for _, path := range files {
    wg.Add(1)
    go func(p string) {
        defer wg.Done()
        file, err := volume.OpenPath(p)
        if err != nil {
            return
        }
        data, _ := file.ReadAll()
        // Process data...
    }(path)
}

wg.Wait()
```

## Performance Optimization

### MFT Caching

The library caches up to 1000 MFT entries by default. Adjust via:

```go
// In constants.go
const DefaultMFTCacheSize = 5000  // Increase for better performance
```

### Buffer Pooling

Reusable buffers reduce GC pressure. The library uses `sync.Pool` internally.

### Data Run Reading

Data runs are read in cluster-aligned chunks for efficiency. For large files:

```go
// Read in chunks
buf := make([]byte, 1024*1024)  // 1 MB buffer
for {
    n, err := file.Read(buf)
    if err == io.EOF {
        break
    }
    // Process chunk...
}
```

## Error Handling

The library uses typed errors for better error handling:

```go
file, err := volume.OpenPath("/path/to/file")
if err != nil {
    if errors.Is(err, libntfs.ErrFileNotFound) {
        // Handle file not found
    } else if errors.Is(err, libntfs.ErrNotDirectory) {
        // Handle not a directory
    } else {
        // Other error
    }
}
```

## Testing

### Unit Tests

```bash
go test -v ./...
```

### Benchmarks

```bash
go test -bench=. -benchmem -cpuprofile=cpu.prof
```

### Integration Tests

For integration tests, you'll need a test NTFS volume:

```go
func TestIntegration(t *testing.T) {
    if testing.Short() {
        t.Skip("Skipping integration test")
    }

    disk, err := os.Open("/path/to/test/volume")
    if err != nil {
        t.Skip("Test volume not available")
    }
    defer disk.Close()

    volume, err := libntfs.Open(disk)
    if err != nil {
        t.Fatalf("Failed to open volume: %v", err)
    }
    defer volume.Close()

    // Test operations...
}
```

## Adding New Features

### Adding a New Attribute Type

1. Define constants in `types.go`:
```go
const AttrTypeNewAttribute = 0x999
```

2. Add parsing function in `attributes.go`:
```go
func parseNewAttribute(data []byte) (*NewAttribute, error) {
    // Parse logic...
}
```

3. Update attribute type names in `constants.go`:
```go
var AttributeTypeNames = map[uint32]string{
    // ...
    AttrTypeNewAttribute: "$NEW_ATTRIBUTE",
}
```

### Extending File Operations

Add new methods to the `File` struct in `file.go`:

```go
func (f *File) NewOperation() error {
    if f.volume.IsClosed() {
        return ErrVolumeClosed
    }
    // Implementation...
}
```

## Debugging

Enable verbose output:

```go
import "log"

// Log MFT entry details
entry, _ := volume.GetMFTEntry(5)
log.Printf("MFT Entry: %+v", entry)

// Log attributes
for _, attr := range entry.Attributes {
    log.Printf("Attribute: %s", attr.GetAttributeName())
}
```

## Code Style

- Follow standard Go formatting (`gofmt`)
- Add comments for all exported functions
- Use descriptive variable names
- Keep functions focused and small
- Write tests for new features

## Contributing

1. Fork the repository
2. Create a feature branch
3. Add tests for new functionality
4. Ensure all tests pass
5. Submit a pull request

## License

MIT License - see LICENSE file for details
