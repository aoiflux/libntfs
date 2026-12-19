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

2. **MFT** (`mft.go`)
   - Parses MFT entries; every failure is an `*MFTError` naming the record and
     matching a sentinel (`ErrMFTEntryBlank`, `ErrMFTEntryBAAD`,
     `ErrMFTEntryUnaddressable`, `ErrUpdateSequence`) or carrying the `*IOError`
   - Handles update sequence arrays (fixups); `ApplyFixup` and `ProtectFixup`
     are the exported codec
   - Merges `$ATTRIBUTE_LIST` extension records, matching by attribute ID, and
     keeps every part it could not merge on the entry (`AttributeListError`)
   - Implements data run resolution
   - Provides MFT entry caching
   - `volume.go` bootstraps the `$MFT` in two steps: the base record's runs
     first, then its `$ATTRIBUTE_LIST` read through them, then the coverage
     check against the declared size
   - `mftbitmap.go` loads the `$MFT`'s own `$BITMAP` on first use; it is the
     only authority on whether a record is live

3. **Attributes** (`attributes.go`)
   - Parses resident and non-resident attributes
   - Handles data run parsing; `DecodeRunlist` and `EncodeRunlist` are the
     exported codec
   - Supports all standard NTFS attribute types
   - Parses complex structures like $INDEX_ROOT

4. **File** (`file.go`)
   - Provides file and directory operations
   - Implements Read/ReadAt interfaces
   - Directory traversal and listing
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

10. **Compression** (`compression.go`, `wof.go`)
   - LZNT1 decoding per compression unit; the unit field is a log2 shift,
     bounded before it is taken
   - `compressionUnitError` is the one verdict `ReadAt`, `ReadSupport` and
     `Streams` share
   - WOF (CompactOS) is detected from the reparse point and blocks the unnamed
     stream only; `WofCompressedData` stays readable

11. **Writes** (`write.go`)
   - The only file that can modify a volume
   - Every entry point passes through `checkWritable`, so read-only mode and a
     non-writable handle are refused in one place
   - Nothing in the read API calls into it; keep it that way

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
