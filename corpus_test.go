package libntfs

import (
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// Every other test in this package builds NTFS structures byte by byte, which
// proves the parsers against bytes libntfs itself wrote. These tests prove them
// against bytes Windows wrote, which is the only way to catch an assumption the
// fixtures and the parser happen to share — as one already did: every directory
// on a real volume was reported as a file, because the synthetic fixtures set
// the same wrong flag the parser tested for.
//
// Two sources are supported.
const (
	// corpusEnv names a raw NTFS volume image to test against — any image will
	// do, since the tests that use it assert invariants rather than filenames.
	// It takes precedence over the generated fixture.
	//
	//	LIBNTFS_TEST_IMAGE=/path/to/ntfs.dd go test -run TestCorpus ./...
	corpusEnv = "LIBNTFS_TEST_IMAGE"

	// corpusOffsetEnv is the byte offset of the volume within that image, for a
	// partition inside a whole-disk image rather than a bare volume. libntfs
	// itself expects the boot sector at offset 0, which a caller arranges with
	// io.NewSectionReader; this is the test harness doing the same.
	//
	//	LIBNTFS_TEST_IMAGE=disk.dd LIBNTFS_TEST_IMAGE_OFFSET=16777216 go test -run TestCorpus ./...
	corpusOffsetEnv = "LIBNTFS_TEST_IMAGE_OFFSET"

	// corpusPath is the small fixture volume testdata/make_corpus.ps1 builds,
	// carrying one of each shape the library handles under known names. Tests
	// that assert on those names need this one specifically.
	corpusPath = "testdata/ntfs-corpus.img.gz"
)

// openCorpus opens whichever corpus is available, skipping when neither is.
//
// An image named by corpusEnv is opened in place rather than read into memory,
// since a real volume image is routinely gigabytes.
func openCorpus(t *testing.T) *Volume {
	t.Helper()

	if path := os.Getenv(corpusEnv); path != "" {
		f, err := os.Open(path)
		if err != nil {
			t.Fatalf("opening %s=%s failed: %v", corpusEnv, path, err)
		}
		t.Cleanup(func() { f.Close() })

		info, err := f.Stat()
		if err != nil {
			t.Fatalf("stat on %s failed: %v", path, err)
		}

		var reader io.ReaderAt = f
		offset := corpusOffset(t)
		if offset > 0 {
			if offset >= info.Size() {
				t.Fatalf("%s=%d is past the end of the %d byte image",
					corpusOffsetEnv, offset, info.Size())
			}
			reader = io.NewSectionReader(f, offset, info.Size()-offset)
		}

		vol, err := Open(reader)
		if err != nil {
			t.Fatalf("opening %s at offset %d as an NTFS volume failed: %v", path, offset, err)
		}
		t.Cleanup(func() { vol.Close() })

		return vol
	}

	vol, err := Open(&mockReaderAt{data: loadFixtureCorpus(t)})
	if err != nil {
		t.Fatalf("opening the corpus volume failed: %v", err)
	}

	t.Cleanup(func() { vol.Close() })

	return vol
}

// corpusOffset reads the volume's byte offset within the image, which is zero
// for a bare volume and the partition's start for a whole-disk image.
func corpusOffset(t *testing.T) int64 {
	t.Helper()

	raw := os.Getenv(corpusOffsetEnv)
	if raw == "" {
		return 0
	}

	offset, err := strconv.ParseInt(raw, 0, 64)
	if err != nil {
		t.Fatalf("%s=%q is not a number: %v", corpusOffsetEnv, raw, err)
	}
	if offset < 0 {
		t.Fatalf("%s=%d is negative", corpusOffsetEnv, offset)
	}

	return offset
}

// loadFixtureCorpus decompresses the generated fixture image, skipping the test
// when neither corpus is available. Generating it needs an elevated Windows
// prompt, so it is not something every checkout can do on demand.
func loadFixtureCorpus(t *testing.T) []byte {
	t.Helper()

	f, err := os.Open(corpusPath)
	if errors.Is(err, os.ErrNotExist) {
		t.Skipf("no corpus available: set %s to a raw NTFS volume image, or generate "+
			"%s from an elevated PowerShell prompt with testdata\\make_corpus.ps1",
			corpusEnv, corpusPath)
	}
	if err != nil {
		t.Fatalf("opening the corpus failed: %v", err)
	}
	defer f.Close()

	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatalf("reading the corpus gzip header failed: %v", err)
	}
	defer gz.Close()

	data, err := io.ReadAll(gz)
	if err != nil {
		t.Fatalf("decompressing the corpus failed: %v", err)
	}

	return data
}

// requireFixtureCorpus skips a test that asserts on the generated fixture's
// filenames when the corpus in use is an arbitrary image supplied by the caller.
func requireFixtureCorpus(t *testing.T) {
	t.Helper()

	if os.Getenv(corpusEnv) != "" {
		t.Skipf("running against %s, which carries its own contents rather than the "+
			"fixture's named files", corpusEnv)
	}
}

// corpusFiles indexes the corpus by path so each test can find its fixture
// without walking the volume again.
func corpusFiles(t *testing.T, vol *Volume) map[string]*NTFSFile {
	t.Helper()

	report, err := vol.Report()
	if err != nil {
		t.Fatalf("Report over the corpus failed: %v", err)
	}

	files := make(map[string]*NTFSFile, len(report.Files))
	for i := range report.Files {
		files[strings.ToLower(report.Files[i].Filename)] = &report.Files[i]
	}

	return files
}

func TestCorpusOpensAndReportsGeometry(t *testing.T) {
	vol := openCorpus(t)

	if vol.BytesPerSector() == 0 || vol.BytesPerCluster() == 0 {
		t.Fatalf("expected a sane geometry, got sector %d cluster %d",
			vol.BytesPerSector(), vol.BytesPerCluster())
	}
	if vol.MFTRecordSize() == 0 {
		t.Error("expected a non-zero MFT record size")
	}

	root, err := vol.GetRootDirectory()
	if err != nil {
		t.Fatalf("GetRootDirectory failed: %v", err)
	}
	if !root.IsDirectory() {
		t.Error("expected the root to be a directory")
	}

	entries, err := root.ReadDir()
	if err != nil {
		t.Fatalf("ReadDir on the root failed: %v", err)
	}
	if len(entries) == 0 {
		t.Fatal("expected the root directory to have entries")
	}
}

// TestCorpusReadsFileContent checks the whole read path end to end against a
// file Windows wrote, rather than against runs the test built itself.
func TestCorpusReadsFileContent(t *testing.T) {
	requireFixtureCorpus(t)

	vol := openCorpus(t)

	file, err := vol.OpenPath("/host.txt")
	if err != nil {
		t.Fatalf("opening /host.txt failed: %v", err)
	}

	content, err := file.ReadAll()
	if err != nil {
		t.Fatalf("reading /host.txt failed: %v", err)
	}

	if string(content) != "visible content" {
		t.Errorf("expected %q, got %q", "visible content", content)
	}
}

// TestCorpusAlternateDataStream covers a stream Windows wrote, including the
// Zone.Identifier every downloaded file carries.
func TestCorpusAlternateDataStream(t *testing.T) {
	requireFixtureCorpus(t)

	vol := openCorpus(t)

	file, err := vol.OpenPath("/host.txt")
	if err != nil {
		t.Fatalf("opening /host.txt failed: %v", err)
	}

	streams := file.Streams()
	if len(streams) < 2 {
		t.Fatalf("expected an alternate stream alongside the default, got %+v", streams)
	}

	ads, err := file.OpenStream("Zone.Identifier")
	if err != nil {
		t.Fatalf("OpenStream failed: %v", err)
	}

	content, err := ads.ReadAll()
	if err != nil {
		t.Fatalf("reading the alternate stream failed: %v", err)
	}
	if !strings.Contains(string(content), "ZoneId") {
		t.Errorf("expected Zone.Identifier content, got %q", content)
	}
}

// TestCorpusFragmentsTileRealFile is the fragment API's real test: a file
// Windows fragmented, whose extents must tile the stream and stop at its true
// size rather than at the end of the last cluster.
func TestCorpusFragmentsTileRealFile(t *testing.T) {
	requireFixtureCorpus(t)

	vol := openCorpus(t)

	file, err := vol.OpenPath("/fragmented.bin")
	if err != nil {
		t.Fatalf("opening /fragmented.bin failed: %v", err)
	}

	frags, err := file.Fragments()
	if err != nil {
		t.Fatalf("Fragments failed: %v", err)
	}
	if len(frags) == 0 {
		t.Fatal("expected at least one fragment")
	}

	var covered int64
	for i, frag := range frags {
		if frag.FileOffset != covered {
			t.Fatalf("fragment %d starts at stream offset %d, expected %d",
				i, frag.FileOffset, covered)
		}
		if frag.Length <= 0 {
			t.Fatalf("fragment %d has length %d", i, frag.Length)
		}
		covered += frag.Length
	}

	if covered != file.Size() {
		t.Errorf("fragments cover %d bytes, file is %d bytes", covered, file.Size())
	}
}

// TestCorpusSparseFileKeepsHoles checks that a hole Windows punched is reported
// rather than dropped, so stream offsets after it stay correct.
func TestCorpusSparseFileKeepsHoles(t *testing.T) {
	requireFixtureCorpus(t)

	vol := openCorpus(t)

	file, err := vol.OpenPath("/sparse.bin")
	if err != nil {
		t.Fatalf("opening /sparse.bin failed: %v", err)
	}

	if !file.IsSparse() {
		t.Skip("the corpus sparse file was not stored sparse on this Windows build")
	}

	frags, err := file.Fragments()
	if err != nil {
		t.Fatalf("Fragments failed: %v", err)
	}

	holes := 0
	var covered int64
	for _, frag := range frags {
		if frag.Sparse {
			holes++
		}
		if frag.FileOffset != covered {
			t.Fatalf("fragment at stream offset %d leaves a gap after %d",
				frag.FileOffset, covered)
		}
		covered += frag.Length
	}

	if holes == 0 {
		t.Error("expected at least one hole reported")
	}
	if covered != file.Size() {
		t.Errorf("fragments cover %d bytes, file is %d bytes", covered, file.Size())
	}
}

// TestCorpusCompressedFileReads covers the decompressor against data NTFS
// compressed, which is the only way to be sure of the compression unit handling.
func TestCorpusCompressedFileReads(t *testing.T) {
	requireFixtureCorpus(t)

	vol := openCorpus(t)

	file, err := vol.OpenPath("/compressed.txt")
	if err != nil {
		t.Fatalf("opening /compressed.txt failed: %v", err)
	}

	if !file.IsCompressed() {
		t.Skip("the corpus file was not stored compressed on this Windows build")
	}

	content, err := file.ReadAll()
	if err != nil {
		t.Fatalf("reading the compressed file failed: %v", err)
	}

	if int64(len(content)) != file.Size() {
		t.Fatalf("expected %d decompressed bytes, got %d", file.Size(), len(content))
	}
	for i, b := range content {
		if b != 'A' {
			t.Fatalf("byte %d decompressed to %q, expected 'A'", i, b)
		}
	}
}

// TestCorpusReparsePoints covers a symlink and a junction Windows created.
func TestCorpusReparsePoints(t *testing.T) {
	requireFixtureCorpus(t)

	vol := openCorpus(t)

	for _, tc := range []struct{ path, want string }{
		{path: "/link.txt", want: "SYMLINK"},
		{path: "/junction", want: "MOUNT_POINT"},
	} {
		t.Run(tc.path, func(t *testing.T) {
			file, err := vol.OpenPath(tc.path)
			if err != nil {
				t.Skipf("opening %s failed, the fixture may not exist: %v", tc.path, err)
			}

			reparse, err := file.ReparsePoint()
			if err != nil {
				t.Fatalf("ReparsePoint failed: %v", err)
			}
			if reparse == nil {
				t.Fatalf("expected %s to carry a reparse point", tc.path)
			}

			if reparse.TagName() != tc.want {
				t.Errorf("expected tag %s, got %s", tc.want, reparse.TagName())
			}

			substitute, _, ok := reparse.Target()
			if !ok || substitute == "" {
				t.Errorf("expected %s to name a target, got %q", tc.path, substitute)
			}
		})
	}
}

// TestCorpusDeletedEntryRecovered covers recovery from index slack against an
// entry Windows deleted, rather than one the test marked deleted itself.
func TestCorpusDeletedEntryRecovered(t *testing.T) {
	requireFixtureCorpus(t)

	vol := openCorpus(t)

	root, err := vol.GetRootDirectory()
	if err != nil {
		t.Fatalf("GetRootDirectory failed: %v", err)
	}

	entries, err := root.ReadDir()
	if err != nil {
		t.Fatalf("ReadDir failed: %v", err)
	}

	for _, entry := range entries {
		if strings.EqualFold(entry.Name, "deleted.txt") {
			return
		}
	}

	// Windows may reuse or fully overwrite the slack, so this is reported rather
	// than failed: its absence is not proof the recovery path is broken.
	t.Skip("deleted.txt was not recoverable from index slack in this image")
}

// TestCorpusSecurityDescriptors covers $Secure lookup against descriptors
// Windows wrote.
func TestCorpusSecurityDescriptors(t *testing.T) {
	requireFixtureCorpus(t)

	vol := openCorpus(t)

	file, err := vol.OpenPath("/host.txt")
	if err != nil {
		t.Fatalf("opening /host.txt failed: %v", err)
	}

	sd, err := file.SecurityDescriptor()
	if err != nil {
		t.Fatalf("SecurityDescriptor failed: %v", err)
	}
	if sd == nil {
		t.Fatal("expected a security descriptor")
	}
	if sd.Owner == nil || sd.Owner.String() == "" {
		t.Error("expected an owner SID")
	}
}

// TestCorpusLogFile covers $LogFile against a log Windows wrote, which is the
// only place the page-spanning reassembly meets real data.
func TestCorpusLogFile(t *testing.T) {
	vol := openCorpus(t)

	restart, err := vol.LogRestartArea()
	if err != nil {
		t.Fatalf("LogRestartArea failed: %v", err)
	}

	if restart.LogPageSize == 0 {
		t.Error("expected a non-zero log page size")
	}
	if len(restart.Clients) == 0 {
		t.Error("expected at least one log client")
	}

	records := 0
	operations := make(map[string]int)

	if err := vol.EachLogRecord(func(r *LogRecord) error {
		records++
		if r.IsClientRecord() {
			operations[r.RedoOperationName()]++
		}
		return nil
	}); err != nil {
		t.Fatalf("EachLogRecord failed: %v", err)
	}

	if records == 0 {
		t.Fatal("expected the log to hold records after the volume was populated")
	}

	// A freshly written volume must have logged index and record updates.
	t.Logf("%d log records, %d distinct redo operations", records, len(operations))
	if len(operations) < 2 {
		t.Errorf("expected several distinct operations, got %v", operations)
	}
}

// TestCorpusLogWalkIsWhole holds a log Windows wrote to the rules the $LogFile
// walk relies on (NTFS-W26, NTFS-W27): every record once, and nothing a walk
// given StopOnReadError or OnSkip takes for a record the log has lost. The
// fixtures prove those rules only on logs the tests build. A log never written,
// as on a volume fsagen formats, holds no record and passes with none.
func TestCorpusLogWalkIsWhole(t *testing.T) {
	vol := openCorpus(t)

	collect := func(cfg LogWalkConfig) ([]uint64, error) {
		var lsns []uint64
		err := vol.EachLogRecordWithConfig(context.Background(), cfg, func(r *LogRecord) error {
			lsns = append(lsns, r.LSN)
			return nil
		})
		return lsns, err
	}

	plain, err := collect(LogWalkConfig{})
	if err != nil {
		t.Fatalf("default walk: %v", err)
	}
	if sorted := slices.Sorted(slices.Values(plain)); len(slices.Compact(sorted)) != len(plain) {
		t.Fatalf("default walk delivered %d records, some of them twice", len(plain))
	}

	strict, err := collect(LogWalkConfig{StopOnReadError: true})
	if err != nil {
		t.Fatalf("StopOnReadError walk on a healthy log: %v", err)
	}
	if !slices.Equal(strict, plain) {
		t.Fatalf("StopOnReadError walk delivered %d records, the default walk %d", len(strict), len(plain))
	}

	var stretches []string
	reported, err := collect(LogWalkConfig{OnSkip: func(offset, length int64, reason SkipReason, err error) error {
		stretches = append(stretches, fmt.Sprintf("%d bytes at 0x%X (%s): %v", length, offset, reason, err))
		return nil
	}})
	if err != nil {
		t.Fatalf("OnSkip walk: %v", err)
	}
	if len(stretches) != 0 {
		t.Fatalf("OnSkip called %d times on a healthy log:\n%s", len(stretches), strings.Join(stretches, "\n"))
	}
	if !slices.Equal(reported, plain) {
		t.Fatalf("OnSkip walk delivered %d records, the default walk %d", len(reported), len(plain))
	}

	t.Logf("%d log records, each once, none lost", len(plain))
}

// TestCorpusUSNJournal covers the change journal, if the volume has one. A
// freshly formatted volume may not until something enables it.
func TestCorpusUSNJournal(t *testing.T) {
	vol := openCorpus(t)

	if _, err := vol.OpenUSNJournal(); err != nil {
		t.Skipf("the corpus volume has no USN journal: %v", err)
	}

	records := 0
	if err := vol.EachUSNRecord(func(*USNRecord) error {
		records++
		return nil
	}); err != nil {
		t.Fatalf("EachUSNRecord failed: %v", err)
	}

	t.Logf("%d USN records", records)
}

// TestCorpusExtendedAttributes covers WSL metadata, present only when the
// generator had a WSL distribution to write through.
func TestCorpusExtendedAttributes(t *testing.T) {
	requireFixtureCorpus(t)

	vol := openCorpus(t)

	file, err := vol.OpenPath("/wsl-metadata.txt")
	if err != nil {
		t.Skipf("the corpus has no WSL-written file: %v", err)
	}

	attrs, err := file.LinuxAttributes()
	if err != nil {
		t.Fatalf("LinuxAttributes failed: %v", err)
	}
	if attrs == nil {
		t.Fatal("expected POSIX metadata on a file WSL wrote")
	}

	if attrs.Permissions() != 0o754 {
		t.Errorf("expected mode 0754, got %#o (%s)", attrs.Permissions(), attrs.ModeString())
	}
}

// TestCorpusLinuxExtendedAttributes is the fixture LXXATTR most needs. The
// structure is not documented by Microsoft, so libntfs decodes a layout inferred
// from what WSL writes; every other test of it feeds bytes libntfs itself built,
// which would agree with a wrong inference. This one does not.
func TestCorpusLinuxExtendedAttributes(t *testing.T) {
	requireFixtureCorpus(t)

	vol := openCorpus(t)

	file, err := vol.OpenPath("/wsl-xattr.txt")
	if err != nil {
		t.Skipf("the corpus has no file with POSIX extended attributes: %v", err)
	}

	attrs, err := file.LinuxExtendedAttributes()
	if err != nil {
		t.Fatalf("LinuxExtendedAttributes failed: %v", err)
	}
	if len(attrs) == 0 {
		t.Fatal("expected the POSIX extended attribute WSL set")
	}

	for _, attr := range attrs {
		if attr.Name == "user.origin" {
			if string(attr.Value) != "corpus" {
				t.Errorf("expected user.origin=corpus, got %q", attr.Value)
			}
			return
		}
	}

	t.Errorf("expected user.origin among %v", attrs)
}

// TestCorpusLogTransactions groups a real log into transactions, which is where
// a grouping that looks right against synthetic records meets one that Windows
// actually wrote.
func TestCorpusLogTransactions(t *testing.T) {
	vol := openCorpus(t)

	var records []*LogRecord
	if err := vol.EachLogRecord(func(r *LogRecord) error {
		records = append(records, r)
		return nil
	}); err != nil {
		t.Fatalf("EachLogRecord failed: %v", err)
	}

	if len(records) == 0 {
		t.Fatal("expected the log to hold records")
	}

	transactions := GroupLogTransactions(records)
	if len(transactions) == 0 {
		t.Fatal("expected the records to group into transactions")
	}

	ended := 0
	for _, transaction := range transactions {
		if transaction.FirstLSN > transaction.LastLSN {
			t.Errorf("transaction %d spans %d..%d, which is backwards",
				transaction.ID, transaction.FirstLSN, transaction.LastLSN)
		}
		if len(transaction.Records) == 0 {
			t.Errorf("transaction %d holds no records", transaction.ID)
		}
		if transaction.Committed || transaction.Forgotten {
			ended++
		}
	}

	t.Logf("%d records in %d transactions, %d ended within the window",
		len(records), len(transactions), ended)

	// A volume that was formatted and populated must have finished some work.
	// The outcome to expect is Forgotten: NTFS ends almost every transaction
	// with ForgetTransaction, and a log this size routinely holds no
	// CommitTransaction at all.
	if ended == 0 {
		t.Error("expected at least one transaction to end within the log window")
	}

	// TransactionID is a reused table index, so grouping that keyed on it alone
	// would collapse the whole log into a handful of pseudo-transactions.
	if len(records) > 1000 && len(transactions) < 100 {
		t.Errorf("%d records grouped into only %d transactions, which suggests "+
			"grouping keyed on the reused transaction ID rather than closing "+
			"each transaction at its end record", len(records), len(transactions))
	}
}

// TestCorpusLogTableDumps decodes the periodic table dumps. Only the table
// header is decoded, since entry layout varies by NTFS version, so this checks
// the header is coherent rather than what the entries mean.
func TestCorpusLogTableDumps(t *testing.T) {
	vol := openCorpus(t)

	dumps := 0

	if err := vol.EachLogRecord(func(r *LogRecord) error {
		if !r.IsTableDump() {
			return nil
		}

		table, err := r.RestartTable()
		if err != nil {
			// A dump whose payload was clipped by the circular log is expected,
			// so this is reported rather than failed.
			t.Logf("LSN %d: %s did not decode: %v", r.LSN, r.RedoOperationName(), err)
			return nil
		}
		if table == nil {
			// An AttributeNamesDump is a table dump but not a restart table, so
			// it correctly decodes to no table here.
			return nil
		}

		dumps++

		if table.EntrySize == 0 {
			t.Errorf("LSN %d: table declares a zero entry size", r.LSN)
		}
		for i, entry := range table.Entries {
			if len(entry) != int(table.EntrySize) {
				t.Fatalf("LSN %d: entry %d is %d bytes, expected %d",
					r.LSN, i, len(entry), table.EntrySize)
			}
		}

		return nil
	}); err != nil {
		t.Fatalf("EachLogRecord failed: %v", err)
	}

	if dumps == 0 {
		t.Skip("the log window holds no complete table dumps")
	}

	t.Logf("%d table dumps decoded", dumps)
}

// TestCorpusStrictWalkIsClean is the check on a real volume that the walk
// guarantees cost a healthy one nothing. The $MFT run list covers what it
// declares, a StopOnReadError walk succeeds, OnSkip is never called, and both
// deliver exactly what the default walk does. The fixtures prove the $MFT
// $BITMAP rule, the rule that a live file has a usable $STANDARD_INFORMATION,
// and the rule that its fragment map places the whole stream inside the
// volume, only on images the tests build; this is where they meet Windows's own
// layout, such as reserved records the bitmap marks in use.
func TestCorpusStrictWalkIsClean(t *testing.T) {
	vol := openCorpus(t)

	if err := vol.MFTDataRunsError(); err != nil {
		t.Fatalf("MFTDataRunsError on a healthy volume: %v", err)
	}

	collect := func(cfg WalkConfig) ([]uint64, error) {
		var nums []uint64
		err := vol.WalkMFT(context.Background(), cfg, func(n uint64, _ *MFTEntry) error {
			nums = append(nums, n)
			return nil
		})
		return nums, err
	}

	plain, err := collect(WalkConfig{Workers: WorkersAuto})
	if err != nil {
		t.Fatalf("default walk: %v", err)
	}

	strict, err := collect(WalkConfig{Workers: WorkersAuto, StopOnReadError: true})
	if err != nil {
		t.Fatalf("StopOnReadError walk on a healthy volume: %v", err)
	}
	if !slices.Equal(strict, plain) {
		t.Fatalf("StopOnReadError walk delivered %d records, the default walk %d", len(strict), len(plain))
	}

	var skips []string
	reported, err := collect(WalkConfig{Workers: WorkersAuto, OnSkip: func(path string, n uint64, reason SkipReason, err error) error {
		skips = append(skips, fmt.Sprintf("record %d (%s): %v", n, reason, err))
		return nil
	}})
	if err != nil {
		t.Fatalf("OnSkip walk: %v", err)
	}
	if len(skips) != 0 {
		t.Fatalf("OnSkip called %d times on a healthy volume:\n%s", len(skips), strings.Join(skips, "\n"))
	}
	if !slices.Equal(reported, plain) {
		t.Fatalf("OnSkip walk delivered %d records, the default walk %d", len(reported), len(plain))
	}

	if err := vol.WalkFiles(context.Background(), WalkConfig{Workers: WorkersAuto, StopOnReadError: true},
		func(string, uint64, uint16, *MFTEntry) error { return nil }); err != nil {
		t.Fatalf("StopOnReadError WalkFiles on a healthy volume: %v", err)
	}

	if _, err := vol.ReportWithConfig(context.Background(), WalkConfig{Workers: WorkersAuto, StopOnReadError: true}); err != nil {
		t.Fatalf("StopOnReadError report on a healthy volume: %v", err)
	}

	t.Logf("%d records walked, none skipped", len(plain))
}

// corpusHardLinks is how many hard links testdata/make_corpus.ps1 gives
// /hardlinks/original.txt, enough long names to outgrow one MFT record.
const corpusHardLinks = 24

// TestCorpusAttributeListResolves checks NTFS-W15 against records Windows
// wrote. A file whose names outgrew its record keeps them in extension
// records, and every one must name the file back, sequence number included, or
// the merge would drop them and a strict walk would refuse a healthy file.
// The fixtures prove the rule only on records the tests build.
func TestCorpusAttributeListResolves(t *testing.T) {
	requireFixtureCorpus(t)

	vol := openCorpus(t)

	file, err := vol.OpenPath("/hardlinks/original.txt")
	if err != nil {
		t.Fatalf("opening /hardlinks/original.txt failed: %v", err)
	}
	entry := file.entry
	if entry.FindAttribute(AttrTypeAttributeList, "") == nil {
		t.Fatalf("record %d has no $ATTRIBUTE_LIST, so the rule goes unchecked: regenerate %s with testdata\\make_corpus.ps1",
			entry.RecordNumber, corpusPath)
	}
	if err := entry.AttributeListError(); err != nil {
		t.Fatalf("AttributeListError on a healthy file: %v", err)
	}

	names, err := entry.FileNames()
	if err != nil {
		t.Fatalf("FileNames: %v", err)
	}
	// 8.3 names, where the volume makes them, add to the count.
	if len(names) < corpusHardLinks+1 {
		t.Fatalf("record %d holds %d names, want at least %d: one per hard link and the original",
			entry.RecordNumber, len(names), corpusHardLinks+1)
	}
}

// TestCorpusReportIsComplete walks the whole volume, which exercises every
// parser at once over real structures and is where a crash on unusual metadata
// would surface.
func TestCorpusReportIsComplete(t *testing.T) {
	requireFixtureCorpus(t)

	vol := openCorpus(t)
	files := corpusFiles(t, vol)

	for _, want := range []string{"/host.txt", "/fragmented.bin", "/docs"} {
		if _, ok := files[want]; !ok {
			t.Errorf("expected %s in the report", want)
		}
	}

	if len(files) < 25 {
		t.Errorf("expected the report to cover the fixture files, got %d entries", len(files))
	}
}
