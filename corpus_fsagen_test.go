package libntfs

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fsagen (github.com/aoiflux/fsagen) writes an NTFS image and, beside it, the
// records of the run that made it. One of them, SHA256SUMS, holds the SHA-256
// of every file and named stream the run left on the volume. The other corpus
// tests check that a volume agrees with itself; this one checks libntfs against
// what is known to be on it, so a walk that leaves a file out, or a read that
// returns the wrong bytes, fails here even when the volume stays consistent.
//
// fsagen lays NTFS out as mkntfs and libntfs-3g do, and checks its own images
// with libntfs, so a pass shows that libntfs reads back what fsagen wrote. It
// says nothing about what Windows writes, which only a Windows-written volume
// can check.
//
// The test runs when the image named by corpusEnv has its run records in the
// directory fsagen writes them to by default:
//
//	fsagen --manifest scene.yaml --image scene.img --image-fs ntfs --partition none
//	LIBNTFS_TEST_IMAGE=scene.img go test -run TestCorpusMatchesFsagenSums ./...
const (
	// fsagenMetaSuffix is added to the image's path to name the directory of
	// its run records. Records written elsewhere with --meta are not found,
	// and the test skips.
	fsagenMetaSuffix   = ".fsagen"
	fsagenManifestFile = "run-manifest.json"
	fsagenSumsFile     = "SHA256SUMS"

	// fsagenRunComplete is the status of a run that finished. The SHA256SUMS
	// of any other may list only part of what is on the volume.
	fsagenRunComplete = "complete"

	// What this test reads: a raw NTFS image, no VHD around it.
	fsagenTargetImage = "image"
	fsagenFSNTFS      = "ntfs"
	fsagenFormatRaw   = "raw"

	// sha256HexLength is the length of a SHA-256 in hex, which starts every
	// line of SHA256SUMS.
	sha256HexLength = sha256.Size * 2

	// sha256SumsSeparator is what sha256sum writes between digest and name in
	// text mode, the only mode fsagen writes. A '*' for binary mode, or a line
	// that sha256sum escaped with a leading '\', is refused rather than
	// misread: NTFS forbids the backslash and newline that escaping is for.
	sha256SumsSeparator = "  "
)

// fsagenRunManifest is the part of run-manifest.json this test relies on.
type fsagenRunManifest struct {
	Status string `json:"status"`
	Target string `json:"target"`
	Image  struct {
		FS              string `json:"fs"`
		Format          string `json:"format"`
		PartitionOffset int64  `json:"partition_offset"`
	} `json:"image"`
	Outputs struct {
		SHA256Sums  string `json:"sha256sums"`
		ImageSHA256 string `json:"image_sha256"`
		Files       int    `json:"files"`
		Streams     int    `json:"streams"`
		Links       int    `json:"links"`
	} `json:"outputs"`
}

// fsagenSum is one line of SHA256SUMS.
type fsagenSum struct {
	name   string // As listed: a path from the volume root, with ":stream" for a named stream
	path   string // name without its stream
	stream string // The named stream, or "" for the file's content
	sum    string // Lower-case hex
}

// sumsComparison is how a volume, read through libntfs, differs from its
// SHA256SUMS.
type sumsComparison struct {
	problems []string // Each difference, worded for a test failure
	links    int      // Symlinks and junctions the walk delivered, which SHA256SUMS leaves out
}

func TestCorpusMatchesFsagenSums(t *testing.T) {
	image := os.Getenv(corpusEnv)
	if image == "" {
		t.Skipf("set %s to an NTFS image fsagen wrote", corpusEnv)
	}

	meta := image + fsagenMetaSuffix
	manifestData, err := os.ReadFile(filepath.Join(meta, fsagenManifestFile))
	if errors.Is(err, os.ErrNotExist) {
		t.Skipf("%s has no fsagen run records in %s", image, meta)
	}
	if err != nil {
		t.Fatalf("reading the run manifest: %v", err)
	}

	var manifest fsagenRunManifest
	if err := json.Unmarshal(manifestData, &manifest); err != nil {
		t.Fatalf("parsing %s: %v", fsagenManifestFile, err)
	}
	if manifest.Status != fsagenRunComplete {
		t.Fatalf("the fsagen run that wrote %s did not finish (status %q), so %s may list only part of the volume",
			image, manifest.Status, fsagenSumsFile)
	}
	if manifest.Target != fsagenTargetImage || manifest.Image.FS != fsagenFSNTFS || manifest.Image.Format != fsagenFormatRaw {
		t.Fatalf("the fsagen run wrote a %q %q %q; this test reads a %q %q %q",
			manifest.Image.Format, manifest.Image.FS, manifest.Target, fsagenFormatRaw, fsagenFSNTFS, fsagenTargetImage)
	}
	if offset := corpusOffset(t); offset != manifest.Image.PartitionOffset {
		t.Fatalf("%s=%d, but fsagen put the volume at offset %d", corpusOffsetEnv, offset, manifest.Image.PartitionOffset)
	}

	// The digests tie the three files together. Without them, a SHA256SUMS
	// or an image from another run would be compared as if from this one, and
	// every difference would read as a fault in libntfs.
	sumsData, err := os.ReadFile(filepath.Join(meta, fsagenSumsFile))
	if err != nil {
		t.Fatalf("reading %s: %v", fsagenSumsFile, err)
	}
	if got := sha256Hex(sumsData); got != manifest.Outputs.SHA256Sums {
		t.Fatalf("%s has SHA-256 %s, but the run manifest records %s", fsagenSumsFile, got, manifest.Outputs.SHA256Sums)
	}
	if got := fileSHA256(t, image); got != manifest.Outputs.ImageSHA256 {
		t.Fatalf("%s has SHA-256 %s, but fsagen wrote one with %s: it has changed since",
			image, got, manifest.Outputs.ImageSHA256)
	}

	sums, err := parseSHA256Sums(sumsData)
	if err != nil {
		t.Fatalf("%s: %v", fsagenSumsFile, err)
	}
	var files, streams int
	for _, s := range sums {
		if s.stream == "" {
			files++
		} else {
			streams++
		}
	}
	if files != manifest.Outputs.Files || streams != manifest.Outputs.Streams {
		t.Fatalf("%s lists %d files and %d streams, but the run manifest counts %d and %d",
			fsagenSumsFile, files, streams, manifest.Outputs.Files, manifest.Outputs.Streams)
	}

	vol := openCorpus(t)
	got, err := compareFsagenSums(context.Background(), vol, sums)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range got.problems {
		t.Error(p)
	}
	if got.links != manifest.Outputs.Links {
		t.Errorf("the walk delivered %d symlinks and junctions, but fsagen made %d", got.links, manifest.Outputs.Links)
	}

	t.Logf("checked %d files, %d streams and %d links against %s", files, streams, got.links, fsagenSumsFile)
}

// parseSHA256Sums reads SHA256SUMS as fsagen writes it: one
// "<sha256>  <path>[:<stream>]" line per file and named stream, the path from
// the volume root with '/' between names. NTFS names hold no ':', so the first
// one starts the stream.
func parseSHA256Sums(data []byte) ([]fsagenSum, error) {
	var sums []fsagenSum
	listed := make(map[string]bool)

	for i, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSuffix(line, "\r")
		if line == "" {
			continue
		}
		lineNum := i + 1

		nameAt := sha256HexLength + len(sha256SumsSeparator)
		if len(line) <= nameAt || line[sha256HexLength:nameAt] != sha256SumsSeparator {
			return nil, fmt.Errorf("line %d is not \"<sha256>%s<path>\"", lineNum, sha256SumsSeparator)
		}
		sum, name := line[:sha256HexLength], line[nameAt:]
		if _, err := hex.DecodeString(sum); err != nil || strings.ToLower(sum) != sum {
			return nil, fmt.Errorf("line %d: %q is not a SHA-256 in lower-case hex", lineNum, sum)
		}

		path, stream, hasStream := strings.Cut(name, ":")
		if path == "" || strings.HasPrefix(path, "/") || (hasStream && stream == "") {
			return nil, fmt.Errorf("line %d: %q is not a path from the volume root with an optional :stream", lineNum, name)
		}
		if listed[name] {
			return nil, fmt.Errorf("line %d lists %q again", lineNum, name)
		}
		listed[name] = true

		sums = append(sums, fsagenSum{name: name, path: path, stream: stream, sum: sum})
	}

	return sums, nil
}

// compareFsagenSums reads every file and stream sums lists by its path, then
// walks the MFT and checks that every live file the walk delivers is listed.
// The two directions reach the volume differently, through directory indexes
// and through the MFT, so a file one of them loses shows as a difference.
//
// The walk is given StopOnReadError: a record it cannot account for is an
// error, returned as such, not a difference.
func compareFsagenSums(ctx context.Context, vol *Volume, sums []fsagenSum) (sumsComparison, error) {
	var got sumsComparison
	problem := func(format string, args ...any) {
		got.problems = append(got.problems, fmt.Sprintf(format, args...))
	}

	// Every name of a hard-linked file is listed, and the walk delivers the
	// file once, under one of them, so the two sides meet at the record.
	recordOf := make(map[string]uint64, len(sums))
	for _, s := range sums {
		entryNum, sum, err := readFsagenSum(vol, s)
		if err != nil {
			problem("%s: %v", s.name, err)
			continue
		}
		recordOf[s.name] = entryNum
		if sum != s.sum {
			problem("%s (record %d) reads with SHA-256 %s, but fsagen wrote %s", s.name, entryNum, sum, s.sum)
		}
	}

	delivered := make(map[uint64]*MFTEntry)
	err := vol.WalkFiles(ctx, WalkConfig{StopOnReadError: true},
		func(path string, _ uint64, _ uint16, e *MFTEntry) error {
			if !isScenarioRecord(path, e) {
				return nil
			}
			// SHA256SUMS lists no link, symlink or junction, by design.
			if e.FindAttribute(AttrTypeReparsePoint, "") != nil {
				got.links++
				return nil
			}
			for _, name := range walkedNames(path, e) {
				entryNum, listed := recordOf[name]
				if !listed {
					problem("the walk delivered %s, which %s does not list", name, fsagenSumsFile)
					continue
				}
				if other, seen := delivered[entryNum]; seen && other != e {
					problem("the walk delivered two records as %s (record %d)", name, entryNum)
				}
				delivered[entryNum] = e
			}
			return nil
		})
	if err != nil {
		return got, fmt.Errorf("strict WalkFiles: %w", err)
	}

	for _, s := range sums {
		entryNum, opened := recordOf[s.name]
		if _, walked := delivered[entryNum]; opened && !walked {
			problem("%s lists %s (record %d), which the walk did not deliver", fsagenSumsFile, s.name, entryNum)
		}
	}

	return got, nil
}

// readFsagenSum opens what s names by its path and returns its record and the
// SHA-256 of its content.
func readFsagenSum(vol *Volume, s fsagenSum) (uint64, string, error) {
	f, err := vol.OpenPath("/" + s.path)
	if err != nil {
		return 0, "", err
	}

	switch {
	case s.stream != "":
		if f, err = f.OpenStream(s.stream); err != nil {
			return 0, "", err
		}
		// OpenStream falls back to a name in another case, which would pass a
		// stream that is not the one listed.
		if !strings.HasSuffix(f.Name(), ":"+s.stream) {
			return 0, "", fmt.Errorf("opened stream %q", f.Name())
		}
	case f.IsDirectory():
		return 0, "", fmt.Errorf("is a directory, and %s lists files", fsagenSumsFile)
	}

	h := sha256.New()
	n, err := io.Copy(h, io.NewSectionReader(f, 0, f.Size()))
	if err != nil {
		return 0, "", fmt.Errorf("read failed after %d bytes: %w", n, err)
	}
	// A ReadAt that ends early with io.EOF ends the copy without an error.
	if n != f.Size() {
		return 0, "", fmt.Errorf("read %d bytes of %d", n, f.Size())
	}

	return f.EntryNumber(), hex.EncodeToString(h.Sum(nil)), nil
}

// isScenarioRecord reports whether a record the walk delivered is one a scene
// could have made: a live base record with a name, outside the root and the
// file system's own files. A record with no $FILE_NAME names nothing a
// SHA256SUMS could list. A live file under OrphanDir is a scene's file whose
// path was lost, and counts.
func isScenarioRecord(path string, e *MFTEntry) bool {
	if !e.IsInUse() || e.BaseRecordRef != 0 {
		return false
	}
	if names, err := e.FileNames(); err != nil || len(names) == 0 {
		return false
	}

	first, _, _ := strings.Cut(strings.TrimPrefix(path, "/"), "/")
	if first == "" {
		return false
	}
	for _, system := range WellKnownMFTEntries {
		if strings.EqualFold(first, system) {
			return false
		}
	}
	return true
}

// walkedNames is what SHA256SUMS calls a delivered record: its path, for a
// file, and path:stream for each named stream, a directory's included.
func walkedNames(path string, e *MFTEntry) []string {
	path = strings.TrimPrefix(path, "/")

	var names []string
	if !e.IsDirectory() {
		names = append(names, path)
	}
	for _, attr := range e.DataStreams() {
		if stream := attributeName(attr); stream != "" {
			names = append(names, path+":"+stream)
		}
	}
	return names
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// fileSHA256 hashes a file without reading it into memory: an image can be
// gigabytes.
func fileSHA256(t *testing.T, path string) string {
	t.Helper()

	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("opening %s: %v", path, err)
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		t.Fatalf("hashing %s: %v", path, err)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// The test above needs an fsagen image, so the comparison itself is proved
// here on a volume built in memory, where each difference can be planted.

// fsagenFixtureContent is what the fixture's files hold, by SHA256SUMS name.
var fsagenFixtureContent = map[string]string{
	"a.txt":   "alpha",
	"a.txt:s": "sigma",
	"b.txt":   "beta",
	"b2.txt":  "beta", // A second name of b.txt
	"d:note":  "on a directory",
}

// Fixture records, from the first a scene's file can take.
const (
	fsagenFixtureA       = FirstUserEntry
	fsagenFixtureB       = FirstUserEntry + 1
	fsagenFixtureDir     = FirstUserEntry + 2
	fsagenFixtureLink    = FirstUserEntry + 3
	fsagenFixtureDeleted = FirstUserEntry + 4
)

// newFsagenFixtureVolume builds a volume holding what fsagenFixtureContent
// lists, a symlink, and a deleted file, as an fsagen scene would leave them:
//
//	/a.txt      with a named stream s
//	/b.txt      and its hard link /b2.txt
//	/d          a directory with a named stream note
//	/link       a symlink, which SHA256SUMS leaves out
//	/gone.txt   deleted, which SHA256SUMS leaves out
func newFsagenFixtureVolume(t *testing.T) *Volume {
	t.Helper()

	const clusterSize = 4096
	content := func(name string) []byte { return []byte(fsagenFixtureContent[name]) }
	fileName := func(name string, size int, attrs uint64) []byte {
		return buildFileNameAttrValue(MFTEntryRoot, 0, name, NamespaceWin32, uint64(size), uint64(size), attrs)
	}

	root := buildTestMFTRecord(t, testRecordOpts{
		flags:     MFTFlagInUse | MFTFlagDirectory,
		name:      ".",
		namespace: NamespaceWin32,
		extraAttrs: [][]byte{
			buildNamedResidentAttr(AttrTypeIndexRoot, 2, "$I30", buildIndexRootValue(clusterSize,
				buildIndexEntry(fsagenFixtureA, 1, fileName("a.txt", len(content("a.txt")), FileAttrArchive)),
				buildIndexEntry(fsagenFixtureB, 1, fileName("b.txt", len(content("b.txt")), FileAttrArchive)),
				buildIndexEntry(fsagenFixtureB, 1, fileName("b2.txt", len(content("b.txt")), FileAttrArchive)),
				buildIndexEntry(fsagenFixtureDir, 1, fileName("d", 0, FileAttrDupFileNameIndexPresent)),
			)),
		},
	})

	a := buildTestMFTRecord(t, testRecordOpts{
		flags: MFTFlagInUse, sequenceNum: 1, name: "a.txt", namespace: NamespaceWin32,
		extraAttrs: [][]byte{
			buildResidentAttr(AttrTypeData, 2, content("a.txt")),
			buildNamedResidentAttr(AttrTypeData, 3, "s", content("a.txt:s")),
		},
	})
	b := buildTestMFTRecord(t, testRecordOpts{
		flags: MFTFlagInUse, sequenceNum: 1, hardLinkCount: 2, name: "b.txt", namespace: NamespaceWin32,
		extraAttrs: [][]byte{
			// Windows gives a hard link no short name, and files it as POSIX.
			buildResidentAttr(AttrTypeFileName, 2,
				buildFileNameAttrValue(MFTEntryRoot, 0, "b2.txt", NamespacePOSIX, 0, 0, FileAttrArchive)),
			buildResidentAttr(AttrTypeData, 3, content("b.txt")),
		},
	})
	dir := buildTestMFTRecord(t, testRecordOpts{
		flags: MFTFlagInUse | MFTFlagDirectory, sequenceNum: 1, name: "d", namespace: NamespaceWin32,
		extraAttrs: [][]byte{
			buildNamedResidentAttr(AttrTypeIndexRoot, 2, "$I30", buildIndexRootValue(clusterSize)),
			buildNamedResidentAttr(AttrTypeData, 3, "note", content("d:note")),
		},
	})

	symlink, err := EncodeSymlinkReparse(`\??\C:\a.txt`, `C:\a.txt`, false)
	if err != nil {
		t.Fatal(err)
	}
	link := buildTestMFTRecord(t, testRecordOpts{
		flags: MFTFlagInUse, sequenceNum: 1, name: "link", namespace: NamespaceWin32,
		extraAttrs: [][]byte{buildResidentAttr(AttrTypeReparsePoint, 2, symlink)},
	})
	deleted := buildTestMFTRecord(t, testRecordOpts{
		sequenceNum: 2, name: "gone.txt", namespace: NamespaceWin32,
		extraAttrs: [][]byte{buildResidentAttr(AttrTypeData, 2, []byte("removed"))},
	})

	records := map[uint64][]byte{
		MFTEntryRoot:         root,
		fsagenFixtureA:       a,
		fsagenFixtureB:       b,
		fsagenFixtureDir:     dir,
		fsagenFixtureLink:    link,
		fsagenFixtureDeleted: deleted,
	}
	// A strict walk judges records live by the $MFT $BITMAP, which every
	// volume fsagen writes carries. The deleted file is free in it.
	bitmap := mftBitmapAttr(3, MFTEntryMFT, MFTEntryRoot,
		fsagenFixtureA, fsagenFixtureB, fsagenFixtureDir, fsagenFixtureLink)
	return openTestVolume(t, buildTestNTFSImageGeometryMFT(t, defaultTestGeometry, records, bitmap), Options{})
}

// fsagenFixtureSums is the fixture's SHA256SUMS, sorted by name as fsagen
// writes it, with each line passed through edit, which may drop it by
// returning "".
func fsagenFixtureSums(edit func(name, line string) string) string {
	var b strings.Builder
	for _, name := range []string{"a.txt", "a.txt:s", "b.txt", "b2.txt", "d:note"} {
		line := sha256Hex([]byte(fsagenFixtureContent[name])) + sha256SumsSeparator + name
		if edit != nil {
			line = edit(name, line)
		}
		if line != "" {
			b.WriteString(line + "\n")
		}
	}
	return b.String()
}

func TestCompareFsagenSums(t *testing.T) {
	drop := func(names ...string) func(string, string) string {
		return func(name, line string) string {
			for _, n := range names {
				if name == n {
					return ""
				}
			}
			return line
		}
	}

	cases := []struct {
		name string
		sums string
		want []string // A substring of each expected problem, in order
	}{
		{"matches", fsagenFixtureSums(nil), nil},
		{"wrong content", fsagenFixtureSums(func(name, line string) string {
			if name == "a.txt" {
				return sha256Hex([]byte("not alpha")) + sha256SumsSeparator + name
			}
			return line
		}), []string{"a.txt (record 24) reads with SHA-256"}},
		{"listed file absent", fsagenFixtureSums(nil) + sha256Hex(nil) + sha256SumsSeparator + "c.txt\n",
			[]string{"c.txt: "}},
		{"listed stream absent", fsagenFixtureSums(nil) + sha256Hex(nil) + sha256SumsSeparator + "b.txt:zone\n",
			[]string{"b.txt:zone: "}},
		{"file not listed", fsagenFixtureSums(drop("b.txt", "b2.txt")),
			[]string{"which SHA256SUMS does not list"}},
		{"stream not listed", fsagenFixtureSums(drop("a.txt:s")),
			[]string{"the walk delivered a.txt:s, which SHA256SUMS does not list"}},
		{"directory stream not listed", fsagenFixtureSums(drop("d:note")),
			[]string{"the walk delivered d:note, which SHA256SUMS does not list"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sums, err := parseSHA256Sums([]byte(tc.sums))
			if err != nil {
				t.Fatalf("parseSHA256Sums: %v", err)
			}

			got, err := compareFsagenSums(context.Background(), newFsagenFixtureVolume(t), sums)
			if err != nil {
				t.Fatalf("compareFsagenSums: %v", err)
			}
			if got.links != 1 {
				t.Errorf("links = %d, want 1: the symlink", got.links)
			}

			if len(got.problems) != len(tc.want) {
				t.Fatalf("got %d problems, want %d:\n%s", len(got.problems), len(tc.want), strings.Join(got.problems, "\n"))
			}
			for i, want := range tc.want {
				if !strings.Contains(got.problems[i], want) {
					t.Errorf("problem %d = %q, want it to contain %q", i, got.problems[i], want)
				}
			}
		})
	}
}

func TestParseSHA256Sums(t *testing.T) {
	digest := sha256Hex([]byte("x"))

	sums, err := parseSHA256Sums([]byte(digest + "  dir/file.txt\r\n\n" + digest + "  dir/file.txt:Zone.Identifier\n"))
	if err != nil {
		t.Fatalf("parseSHA256Sums: %v", err)
	}
	want := []fsagenSum{
		{name: "dir/file.txt", path: "dir/file.txt", sum: digest},
		{name: "dir/file.txt:Zone.Identifier", path: "dir/file.txt", stream: "Zone.Identifier", sum: digest},
	}
	if len(sums) != len(want) {
		t.Fatalf("got %d lines, want %d: %+v", len(sums), len(want), sums)
	}
	for i := range want {
		if sums[i] != want[i] {
			t.Errorf("line %d = %+v, want %+v", i+1, sums[i], want[i])
		}
	}

	for _, bad := range []string{
		digest + " *file.txt",                           // binary mode
		`\` + digest + "  file.txt",                     // escaped by sha256sum
		strings.ToUpper(digest) + "  file.txt",          // upper-case hex
		digest[:sha256HexLength-1] + "  file.txt",       // short digest
		digest + "  ",                                   // no name
		digest + "  /file.txt",                          // not from the root
		digest + "  file.txt:",                          // empty stream
		digest + "  file.txt\n" + digest + "  file.txt", // listed twice
	} {
		if _, err := parseSHA256Sums([]byte(bad)); err == nil {
			t.Errorf("parseSHA256Sums(%q) = nil error", bad)
		}
	}
}
