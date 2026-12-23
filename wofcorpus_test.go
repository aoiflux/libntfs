package libntfs

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// TestCorpusReadsWOFFiles reads the WOF-compacted files of a real volume whole,
// up to maxBytes of content, and checks that none past that is refused. A chunk
// only decodes to exactly its content's length, so a file that reads without
// error had every chunk of it make sense.
func TestCorpusReadsWOFFiles(t *testing.T) {
	const (
		readers  = 8
		maxBytes = 4 << 30 // Enough for thousands of files, in a minute or so
	)
	vol := openCorpus(t)

	records := make(chan uint64, readers)
	var files, chunks, content, refused atomic.Int64
	var wg sync.WaitGroup
	for range readers {
		wg.Go(func() {
			buf := make([]byte, 1<<20)
			for record := range records {
				file, err := vol.Open(record)
				if err != nil {
					t.Errorf("Open(%d): %v", record, err)
					continue
				}
				source := file.content.wofSource()
				if source == nil {
					refused.Add(1)
					t.Errorf("record %d (%s) is refused: %v", record, file.Name(), file.ReadSupport().BlockingError)
					continue
				}
				n, err := io.CopyBuffer(struct{ io.Writer }{io.Discard}, struct{ io.Reader }{file}, buf)
				if err != nil || n != file.Size() {
					t.Errorf("record %d (%s) read %d of %d bytes: %v", record, file.Name(), n, file.Size(), err)
				}
				if size := file.Size(); size > 10 {
					piece, whole := make([]byte, min(size/2, 5000)), make([]byte, min(size, 1<<20))
					if _, err := file.ReadAt(whole, 0); err != nil && err != io.EOF {
						t.Errorf("record %d: %v", record, err)
					}
					at := min(size, int64(len(whole))) - int64(len(piece)) - 1
					if _, err := file.ReadAt(piece, at); err != nil || !bytes.Equal(piece, whole[at:at+int64(len(piece))]) {
						t.Errorf("record %d: a piece at %d differs from the whole: %v", record, at, err)
					}
				}
				files.Add(1)
				content.Add(n)
				chunks.Add(source.chunks)
			}
		})
	}

	found, unread := 0, 0
	err := vol.WalkFiles(context.Background(), WalkConfig{Workers: WorkersAuto}, func(_ string, _ uint64, _ uint16, e *MFTEntry) error {
		if !holdsFile(e) {
			return nil
		}
		state := vol.resolveContent(e)
		if state == nil || state.kind != contentWOF {
			return nil
		}
		found++
		if content.Load() <= maxBytes || state.err != nil {
			records <- uint64(e.RecordNumber)
		} else {
			unread++
		}
		return nil
	})
	close(records)
	wg.Wait()
	if err != nil {
		t.Fatalf("WalkFiles: %v", err)
	}
	if found == 0 {
		t.Skip("the volume has no WOF-compacted files")
	}
	t.Logf("read %d of %d files, %d chunks, %d bytes; %d refused, %d left unread at the %d-byte limit",
		files.Load(), found, chunks.Load(), content.Load(), refused.Load(), unread, int64(maxBytes))
}

// TestCorpusWOFHashes checks WOF-compacted files against the SHA-256 each had
// before Windows compressed it, listed in wof-sha256.txt in the volume's root.
func TestCorpusWOFHashes(t *testing.T) {
	vol := openCorpus(t)
	list, err := vol.OpenPath("/wof-sha256.txt")
	if errors.Is(err, ErrFileNotFound) {
		t.Skip("the volume has no wof-sha256.txt")
	}
	if err != nil {
		t.Fatal(err)
	}
	lines, err := list.ReadAll()
	if err != nil {
		t.Fatal(err)
	}

	for line := range strings.Lines(string(lines)) {
		want, name, ok := strings.Cut(strings.TrimSpace(line), "  ")
		if !ok {
			t.Fatalf("wof-sha256.txt holds %q, want a hash and a name", line)
		}
		file, err := vol.OpenPath("/" + name)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		source := file.content.wofSource()
		if source == nil {
			t.Errorf("%s is not a readable WOF-compacted file: %+v", name, file.ReadSupport())
			continue
		}
		hash := sha256.New()
		if _, err := io.Copy(hash, file); err != nil {
			t.Errorf("%s: %v", name, err)
		} else if got := hex.EncodeToString(hash.Sum(nil)); got != want {
			t.Errorf("%s (%v, %d bytes): SHA-256 %s, want %s", name, source.algorithm, file.Size(), got, want)
		} else {
			t.Logf("%s: %v, %d bytes in %d chunks, %d-byte offsets", name, source.algorithm, file.Size(), source.chunks, source.offsetSize)
		}
	}
}
