package libntfs

import (
	"bytes"
	"math/rand"
	"syscall"
	"testing"
	"unsafe"
)

// Windows' own XPRESS Huffman codec, which checks this package's from outside.
var (
	ntdll                       = syscall.NewLazyDLL("ntdll.dll")
	rtlDecompressBufferEx       = ntdll.NewProc("RtlDecompressBufferEx")
	rtlCompressBuffer           = ntdll.NewProc("RtlCompressBuffer")
	rtlGetCompressionWorkSpaces = ntdll.NewProc("RtlGetCompressionWorkSpaceSize")
)

const (
	compressionFormatXpressHuff = 4
	compressionEngineMaximum    = 0x100
)

func windowsXpressWorkSpace(t testing.TB, engine uintptr) []byte {
	t.Helper()
	var compress, decompress uint32
	status, _, _ := rtlGetCompressionWorkSpaces.Call(compressionFormatXpressHuff|engine,
		uintptr(unsafe.Pointer(&compress)), uintptr(unsafe.Pointer(&decompress)))
	if status != 0 {
		t.Fatalf("RtlGetCompressionWorkSpaceSize = %#x", status)
	}
	return make([]byte, max(compress, decompress))
}

func windowsXpressDecompress(t testing.TB, src []byte, size int) ([]byte, bool) {
	t.Helper()
	work, dst, final := windowsXpressWorkSpace(t, 0), make([]byte, size), uint32(0)
	status, _, _ := rtlDecompressBufferEx.Call(compressionFormatXpressHuff,
		uintptr(unsafe.Pointer(&dst[0])), uintptr(size),
		uintptr(unsafe.Pointer(&src[0])), uintptr(len(src)),
		uintptr(unsafe.Pointer(&final)), uintptr(unsafe.Pointer(&work[0])))
	return dst, status == 0 && int(final) == size
}

func windowsXpressCompress(t testing.TB, plain []byte, engine uintptr) []byte {
	t.Helper()
	work, dst, final := windowsXpressWorkSpace(t, engine), make([]byte, 2*len(plain)+1024), uint32(0)
	status, _, _ := rtlCompressBuffer.Call(compressionFormatXpressHuff|engine,
		uintptr(unsafe.Pointer(&plain[0])), uintptr(len(plain)),
		uintptr(unsafe.Pointer(&dst[0])), uintptr(len(dst)), 4096,
		uintptr(unsafe.Pointer(&final)), uintptr(unsafe.Pointer(&work[0])))
	if status != 0 {
		t.Fatalf("RtlCompressBuffer of %d bytes = %#x", len(plain), status)
	}
	return dst[:final]
}

// TestXpressMatchesWindows decodes what Windows encodes, and has Windows decode
// what this package's test encoder does.
func TestXpressMatchesWindows(t *testing.T) {
	var d xpressDecoder
	for _, chunk := range []int{4096, 8192, 16384} {
		for _, size := range []int{1, 2, 300, chunk - 1, chunk} {
			for seed := range 12 {
				plain := wofContentBytes(chunk*(seed+1) + size)[chunk*seed:][:size]
				for _, engine := range []uintptr{0, compressionEngineMaximum} {
					got := make([]byte, size)
					if err := d.decode(got, windowsXpressCompress(t, plain, engine)); err != nil || !bytes.Equal(got, plain) {
						t.Fatalf("decoding %d bytes Windows compressed (engine %#x): %v", size, engine, err)
					}
				}
				if got, ok := windowsXpressDecompress(t, xpressCompress(plain), size); !ok || !bytes.Equal(got, plain) {
					t.Fatalf("Windows does not decode the test encoder's %d bytes", size)
				}
			}
		}
	}
}

// TestXpressDamageAgreesWithWindows damages real chunks at random. Whatever both
// decode must come out the same.
func TestXpressDamageAgreesWithWindows(t *testing.T) {
	var d xpressDecoder
	rng := rand.New(rand.NewSource(1))
	both, onlyHere, onlyWindows := 0, 0, 0
	for i := range 4000 {
		plain := wofContentBytes(8192 + i%50)[:8192]
		src := windowsXpressCompress(t, plain, 0)
		for range 1 + rng.Intn(3) {
			src[rng.Intn(len(src))] ^= 1 << rng.Intn(8)
		}
		got := make([]byte, len(plain))
		err := d.decode(got, src)
		want, ok := windowsXpressDecompress(t, src, len(plain))
		switch {
		case err == nil && ok:
			both++
			if !bytes.Equal(got, want) {
				t.Fatalf("damaged chunk %d decodes differently from Windows", i)
			}
		case err == nil:
			onlyHere++
		case ok:
			onlyWindows++
		}
	}
	t.Logf("decoded by both %d, only here %d, only by Windows %d", both, onlyHere, onlyWindows)
}
