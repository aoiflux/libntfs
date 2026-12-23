package libntfs

import "fmt"

// Windows Overlay Filter (WOF) system compression, which Windows calls
// CompactOS and `compact /c /exe:...` applies.
//
// A compacted file keeps nothing in its unnamed $DATA stream: that stream is
// sparse and holds only zeros. The content lives compressed in a named stream
// called WofCompressedData, and an IO_REPARSE_TAG_WOF reparse point says which
// algorithm compressed it. A reader that takes the unnamed stream for the
// content therefore returns zeros of the right length and no error, which is
// worse than failing. [File.ReadAt] decodes the named stream instead; see
// wofread.go.
//
// The layout here follows Eric Biggers' ntfs-3g-system-compression, the
// reference implementation: WOF_EXTERNAL_INFO in the reparse data, then one
// structure per provider.
const (
	// WOFCompressedDataStream is the named $DATA stream holding the compressed
	// content. [File.OpenStream] reaches it, and reading it yields the
	// compressed bytes rather than the file's content.
	WOFCompressedDataStream = "WofCompressedData"

	// WOFCurrentVersion is the only WOF_EXTERNAL_INFO version Windows writes.
	WOFCurrentVersion = 1

	// WOFProviderWIM marks content held in a WIM archive elsewhere, as a
	// Windows installation image's files are. Nothing on this volume holds it,
	// so such a file can never be read from the volume alone.
	WOFProviderWIM = 1

	// WOFProviderFile marks content held in this file's own
	// WofCompressedData stream, which is what CompactOS produces.
	WOFProviderFile = 2

	// WOFFileProviderCurrentVersion is the only file-provider structure version
	// Windows writes.
	WOFFileProviderCurrentVersion = 1

	// wofExternalInfoSize is WOF_EXTERNAL_INFO: version, then provider.
	wofExternalInfoSize = 8

	// wofFileProviderInfoSize is the file provider's structure: version, then
	// compression format.
	wofFileProviderInfoSize = 8
)

// WOFAlgorithm is the compression format a WOF file-provider reparse point
// names. The three XPRESS formats differ only in chunk size; LZX compresses
// harder over larger chunks and is what `compact /exe:lzx` selects.
type WOFAlgorithm uint32

// The FILE_PROVIDER_COMPRESSION_FORMAT values.
const (
	WOFXpress4K  WOFAlgorithm = 0
	WOFLZX       WOFAlgorithm = 1
	WOFXpress8K  WOFAlgorithm = 2
	WOFXpress16K WOFAlgorithm = 3
)

// String returns the name Windows uses for the format, as `compact /exe:`
// spells it.
func (a WOFAlgorithm) String() string {
	switch a {
	case WOFXpress4K:
		return "XPRESS4K"
	case WOFLZX:
		return "LZX"
	case WOFXpress8K:
		return "XPRESS8K"
	case WOFXpress16K:
		return "XPRESS16K"
	default:
		return fmt.Sprintf("WOFAlgorithm(%d)", uint32(a))
	}
}

// ChunkSize returns the uncompressed size of each chunk this format divides the
// content into, which is also the window a chunk's matches may reach back over.
// It returns 0 for a format libntfs does not know.
func (a WOFAlgorithm) ChunkSize() int {
	switch a {
	case WOFXpress4K:
		return 1 << 12
	case WOFXpress8K:
		return 1 << 13
	case WOFXpress16K:
		return 1 << 14
	case WOFLZX:
		return 1 << 15
	default:
		return 0
	}
}

// WOFInfo describes a WOF reparse point: the WOF_EXTERNAL_INFO header and, for
// [WOFProviderFile], the file provider's version and compression format.
//
// Algorithm is meaningful only when Provider is [WOFProviderFile]; a
// [WOFProviderWIM] file's content is not on this volume at all.
type WOFInfo struct {
	Version     uint32       `json:"version"`
	Provider    uint32       `json:"provider"`
	FileVersion uint32       `json:"file_version"`
	Algorithm   WOFAlgorithm `json:"algorithm"`
}

// ParseWOFExternalInfo decodes the data of an [ReparsePointWOF] reparse point,
// that is [ReparsePoint.Data] with the header and any GUID already stripped.
//
// Only the versions and providers Windows writes are accepted. A value libntfs
// does not recognise is an error rather than a guess, because the alternative
// is decoding a stream with the wrong algorithm and reporting the result as
// content.
func ParseWOFExternalInfo(data []byte) (WOFInfo, error) {
	var info WOFInfo

	if len(data) < wofExternalInfoSize {
		return info, fmt.Errorf("%w: WOF external info is %d bytes, need %d",
			ErrInvalidReparsePoint, len(data), wofExternalInfoSize)
	}

	info.Version = ReadUint32LE(data, 0)
	info.Provider = ReadUint32LE(data, 4)

	if info.Version != WOFCurrentVersion {
		return info, fmt.Errorf("%w: WOF external info version %d, want %d",
			ErrInvalidReparsePoint, info.Version, WOFCurrentVersion)
	}

	switch info.Provider {
	case WOFProviderWIM:
		// The provider's own structure describes a resource in a WIM file that
		// is not on this volume, so there is nothing here worth decoding.
		return info, nil

	case WOFProviderFile:
		if len(data) < wofExternalInfoSize+wofFileProviderInfoSize {
			return info, fmt.Errorf("%w: WOF file provider info is %d bytes, need %d",
				ErrInvalidReparsePoint, len(data)-wofExternalInfoSize, wofFileProviderInfoSize)
		}

		info.FileVersion = ReadUint32LE(data, wofExternalInfoSize)
		info.Algorithm = WOFAlgorithm(ReadUint32LE(data, wofExternalInfoSize+4))

		if info.FileVersion != WOFFileProviderCurrentVersion {
			return info, fmt.Errorf("%w: WOF file provider version %d, want %d",
				ErrInvalidReparsePoint, info.FileVersion, WOFFileProviderCurrentVersion)
		}
		if info.Algorithm.ChunkSize() == 0 {
			return info, fmt.Errorf("%w: WOF compression format %d",
				ErrInvalidReparsePoint, uint32(info.Algorithm))
		}

		return info, nil

	default:
		return info, fmt.Errorf("%w: WOF provider %d",
			ErrInvalidReparsePoint, info.Provider)
	}
}
