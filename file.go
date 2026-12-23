package libntfs

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"math/bits"
	"path"
	"strings"
	"sync"
	"time"
)

// File represents an open NTFS file or directory.
// Provides thread-safe access to file data and metadata.
type File struct {
	volume   *Volume
	entry    *MFTEntry
	entryNum uint64
	name     string
	isDir    bool
	size     uint64
	dataAttr *Attribute // Primary $DATA attribute

	// content says why this handle's stream is not the file's content, and is
	// nil when it is. It is resolved where the File is built rather than per
	// read, and it is set only on a handle that reads the unnamed stream: a WOF
	// file's WofCompressedData stream holds the compressed bytes and has to stay
	// readable. See content.go.
	content *contentState

	// wofChunk is the last chunk of a WOF file a read used part of.
	wofChunk wofChunkCache

	readMu  sync.Mutex
	readPos int64
}

// FileReadSupport summarizes whether and how this file's primary $DATA stream can be read.
//
// BlockingError carries why an unreadable stream is unreadable. It is excluded
// from the JSON form, where an error marshals to nothing useful; the boolean
// flags alongside it say which condition applies.
type FileReadSupport struct {
	HasData     bool `json:"has_data"`
	Resident    bool `json:"resident"`
	NonResident bool `json:"non_resident"`
	Sparse      bool `json:"sparse"`
	Compressed  bool `json:"compressed"`
	Encrypted   bool `json:"encrypted"`

	// WOFCompressed marks the unnamed $DATA stream of a file compacted by the
	// Windows Overlay Filter. That stream's clusters hold none of the file's
	// content, which is compressed in the WofCompressedData stream. Reading the
	// file decodes it from there, so Readable is true unless BlockingError says
	// why it cannot be, and the other flags describe the unnamed stream itself.
	WOFCompressed bool `json:"wof_compressed"`

	// ContentElsewhere marks the unnamed $DATA stream of a file whose content
	// is not all in it: a deduplicated, HSM or Single Instance Storage file, or
	// a placeholder whose content is not all present. BlockingError then
	// matches [ErrContentElsewhere]. It is omitted from JSON when false, so a
	// report of a volume with no such file is unchanged.
	ContentElsewhere bool `json:"content_elsewhere,omitempty"`

	Readable      bool  `json:"readable"`
	BlockingError error `json:"-"`
}

// DirEntry represents a directory entry with basic information.
//
// The times, sizes and Attributes come from the copy of $FILE_NAME the
// directory index holds, not from the file's own record. NTFS updates that copy
// only when the name itself changes, so its values can lag the file's
// $STANDARD_INFORMATION and $DATA; use [File.GetMetadata] for current times.
// The one exception is a Size of 0 on a file, which ReadDir replaces with the
// size of its $DATA, since Windows leaves it 0 for several system files.
// IsDirectory comes from the index entry's attributes as well.
type DirEntry struct {
	Name          string
	EntryNum      uint64
	SequenceNum   uint16
	IsDirectory   bool
	Deleted       bool
	Size          uint64
	AllocatedSize uint64
	CreateTime    time.Time
	ModifyTime    time.Time
	MFTChangeTime time.Time
	AccessTime    time.Time
	Attributes    uint32

	// Namespace is the name's namespace: NamespacePOSIX, NamespaceWin32,
	// NamespaceDOS or NamespaceWinDOS.
	Namespace uint8

	// ParentReference is the parent directory's packed file reference, as
	// [MakeFileReference] builds it, recorded in the entry's $FILE_NAME.
	ParentReference uint64

	// FileName is the index entry's whole $FILE_NAME.
	FileName *FileName
}

type dirTypeResolver func(entryNum uint64) (bool, error)

func resolveDirEntryIsDirectory(idxEntry IndexEntry, resolveType dirTypeResolver) bool {
	fromFileName := isDirectoryFileAttributes(idxEntry.FileName.FileAttributes)
	if resolveType == nil {
		return fromFileName
	}

	isDir, err := resolveType(idxEntry.FileReference)
	if err != nil {
		return fromFileName
	}

	return isDir
}

// isDirectoryFileAttributes reports whether a FileAttributes field marks a
// directory.
//
// NTFS sets FileAttrDupFileNameIndexPresent for a directory and leaves the Win32
// FileAttrDirectory bit clear, so the former is what an index entry actually
// carries. The Win32 bit is accepted as well, since tools that synthesise NTFS
// structures from a Win32 view do set it, and accepting both costs nothing.
//
// Strict mode is deliberately narrower: its directory-flag check (see
// verifyDirEntry) requires FileAttrDupFileNameIndexPresent on an entry naming a
// directory, and rejects a directory bit on an entry naming a file, so a key
// with only the Win32 bit lists as a directory here and fails under
// Options.Strict.
func isDirectoryFileAttributes(attributes uint32) bool {
	const directoryBits = uint32(FileAttrDupFileNameIndexPresent) | uint32(FileAttrDirectory)
	return attributes&directoryBits != 0
}

// normalizeNTFSPath normalizes user input to an NTFS-internal absolute path.
func normalizeNTFSPath(filePath string) string {
	filePath = strings.TrimSpace(filePath)
	filePath = strings.ReplaceAll(filePath, "\\", "/")

	// Allow optional drive prefix like C:/Windows or C:Windows.
	if len(filePath) >= 2 && filePath[1] == ':' {
		filePath = filePath[2:]
	}

	filePath = path.Clean(filePath)
	if filePath == "" || filePath == "." {
		return "/"
	}
	if !strings.HasPrefix(filePath, "/") {
		filePath = "/" + filePath
	}

	return filePath
}

// dirEntryAccumulator collects the entries of a single directory from every
// source that contributes to it: $INDEX_ROOT, $INDEX_ALLOCATION, and the
// optional MFT parent-link fallback.
//
// The dedup maps hold positions into entries, so all three sources have to
// append to one slice. Collecting a source into a slice of its own and
// concatenating afterwards rebases those positions: a recorded index then
// addresses an unrelated entry, or none at all. Keeping the slice and the maps
// behind one type is what stops that from being expressible.
type dirEntryAccumulator struct {
	entries []DirEntry

	// dosIndexByRef maps a file reference to the position of its 8.3 name,
	// so a long name found later can replace it in place.
	dosIndexByRef map[uint64]int
	// longSeenByRef records file references whose long name is already
	// present, so a later 8.3 name for the same file is dropped.
	longSeenByRef map[uint64]bool
	// seenByName maps reference|name to a position, collapsing the duplicate
	// names that slack-space recovery produces.
	seenByName map[string]int

	resolveType dirTypeResolver
}

func newDirEntryAccumulator(resolveType dirTypeResolver) *dirEntryAccumulator {
	return &dirEntryAccumulator{
		dosIndexByRef: make(map[uint64]int),
		longSeenByRef: make(map[uint64]bool),
		seenByName:    make(map[string]int),
		resolveType:   resolveType,
	}
}

// at reports whether pos addresses a live entry. A recorded position can only
// be stale if a caller collected entries somewhere other than this
// accumulator, which the type is arranged to prevent; the check is here so
// that a future regression degrades into a duplicate entry rather than a
// panic in the middle of a volume walk.
func (a *dirEntryAccumulator) at(pos int) bool {
	return pos >= 0 && pos < len(a.entries)
}

// add merges one index entry into the accumulated listing.
func (a *dirEntryAccumulator) add(idxEntry IndexEntry) {
	if idxEntry.FileName == nil {
		return
	}

	// NTFS has no nameless directory entry. A $FILE_NAME whose name length is
	// zero parses without error and yields one anyway, which reaches a caller
	// as an entry it can neither open, path, nor report. Real volumes do carry
	// them, in index slack and in records damaged mid-write.
	if idxEntry.FileName.Name == "" {
		return
	}

	entry := DirEntry{
		Name:          idxEntry.FileName.Name,
		EntryNum:      idxEntry.FileReference,
		SequenceNum:   idxEntry.SequenceNum,
		IsDirectory:   resolveDirEntryIsDirectory(idxEntry, a.resolveType),
		Deleted:       idxEntry.Deleted,
		Size:          idxEntry.FileName.RealSize,
		AllocatedSize: idxEntry.FileName.AllocatedSize,
		CreateTime:    idxEntry.FileName.CreateTime,
		ModifyTime:    idxEntry.FileName.ModifyTime,
		MFTChangeTime: idxEntry.FileName.MFTChangeTime,
		AccessTime:    idxEntry.FileName.AccessTime,
		Attributes:    idxEntry.FileName.FileAttributes,

		Namespace:       idxEntry.FileName.Namespace,
		ParentReference: MakeFileReference(idxEntry.FileName.ParentDirectory, idxEntry.FileName.ParentSeqNum),
		FileName:        idxEntry.FileName,
	}

	if entry.Name == "." || entry.Name == ".." {
		return
	}

	key := strings.ToLower(fmt.Sprintf("%d|%s", entry.EntryNum, entry.Name))
	if existingIdx, exists := a.seenByName[key]; exists {
		if a.at(existingIdx) {
			if a.entries[existingIdx].Deleted && !entry.Deleted {
				a.entries[existingIdx] = entry
			}
			return
		}
		delete(a.seenByName, key)
	}

	namespace := idxEntry.FileName.Namespace
	if namespace == NamespaceDOS {
		if a.longSeenByRef[entry.EntryNum] {
			return
		}
		if _, exists := a.dosIndexByRef[entry.EntryNum]; exists {
			return
		}

		a.entries = append(a.entries, entry)
		a.dosIndexByRef[entry.EntryNum] = len(a.entries) - 1
		a.seenByName[key] = len(a.entries) - 1
		return
	}

	a.longSeenByRef[entry.EntryNum] = true
	if dosIdx, exists := a.dosIndexByRef[entry.EntryNum]; exists {
		delete(a.dosIndexByRef, entry.EntryNum)
		if a.at(dosIdx) {
			// Replace the 8.3 name already recorded for this file.
			a.entries[dosIdx] = entry
			a.seenByName[key] = dosIdx
			return
		}
	}

	a.entries = append(a.entries, entry)
	a.seenByName[key] = len(a.entries) - 1
}

func mftParentLookupSequences(dirEntry *MFTEntry) []uint16 {
	seqs := []uint16{dirEntry.SequenceNum}
	if !dirEntry.IsInUse() && dirEntry.SequenceNum > 0 {
		seqs = append(seqs, dirEntry.SequenceNum-1)
	}
	return seqs
}

// maxMFTEntries returns how many MFT records are addressable on this volume.
//
// The figure comes off disk, from the $MFT's own $DATA run list, so it is
// bounded two ways. The arithmetic is checked, because a run length is an
// unbounded uint64 and the product with the cluster size can wrap — to zero in
// the worst case, which would hide the whole table rather than inflate it. And
// the result is capped at the records the volume could physically hold, because
// the $MFT cannot be larger than the disk it sits on, and every walk and every
// caller allocation is sized by this.
func (v *Volume) maxMFTEntries() uint64 {
	if v.mftRecordSize == 0 {
		return 0
	}

	ceiling := v.mftRecordCeiling()
	totalMFTBytes, ok := runListBytes(v.mftDataRuns, v.bytesPerCluster)

	// A run list whose arithmetic overflows says nothing trustworthy about how
	// large the table is, so the volume's own ceiling stands in rather than the
	// wrapped figure — which would otherwise come out as zero and hide the whole
	// table. With no volume size, the bytes counted before the overflow are the
	// only bound left.
	if !ok && v.volumeSize != 0 {
		return ceiling
	}

	return min(totalMFTBytes/uint64(v.mftRecordSize), ceiling)
}

// mftRecordCeiling is the number of MFT records the volume could physically
// hold. Open always records a volume size. A Volume assembled by other means
// may not have one, and then there is nothing to bound the run list against, so
// checked arithmetic is the only limit.
func (v *Volume) mftRecordCeiling() uint64 {
	if v.volumeSize == 0 || v.mftRecordSize == 0 {
		return math.MaxUint64
	}
	return v.volumeSize / uint64(v.mftRecordSize)
}

// runListBytes totals the bytes a run list maps. A run length is an unbounded
// uint64 off disk, so the arithmetic is checked: on overflow it returns the
// bytes counted before the run that overflowed, and false.
func runListBytes(runs []DataRun, bytesPerCluster uint32) (uint64, bool) {
	var total uint64
	for _, run := range runs {
		hi, runBytes := bits.Mul64(run.LengthClusters, uint64(bytesPerCluster))
		if hi != 0 {
			return total, false
		}
		sum, carry := bits.Add64(total, runBytes, 0)
		if carry != 0 {
			return total, false
		}
		total = sum
	}
	return total, true
}

// runsReach reports how many bytes from the start of a stream runs map,
// counting no further than end. A run whose length overflows the stream's
// offsets before end is reached is an error matching ErrInvalidDataRun.
func runsReach(runs []DataRun, bytesPerCluster uint32, end uint64) (uint64, error) {
	var reach uint64
	for _, run := range runs {
		if reach >= end {
			break
		}
		hi, runBytes := bits.Mul64(run.LengthClusters, uint64(bytesPerCluster))
		next, carry := bits.Add64(reach, runBytes, 0)
		if hi != 0 || carry != 0 {
			return reach, fmt.Errorf("%w: a run of %d clusters at stream offset %d overflows the stream's offsets",
				ErrInvalidDataRun, run.LengthClusters, reach)
		}
		reach = next
	}
	return min(reach, end), nil
}

// ensureMFTParentMap builds, once per volume, the map the parent-link fallback
// reads: for each directory, the records whose $FILE_NAMEs name it. It returns
// why a listing built from it may still be short.
//
// A record the $MFT $BITMAP marks in use may name any directory as its parent,
// so one the walk cannot deliver whole, or whose $FILE_NAMEs do not all parse,
// leaves every fallback listing incomplete. A free record that does not parse
// is free space, not a loss. Without a usable bitmap the two cannot be told
// apart, so the map is still built and the bitmap's error is what is returned.
func (v *Volume) ensureMFTParentMap() error {
	v.mftParentMapMu.RLock()
	if v.mftParentMapInit {
		loss := v.mftParentLoss
		v.mftParentMapMu.RUnlock()
		return loss
	}
	v.mftParentMapMu.RUnlock()

	v.mftParentMapMu.Lock()
	defer v.mftParentMapMu.Unlock()
	if v.mftParentMapInit {
		return v.mftParentLoss
	}

	bits, bitmapErr := v.mftBitmap()
	if errors.Is(bitmapErr, ErrVolumeClosed) {
		return bitmapErr
	}

	var lost int
	var firstLost error
	noteLost := func(err error) {
		lost++
		if firstLost == nil {
			firstLost = err
		}
	}
	cfg := WalkConfig{}
	if bitmapErr == nil {
		cfg.OnSkip = func(_ string, _ uint64, _ SkipReason, err error) error {
			noteLost(err)
			return nil
		}
	}

	parentMap := make(map[uint64]map[uint16][]IndexEntry)
	// The walk delivers from one goroutine in entry order, so the map needs no
	// synchronisation of its own. It reads names only, so it is not told of a
	// lost $STANDARD_INFORMATION.
	err := v.walkMFT(context.Background(), cfg, mftWalkView{}, func(entryNum uint64, entry *MFTEntry) error {
		if bits != nil && mftBitmapBit(bits, entryNum) {
			if err := fileNameError(entry); err != nil {
				noteLost(wrapMFTError(entryNum, "read $FILE_NAME", err))
			}
		}

		for _, attr := range entry.FindAllAttributes(AttrTypeFileName) {
			if attr.Resident == nil {
				continue
			}

			fn, err := ParseFileName(attr.Resident.Value)
			if err != nil || fn.Name == "" {
				continue
			}

			byParentSeq, ok := parentMap[fn.ParentDirectory]
			if !ok {
				byParentSeq = make(map[uint16][]IndexEntry)
				parentMap[fn.ParentDirectory] = byParentSeq
			}

			idxEntry := IndexEntry{
				FileReference: entryNum,
				SequenceNum:   entry.SequenceNum,
				Deleted:       !entry.IsInUse(),
				FileName:      fn,
			}

			byParentSeq[fn.ParentSeqNum] = append(byParentSeq[fn.ParentSeqNum], idxEntry)
		}
		return nil
	})
	if err != nil {
		// Nothing is kept, so the next listing walks again.
		return err
	}

	var loss error
	switch {
	case bitmapErr != nil:
		loss = fmt.Errorf("parent-link fallback cannot tell lost MFT records from free ones: %w", bitmapErr)
	case lost > 0:
		loss = fmt.Errorf("parent-link fallback could not read %d in-use MFT records, any of which may name this directory: %w",
			lost, firstLost)
	}

	v.mftParentMap, v.mftParentLoss, v.mftParentMapInit = parentMap, loss, true
	return loss
}

// getMFTParentCandidates returns the records whose $FILE_NAMEs name the
// directory, and why that list may be short; see ensureMFTParentMap.
func (v *Volume) getMFTParentCandidates(parentEntryNum uint64, parentEntry *MFTEntry) ([]IndexEntry, error) {
	loss := v.ensureMFTParentMap()
	if errors.Is(loss, ErrVolumeClosed) {
		return nil, loss
	}

	v.mftParentMapMu.RLock()
	defer v.mftParentMapMu.RUnlock()

	byParentSeq, ok := v.mftParentMap[parentEntryNum]
	if !ok {
		return nil, loss
	}

	seqs := mftParentLookupSequences(parentEntry)
	var out []IndexEntry
	for _, seq := range seqs {
		if candidates, ok := byParentSeq[seq]; ok {
			out = append(out, candidates...)
		}
	}

	return out, loss
}

// Open opens a file or directory by its MFT entry number.
//
// The File reads the record's unnamed $DATA stream. A record with none, and
// nothing saying it had one, such as $UsnJrnl's, reads its first named stream
// instead; use OpenStream to read such a file's streams by name. See
// ErrDataStreamLost for a record that did have one.
//
// A live record with no usable name opens too: Windows keeps records 12 to 15 in
// use with none. [File.Name] is then the record number in decimal, as in the path
// [Volume.WalkFiles] gives it under [OrphanDir], and [File.GetFileName] still
// returns why there is no name. Under Options.Strict a $FILE_NAME that is there
// but does not parse is refused with a [*StrictError] (check "file-name").
//
// An extension record holds part of another file. One with no usable name is
// refused with [ErrExtensionRecord]; one with a name opens, though it may lack
// that file's streams or the reparse point saying where its content is, so a
// caller opening every record of a walk should pass over each whose
// BaseRecordRef is not 0.
func (v *Volume) Open(entryNum uint64) (*File, error) {
	if v.IsClosed() {
		return nil, ErrVolumeClosed
	}

	entry, err := v.GetMFTEntry(entryNum)
	if err != nil {
		return nil, fmt.Errorf("failed to get MFT entry %d: %w", entryNum, err)
	}

	if !entry.IsInUse() {
		return nil, fmt.Errorf("MFT entry %d is not in use", entryNum)
	}

	if v.strict {
		// Checked first: an incomplete merge is the cause when a stream's runs
		// also come up short, and the more useful thing to report.
		if err := entry.AttributeListError(); err != nil {
			return nil, &StrictError{Record: entryNum, VCN: -1, Check: "attribute-list", Err: err}
		}
		if err := v.verifyDataCoverage(entryNum, entry); err != nil {
			return nil, err
		}
	}

	name, err := v.openName(entryNum, entry)
	if err != nil {
		return nil, err
	}

	// Find primary $DATA attribute.
	// Prefer unnamed stream so ADS ordering does not affect default reads.
	dataAttr := entry.FindPrimaryDataAttribute()
	content := v.resolveContent(entry)
	if contentStreamMissing(entry, content) {
		// The fallback to a named stream would read an alternate stream as
		// the file, and write into it.
		dataAttr = nil
	}

	file := &File{
		volume:   v,
		entry:    entry,
		entryNum: entryNum,
		name:     name,
		isDir:    entry.IsDirectory(),
		dataAttr: dataAttr,
		content:  contentForStream(content, dataAttr),
	}

	// Get size from $DATA attribute or $FILE_NAME
	if dataAttr != nil {
		if dataAttr.Resident != nil {
			file.size = uint64(len(dataAttr.Resident.Value))
		} else if dataAttr.NonResident != nil {
			file.size = dataAttr.NonResident.RealSize
		}
	} else {
		file.size = fileNameSize(entry)
	}

	return file, nil
}

// openName is the name [Volume.Open] gives record entryNum, or why it refuses a
// record nothing names.
func (v *Volume) openName(entryNum uint64, entry *MFTEntry) (string, error) {
	if fn, err := entry.GetFileName(); err == nil && fn.Name != "" {
		return fn.Name, nil
	}
	if name, ok := GetWellKnownMFTEntryName(entryNum); ok {
		return name, nil
	}
	if entry.BaseRecordRef != 0 {
		return "", wrapMFTError(entryNum, "open", fmt.Errorf("%w: it belongs to record %d",
			ErrExtensionRecord, FileReferenceEntry(entry.BaseRecordRef)))
	}
	if err := fileNameError(entry); err != nil && v.strict {
		return "", &StrictError{Record: entryNum, VCN: -1, Check: "file-name", Err: err}
	}
	return recordName(entryNum), nil
}

// OpenPath opens a file or directory by its path (e.g., "/Windows/System32/ntdll.dll").
//
// Each component is matched against the directory's live names with
// strings.EqualFold, which folds case by Unicode rules rather than through the
// volume's $UpCase table. The two agree for every name a mainstream formatter
// produces; use [Volume.UpCase] and [UpCase.Compare] over [File.ReadDir] for
// NTFS's own rule.
//
// A directory that is only partly readable is searched as far as it goes; the
// damage is reported only if the component is not found. Under Options.Strict
// that damage is fatal instead.
func (v *Volume) OpenPath(filePath string) (*File, error) {
	if v.IsClosed() {
		return nil, ErrVolumeClosed
	}

	// Normalize path
	filePath = normalizeNTFSPath(filePath)

	// Start from root
	current, err := v.Open(MFTEntryRoot)
	if err != nil {
		return nil, wrapPathError("open", filePath, "/", err)
	}

	// Handle root
	if filePath == "/" {
		return current, nil
	}

	// Split path and traverse
	parts := strings.Split(strings.Trim(filePath, "/"), "/")
	for i, part := range parts {
		if part == "" || part == "." {
			continue
		}

		pathSoFar := "/" + strings.Join(parts[:i+1], "/")

		if !current.IsDirectory() {
			return nil, wrapPathError("traverse", filePath, pathSoFar,
				fmt.Errorf("%w: %s is not a directory", ErrNotDirectory, current.name))
		}

		// Read directory entries. A partially readable directory may still
		// hold the component being looked up, so the error is deferred until
		// the search over what was recovered actually fails.
		entries, err := current.ReadDir()
		if err != nil && !isPartialDirError(err) {
			return nil, wrapPathError("readdir", filePath, pathSoFar, err)
		}
		readErr := err

		// Find matching entry
		found := false
		for _, entry := range entries {
			if entry.Deleted {
				continue
			}
			if strings.EqualFold(entry.Name, part) {
				current, err = v.Open(entry.EntryNum)
				if err != nil {
					return nil, wrapPathError("open", filePath, pathSoFar, err)
				}
				found = true
				break
			}
		}

		if !found {
			// The component is genuinely absent from what could be read, so
			// a damaged index is now the better explanation to report.
			if readErr != nil {
				return nil, wrapPathError("readdir", filePath, pathSoFar, readErr)
			}
			return nil, wrapPathError("lookup", filePath, pathSoFar,
				fmt.Errorf("%w: %s", ErrFileNotFound, pathSoFar))
		}
	}

	return current, nil
}

// Name returns the file or directory name.
func (f *File) Name() string {
	return f.name
}

// EntryNumber returns the MFT entry number.
//
// It identifies the record, not the file: NTFS reuses records, so an entry
// number recorded at one point in time may name a different file later. Pair it
// with [File.SequenceNumber], or use [File.FileReference], whenever the identity
// has to survive being written down.
func (f *File) EntryNumber() uint64 {
	return f.entryNum
}

// SequenceNumber returns the MFT record's sequence number, which NTFS increments
// each time the record is reused.
//
// It is what distinguishes this file from the next one to occupy the same
// record. A report that carries an entry number without it cannot tell a
// modified file from a deleted file whose record was handed to something else.
func (f *File) SequenceNumber() uint16 {
	if f.entry == nil {
		return 0
	}
	return f.entry.SequenceNum
}

// FileReference returns the file's 64-bit NTFS file reference: the MFT record
// number in the low 48 bits and the sequence number in the high 16, exactly as
// NTFS itself stores it in $FILE_NAME parent references, index entries, and USN
// records.
//
// It is the value to compare against [USNRecord.FileReference] and
// [USNRecord.FileSequence], and the one to record when a file's identity has to
// be meaningful across two acquisitions of the same volume. Unpack it with
// [FileReferenceEntry] and [FileReferenceSequence].
func (f *File) FileReference() uint64 {
	return MakeFileReference(f.entryNum, f.SequenceNumber())
}

// IsDirectory returns true if this is a directory.
func (f *File) IsDirectory() bool {
	return f.isDir
}

// Size returns the file size in bytes.
func (f *File) Size() int64 {
	return int64(f.size)
}

// HasData returns true when the file has a primary $DATA attribute.
func (f *File) HasData() bool {
	return f.dataAttr != nil
}

// IsCompressed returns true when the primary $DATA attribute is compressed.
func (f *File) IsCompressed() bool {
	return f.dataAttr != nil && f.dataAttr.IsCompressed()
}

// IsEncrypted returns true when the primary $DATA attribute is encrypted.
func (f *File) IsEncrypted() bool {
	return f.dataAttr != nil && f.dataAttr.IsEncrypted()
}

// IsSparse returns true when the primary $DATA attribute is sparse.
func (f *File) IsSparse() bool {
	return f.dataAttr != nil && f.dataAttr.IsSparse()
}

// ReadSupport reports whether the primary $DATA stream is readable by libntfs.
//
// The attribute's own verdict covers what the attribute can say for itself:
// whether it is resident, sparse, compressed or encrypted. Two verdicts need
// the volume and are decided here instead: a compression unit this volume
// cannot decode (or, under Options.Strict, one other than
// StandardCompressionUnit), and whether the content of a file compacted by the
// Windows Overlay Filter, which a reparse point records rather than the $DATA
// attribute, can be decoded.
func (f *File) ReadSupport() FileReadSupport {
	support := FileReadSupport{
		HasData:  f.dataAttr != nil,
		Readable: !f.isDir,
	}

	if f.isDir {
		support.BlockingError = ErrNotFile
		return support
	}

	if f.dataAttr == nil {
		// Nothing to read is an empty file, unless its stream was lost or its
		// content is elsewhere.
		applyContentSupport(&support, f.content)
		return support
	}

	support = f.dataAttr.ReadSupport()
	f.volume.applyCompressionSupport(&support, f.entryNum, f.dataAttr)
	applyContentSupport(&support, f.content)

	return support
}

// Read reads up to len(p) bytes from the file.
func (f *File) Read(p []byte) (int, error) {
	f.readMu.Lock()
	defer f.readMu.Unlock()

	n, err := f.ReadAt(p, f.readPos)
	f.readPos += int64(n)
	return n, err
}

// ReadAt reads len(p) bytes from the file starting at offset.
//
// A file compressed by NTFS or by the Windows Overlay Filter reads as its
// content. Damage in the compressed data ends the read with an error, after the
// bytes before it: [ErrInvalidWOFStream] in the overlay filter's.
//
// It returns io.EOF only at the file's end. A stream whose runs end before the
// size it declares cannot be read past them, and a read reaching there fails
// with an error matching [ErrStreamUnaddressable] after the bytes before it;
// see [Volume.ReadDataRuns] for the other ways a read can fail part way.
func (f *File) ReadAt(p []byte, offset int64) (int, error) {
	if f.volume.IsClosed() {
		return 0, ErrVolumeClosed
	}

	if f.isDir {
		return 0, ErrNotFile
	}

	if offset < 0 {
		return 0, ErrInvalidOffset
	}

	// A deduplicated or placeholder file's unnamed $DATA lacks some or all of
	// its content, as does that of a WOF-compacted file that cannot be decoded,
	// and a lost one holds none, so everything
	// below would read zeros, or nothing, and report them as content. This is
	// checked before it all: before the end of the file, since a lost stream's
	// size is only what a $FILE_NAME gives, often 0, and before the resident
	// branch, since such a file can carry a resident stub.
	if err := f.content.blockingError(); err != nil {
		return 0, err
	}

	// Past this every size would read as negative, and every read as the end
	// of the file.
	if f.size > math.MaxInt64 {
		return 0, wrapAttributeError(AttrTypeData, attributeName(f.dataAttr), "read",
			fmt.Errorf("%w: it declares %d bytes, more than a stream can hold", ErrInvalidAttribute, f.size))
	}

	if offset >= int64(f.size) {
		return 0, io.EOF
	}

	if f.dataAttr == nil {
		// Nothing says a file with no $DATA had any: it is empty.
		return 0, io.EOF
	}

	if source := f.content.wofSource(); source != nil {
		want := int(min(int64(len(p)), int64(f.size)-offset))
		n, err := f.readWOF(source, p[:want], offset)
		if err == nil && n < len(p) {
			err = io.EOF
		}
		return n, err
	}

	// Handle resident data
	if f.dataAttr.Resident != nil {
		data := f.dataAttr.Resident.Value
		if offset >= int64(len(data)) {
			return 0, io.EOF
		}

		n := copy(p, data[offset:])
		if n < len(p) {
			return n, io.EOF
		}
		return n, nil
	}

	// Handle non-resident data
	if f.dataAttr.NonResident != nil {
		// Check for unsupported features
		if f.dataAttr.IsEncrypted() {
			return 0, ErrEncryptedData
		}

		bytesToRead := len(p)
		if offset+int64(bytesToRead) > int64(f.size) {
			bytesToRead = int(int64(f.size) - offset)
		}

		if bytesToRead <= 0 {
			return 0, io.EOF
		}

		if f.dataAttr.IsCompressed() {
			if err := f.volume.compressionUnitError(f.entryNum, f.dataAttr.NonResident); err != nil {
				return 0, err
			}
		}

		// Only the bytes below the valid data length were ever written; the rest
		// read as zeros, as Windows reads them.
		stored := int(max(0, min(int64(bytesToRead), int64(f.validDataLength())-offset)))
		n, err := f.readStored(p[:stored], offset)
		if err == nil && stored < bytesToRead {
			var zeroed int
			zeroed, err = f.readUnwritten(p[stored:bytesToRead], offset+int64(stored))
			n += zeroed
		}
		if err != nil {
			return n, err
		}

		if n < len(p) {
			return n, io.EOF
		}
		return n, nil
	}

	return 0, fmt.Errorf("no data in $DATA attribute")
}

// validDataLength is how many bytes of f's non-resident stream were written:
// its InitializedSize, capped at its size.
func (f *File) validDataLength() uint64 {
	return min(f.dataAttr.NonResident.InitializedSize, f.size)
}

// readStored reads p from f's non-resident stream at offset, all of it below
// the valid data length, failing where the runs end.
func (f *File) readStored(p []byte, offset int64) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}

	if f.dataAttr.IsCompressed() {
		n, err := f.volume.readCompressedData(f.dataAttr.NonResident, offset, p)
		// io.EOF from here means the runs ran out, which the stream did not.
		if err != nil && !errors.Is(err, io.EOF) {
			return n, err
		}
		if n < len(p) {
			return n, f.runsEndError(offset + int64(n))
		}
		return n, nil
	}

	n, err := f.volume.ReadDataRuns(f.dataAttr.NonResident.DataRuns, offset, p)
	if err != nil {
		return n, err
	}
	if n < len(p) {
		return n, f.runsEndError(offset + int64(n))
	}
	return n, nil
}

// readUnwritten fills p, which starts at offset at past f's valid data length,
// with the zeros NTFS reads there. The disk is not read: those clusters were
// allocated but never written, so they hold whatever was there before,
// possibly another file's data. The runs must still reach the bytes, as they
// must for every byte of a stream, so damage past the valid data length is
// reported as it is before it.
func (f *File) readUnwritten(p []byte, at int64) (int, error) {
	end := uint64(at) + uint64(len(p))
	reach, err := runsReach(f.dataAttr.NonResident.DataRuns, f.volume.bytesPerCluster, end)
	n := int(max(reach, uint64(at)) - uint64(at))
	clear(p[:n])
	if err != nil {
		return n, wrapAttributeError(AttrTypeData, attributeName(f.dataAttr), "read", err)
	}
	if n < len(p) {
		return n, f.runsEndError(at + int64(n))
	}
	return n, nil
}

// runsEndError is why a read of f stopped at offset at, short of the size it
// declares: its runs end there. Returning io.EOF instead would end the file
// early in every caller's eyes, ReadAll's included.
func (f *File) runsEndError(at int64) error {
	return wrapAttributeError(AttrTypeData, attributeName(f.dataAttr), "read",
		fmt.Errorf("%w: it declares %d bytes and its runs end at %d", ErrStreamUnaddressable, f.size, at))
}

// ReadAll reads the entire file contents.
func (f *File) ReadAll() ([]byte, error) {
	if f.isDir {
		return nil, ErrNotFile
	}

	// Refused here as ReadAt refuses it, since the shortcut below never reads:
	// a lost stream's size is only what its $FILE_NAME gives, often 0.
	if err := f.content.blockingError(); err != nil {
		return nil, err
	}

	if f.size == 0 {
		return []byte{}, nil
	}

	if f.size > 1<<30 {
		// Limit to 1 GB for safety
		return nil, fmt.Errorf("file too large: %d bytes", f.size)
	}

	buf := make([]byte, f.size)
	n, err := f.ReadAt(buf, 0)
	if err != nil && err != io.EOF {
		return nil, err
	}

	return buf[:n], nil
}

// ReadDir reads the directory entries.
// Only valid for directories.
//
// Entries recovered from index slack, and every entry of an INDX block that is
// not live, come back with Deleted set. A block is live, as NTFS has it, when
// the B-tree reaches it from $INDEX_ROOT and $BITMAP:$I30 marks it in use; see
// readIndexAllocation for how a damaged tree falls back to the bitmap.
//
// On a damaged volume ReadDir returns the entries it could parse together with
// a *PartialDirError, so both return values can be non-nil. A caller walking a
// whole volume can then record the loss and descend into what survived instead
// of losing the subtree; a caller that wants nothing but complete listings can
// keep testing err != nil. A nil slice with a non-nil error means nothing at
// all could be read, and the error wraps ErrCorruptIndex or ErrNotDirectory.
func (f *File) ReadDir() ([]DirEntry, error) {
	if f.volume.IsClosed() {
		return nil, ErrVolumeClosed
	}

	if !f.isDir {
		return nil, ErrNotDirectory
	}

	// Find $INDEX_ROOT attribute
	indexRootAttr := f.entry.FindAttribute(AttrTypeIndexRoot, "$I30")
	if indexRootAttr == nil || indexRootAttr.Resident == nil {
		return nil, fmt.Errorf("%w: directory missing $INDEX_ROOT attribute", ErrCorruptIndex)
	}

	// Parse $INDEX_ROOT
	indexRoot, err := parseIndexRoot(indexRootAttr.Resident.Value)
	if err != nil {
		return nil, fmt.Errorf("%w: failed to parse $INDEX_ROOT: %w", ErrCorruptIndex, err)
	}

	acc := newDirEntryAccumulator(nil)

	entryListOffset := int(indexRoot.NodeHeader.EntryListOffset)
	entryListUsedEnd := int(indexRoot.NodeHeader.EntryListEnd)
	entryListAllocEnd := int(indexRoot.NodeHeader.EntryListAlloc)
	entriesStart := 16 + entryListOffset
	entriesUsedEnd := 16 + entryListUsedEnd
	entriesAllocEnd := 16 + entryListAllocEnd

	if entriesStart < 16 || entriesUsedEnd < entriesStart || entriesAllocEnd < entriesUsedEnd || entriesAllocEnd > len(indexRootAttr.Resident.Value) {
		return nil, fmt.Errorf("%w: invalid $INDEX_ROOT entry bounds (start=%d usedEnd=%d allocEnd=%d size=%d)",
			ErrCorruptIndex, entriesStart, entriesUsedEnd, entriesAllocEnd, len(indexRootAttr.Resident.Value))
	}

	rootEntriesData := indexRootAttr.Resident.Value[entriesStart:entriesAllocEnd]
	rootUsedLen := entriesUsedEnd - entriesStart
	rootEntries, err := parseIndexEntriesRecoverDeleted(rootEntriesData, rootUsedLen)
	if err != nil {
		return nil, fmt.Errorf("%w: failed to parse $INDEX_ROOT entries: %w", ErrCorruptIndex, err)
	}

	// Process index root entries (including recoverable deleted entries in slack)
	for _, idxEntry := range rootEntries {
		if idxEntry.Flags&IndexFlagLast != 0 && idxEntry.FileName == nil {
			// Last entry marker, skip
			continue
		}

		acc.add(idxEntry)
	}

	// Check if there's an $INDEX_ALLOCATION attribute (for large directories)
	var skipped int
	var indexErr, sizeErr error
	indexAllocAttr := f.entry.FindAttribute(AttrTypeIndexAllocation, "$I30")
	if indexAllocAttr != nil && indexAllocAttr.NonResident != nil {
		// A damaged $INDEX_ALLOCATION must not cost the caller the entries
		// $INDEX_ROOT already yielded, so the records that fail are counted
		// and reported rather than aborting the listing.
		skipped, indexErr = f.readIndexAllocation(indexAllocAttr.NonResident, f.volume.indexBlockSize(indexRoot), acc)
		sizeErr = f.resolveZeroSizedEntries(acc.entries)
	}

	// Optional TSK-style fallback: include children inferred from MFT
	// $FILE_NAME parent links. This can be expensive on large volumes.
	var fallbackErr error
	if f.volume.mftParentFallbackEnabled() {
		var candidates []IndexEntry
		candidates, fallbackErr = f.volume.getMFTParentCandidates(f.entryNum, f.entry)
		for _, candidate := range candidates {
			acc.add(candidate)
		}
	}
	if errors.Is(sizeErr, ErrVolumeClosed) || errors.Is(fallbackErr, ErrVolumeClosed) {
		return nil, ErrVolumeClosed
	}

	if skipped > 0 && indexErr == nil {
		indexErr = ErrCorruptIndex
	}
	if listingErr := joinErrors(indexErr, sizeErr, fallbackErr); listingErr != nil {
		partial := &PartialDirError{
			EntryNum:  f.entryNum,
			Recovered: len(acc.entries),
			Skipped:   skipped,
			Err:       listingErr,
		}
		if f.volume.strict {
			return nil, &StrictError{Record: f.entryNum, Index: "$I30", VCN: -1, Check: "partial-listing", Err: partial}
		}
		return acc.entries, partial
	}

	if f.volume.strict {
		if err := f.verifyDirectory(); err != nil {
			return nil, err
		}
	}

	return acc.entries, nil
}

// readIndexAllocation merges the entries of the $INDEX_ALLOCATION attribute
// into acc.
//
// Block i of the allocation sits at i*indexRecordSize. As in NTFS, a block is
// live when the B-tree reaches it from $INDEX_ROOT through sub-node VCNs and
// bit i of $BITMAP:$I30 is set. Every block is still scanned in physical
// order, and the entries of a block that is not live are merged as Deleted:
// either the directory released it (its bit is clear) or a merge left it
// behind with its bit set but nothing pointing at it. Its names are history,
// kept for recovery. A directory with no $BITMAP:$I30 at all is damaged;
// reachability alone then decides.
//
// The walk is tolerant. When it cannot read part of the tree -- an unreadable
// block, a cycle, a reachable block free in the bitmap -- a block it did not
// reach may sit below the damage, so such a block falls back to its bitmap
// bit alone (live when set, or when there is no $BITMAP), as before the walk
// was consulted. Strict mode reports all of these as faults instead.
//
// It returns the number of index records it had to skip. A skipped record is
// not fatal on its own -- a directory whose INDX blocks are partly damaged
// still yields the names in the blocks that survived -- but it is never
// silent, because a caller cannot otherwise tell a small directory from a
// truncated one. A free block that fails to parse is not counted: nothing live
// was lost with it. Nor is a block with no INDX magic that the tree does not
// reach, which is one the directory has not filled yet.
func (f *File) readIndexAllocation(attr *NonResidentAttribute, indexRecordSize int, acc *dirEntryAccumulator) (int, error) {
	// Read all index allocation data
	size := attr.RealSize
	if size > 1<<30 {
		// Limit to 1 GB for safety
		return 0, fmt.Errorf("%w: index allocation too large: %d bytes", ErrCorruptIndex, size)
	}

	data := make([]byte, size)
	_, err := f.volume.ReadDataRuns(attr.DataRuns, 0, data)
	if err != nil {
		return 0, fmt.Errorf("failed to read index allocation: %w", err)
	}

	// Parse index records. The record size can come from the boot sector, so a
	// damaged one can make it too small to hold even the INDX header the
	// reads below assume.
	if indexRecordSize < IndexRecordHeaderSize {
		return 0, fmt.Errorf("%w: invalid index record size: %d", ErrCorruptIndex, indexRecordSize)
	}

	bitmap, err := f.loadIndexBitmap("$I30")
	if err != nil {
		return 0, err
	}

	// The walk parses copies, so it runs before the scan below applies each
	// block's update sequence in place.
	reached, complete := f.reachableIndexBlocks("$I30", data, indexRecordSize)

	var skipped int
	for offset, block := 0, 0; offset+indexRecordSize <= len(data); offset, block = offset+indexRecordSize, block+1 {
		inUse := (bitmap == nil || bitmapBit(bitmap, block)) && (reached[block] || !complete)

		idxEntries, err := parseIndexRecord(data[offset : offset+indexRecordSize])
		if err != nil {
			// Unallocated blocks in the run are expected and carry no magic;
			// anything that claims to be an INDX record and then fails to
			// parse is a real loss and is counted. So is a live block the
			// tree points at that has no magic at all, such as one zeroed:
			// the entry pointing at it says names were there.
			if inUse && (!errors.Is(err, errNotIndexRecord) || reached[block]) {
				skipped++
			}
			continue
		}

		for _, idxEntry := range idxEntries {
			if idxEntry.Flags&IndexFlagLast != 0 && idxEntry.FileName == nil {
				continue
			}
			if !inUse {
				idxEntry.Deleted = true
			}

			acc.add(idxEntry)
		}
	}

	if skipped > 0 {
		return skipped, fmt.Errorf("%w: skipped %d unreadable index records", ErrCorruptIndex, skipped)
	}

	return 0, nil
}

// errNotIndexRecord marks a block that never claimed to be an INDX record.
// An $INDEX_ALLOCATION run routinely covers blocks the directory has not
// filled yet, so this is the one skip that is not a sign of damage.
var errNotIndexRecord = errors.New("not an index record")

// parseIndexRecord validates one INDX record and returns the index entries it
// holds, including entries recovered from slack space.
//
// The record is modified in place: applying the update sequence is what makes
// the last two bytes of every sector readable.
func parseIndexRecord(record []byte) ([]IndexEntry, error) {
	// Every read below is at a fixed offset in the INDX header or the node
	// header that follows it, so the record has to be long enough for both
	// before any of them happen. The record size comes from the boot sector,
	// which on a damaged volume can describe something far smaller.
	if len(record) < IndexRecordHeaderSize+IndexNodeHeaderSize {
		return nil, fmt.Errorf("%w: index record is %d bytes, need %d",
			ErrTruncatedRecord, len(record), IndexRecordHeaderSize+IndexNodeHeaderSize)
	}

	if ReadUint32LE(record, 0) != IndexAllocationMagic {
		return nil, errNotIndexRecord
	}

	updateSeqOffset := ReadUint16LE(record, 4)
	updateSeqSize := ReadUint16LE(record, 6)
	if err := applyUpdateSequence(record, updateSeqOffset, updateSeqSize); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCorruptIndex, err)
	}

	// Node header offsets are relative to the node header itself.
	const nodeHeaderOffset = IndexRecordHeaderSize
	entryListOffset := ReadUint32LE(record, nodeHeaderOffset)
	entryListEnd := ReadUint32LE(record, nodeHeaderOffset+4)
	entryListAlloc := ReadUint32LE(record, nodeHeaderOffset+8)
	entriesStart := nodeHeaderOffset + int(entryListOffset)
	entriesUsedEnd := nodeHeaderOffset + int(entryListEnd)
	entriesAllocEnd := nodeHeaderOffset + int(entryListAlloc)

	if entriesStart < nodeHeaderOffset || entriesUsedEnd < entriesStart ||
		entriesAllocEnd < entriesUsedEnd || entriesAllocEnd > len(record) {
		return nil, fmt.Errorf("%w: invalid index node bounds (start=%d usedEnd=%d allocEnd=%d size=%d)",
			ErrCorruptIndex, entriesStart, entriesUsedEnd, entriesAllocEnd, len(record))
	}

	// Parse entries, including slack-space records that can indicate deleted names.
	entries, err := parseIndexEntriesRecoverDeleted(record[entriesStart:entriesAllocEnd], entriesUsedEnd-entriesStart)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCorruptIndex, err)
	}

	return entries, nil
}

// resolveZeroSizedEntries fills in sizes the directory index does not carry.
//
// $FILE_NAME.RealSize is not always updated by Windows for system metadata
// files ($LogFile, $AttrDef, $Boot, $UpCase, etc.). Resolve the actual DATA
// attribute size for any non-directory entry that reports 0 bytes so callers
// see the real on-disk size.
//
// A live entry whose own record was lost keeps the 0 the index gave, which may
// be wrong, so the returned error counts those entries and names the first
// failure; recordLost says which failures are losses rather than free records.
// An entry recovered as deleted may name a record since freed or reused, which
// says nothing about this listing, so its failure is not counted.
func (f *File) resolveZeroSizedEntries(entries []DirEntry) error {
	var unresolved int
	var first error

	for i := range entries {
		if entries[i].IsDirectory || entries[i].Size != 0 {
			continue
		}
		mftEntry, err := f.volume.GetMFTEntry(entries[i].EntryNum)
		if err == nil {
			// The size is the unnamed $DATA's, and a record that lost it has
			// none to give.
			if lost := dataStreamLost(mftEntry); lost != nil {
				err = wrapMFTError(entries[i].EntryNum, "find $DATA", lost)
			}
		}
		if err != nil {
			if errors.Is(err, ErrVolumeClosed) {
				return err
			}
			if !entries[i].Deleted && f.volume.recordLost(entries[i].EntryNum, err) {
				unresolved++
				if first == nil {
					first = err
				}
			}
			continue
		}
		if dataAttr := mftEntry.FindPrimaryDataAttribute(); dataAttr != nil {
			if dataAttr.Resident != nil {
				entries[i].Size = uint64(len(dataAttr.Resident.Value))
			} else if dataAttr.NonResident != nil {
				entries[i].Size = dataAttr.NonResident.RealSize
			}
		}
	}

	if unresolved == 0 {
		return nil
	}
	return fmt.Errorf("%d entries listed with size 0 have a record that could not be read for the real size: %w",
		unresolved, first)
}

// joinErrors joins the errors that are not nil: nil when none is, and the error
// itself when only one is, so a lone cause keeps its own identity.
func joinErrors(errs ...error) error {
	var kept []error
	for _, err := range errs {
		if err != nil {
			kept = append(kept, err)
		}
	}
	switch len(kept) {
	case 0:
		return nil
	case 1:
		return kept[0]
	}
	return errors.Join(kept...)
}

// GetMetadata returns the standard information for this file.
func (f *File) GetMetadata() (*StandardInformation, error) {
	return f.entry.GetStandardInformation()
}

// GetFileName returns the file name attribute.
func (f *File) GetFileName() (*FileName, error) {
	return f.entry.GetFileName()
}

// isPartialDirError reports whether err carries entries worth keeping.
func isPartialDirError(err error) bool {
	var partial *PartialDirError
	return errors.As(err, &partial)
}

// ListFiles is a convenience method to list all files in a directory.
//
// A partially readable directory yields the files that could be recovered
// together with a *PartialDirError; see ReadDir.
func (f *File) ListFiles() ([]DirEntry, error) {
	entries, err := f.ReadDir()
	if err != nil && !isPartialDirError(err) {
		return nil, err
	}

	var files []DirEntry
	for _, entry := range entries {
		if !entry.IsDirectory {
			files = append(files, entry)
		}
	}

	return files, err
}

// ListDirectories is a convenience method to list all subdirectories.
//
// A partially readable directory yields the subdirectories that could be
// recovered together with a *PartialDirError; see ReadDir.
func (f *File) ListDirectories() ([]DirEntry, error) {
	entries, err := f.ReadDir()
	if err != nil && !isPartialDirError(err) {
		return nil, err
	}

	var dirs []DirEntry
	for _, entry := range entries {
		if entry.IsDirectory {
			dirs = append(dirs, entry)
		}
	}

	return dirs, err
}

// String returns a string representation of the file.
func (f *File) String() string {
	if f.isDir {
		return fmt.Sprintf("Directory: %s (MFT entry %d)", f.name, f.entryNum)
	}
	return fmt.Sprintf("File: %s (MFT entry %d, %d bytes)", f.name, f.entryNum, f.size)
}

// String returns a string representation of a directory entry.
func (d *DirEntry) String() string {
	typeStr := "File"
	if d.IsDirectory {
		typeStr = "Dir "
	}
	return fmt.Sprintf("[%s] %-40s %10d bytes  Modified: %s",
		typeStr, d.Name, d.Size, d.ModifyTime.Format("2006-01-02 15:04:05"))
}
