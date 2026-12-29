package libntfs

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"math/bits"
	"sort"
)

// GetMFTEntry retrieves an MFT entry by its entry number.
// This method is thread-safe and uses caching for frequently accessed entries.
func (v *Volume) GetMFTEntry(entryNum uint64) (*MFTEntry, error) {
	if v.IsClosed() {
		return nil, ErrVolumeClosed
	}

	// Check cache first
	v.mftCacheMu.RLock()
	if entry, ok := v.mftCache[entryNum]; ok {
		v.mftCacheMu.RUnlock()
		return entry, nil
	}
	v.mftCacheMu.RUnlock()

	// Not in cache, read from disk
	entry, err := v.readMFTEntry(entryNum)
	if err != nil {
		return nil, err
	}

	// Merge attributes referenced via $ATTRIBUTE_LIST. Some system files (for
	// example $LogFile) keep primary $DATA extents in extension records. What
	// could not be merged stays on the entry, so a caller is told the entry is
	// partial rather than handed it as whole.
	entry.attrListErr = v.resolveAttributeList(entry, entryNum)

	v.cacheMFTEntry(entryNum, entry)

	return entry, nil
}

// cacheMFTEntry stores a parsed entry, if there is still room.
//
// The cache fills once and is never evicted from, so past DefaultMFTCacheSize
// every call is a no-op. Discovering that under the exclusive lock is what made
// a parallel walk slower than a sequential one: with eight workers, 48% of all
// lock delay was here. The atomic check keeps the saturated case off the write
// lock entirely.
//
// The check is racy by design. Two goroutines may both find room and both
// insert, which is harmless for a best-effort cache, and the worst outcome is a
// handful of entries past the limit or one insert skipped.
func (v *Volume) cacheMFTEntry(entryNum uint64, entry *MFTEntry) {
	if v.mftCacheFull.Load() {
		return
	}

	v.mftCacheMu.Lock()
	defer v.mftCacheMu.Unlock()

	if len(v.mftCache) >= DefaultMFTCacheSize {
		v.mftCacheFull.Store(true)
		return
	}

	v.mftCache[entryNum] = entry

	if len(v.mftCache) >= DefaultMFTCacheSize {
		v.mftCacheFull.Store(true)
	}
}

// MFTEntryCount returns the number of addressable MFT records on the volume,
// that is the total size of the $MFT data divided by the MFT record size.
//
// Every entry number in [0, count) is addressable by GetMFTEntry, but individual
// records may still fail to parse because they are unallocated, marked bad, or
// fall inside a sparse run. Callers walking the whole table should treat those as
// per-entry errors to skip rather than a reason to stop. Entry numbers at or
// above count are out of range.
//
// The count is capped at the records the volume itself could hold, that is
// volume bytes over record size, so a damaged $MFT run list cannot report an
// MFT larger than the disk. [Volume.MFTDataRunsError] reports a run list that
// does not lie inside the volume, or that maps less than the $MFT declares, in
// which case records past the count exist but no read reaches them.
//
// It returns an error only when the volume is closed or its MFT is not
// initialized; otherwise it always succeeds.
func (v *Volume) MFTEntryCount() (uint64, error) {
	if v.IsClosed() {
		return 0, ErrVolumeClosed
	}

	if v.mftRecordSize == 0 || len(v.mftDataRuns) == 0 {
		return 0, fmt.Errorf("%w: MFT not initialized", ErrInvalidMFTEntry)
	}

	return v.maxMFTEntries(), nil
}

// MFTDataRunsError reports that the $MFT's own $DATA run list cannot be trusted
// to locate every record: it does not describe a region inside this volume,
// which one flipped byte in the run list is enough to cause, or it maps less
// than the $MFT declares.
//
// nil means the run list, with any part held in $MFT extension records merged
// in, checked out against the volume's cluster count and covers the $MFT's
// declared size. A non-nil error matches [ErrInvalidMFTRuns]: a run reaches
// past the last cluster, the runs total more clusters than the volume has, or
// the runs come up short of the allocation. In the last case the error also
// matches [*MFTRunCoverageError], which names the records no read can reach,
// and joins whatever stopped an extension record from being read. The volume is
// still readable and the records the runs do map are still reachable, but the
// run list is not to be trusted. [Volume.MFTEntryCount] is at most volume bytes
// over record size whether or not this is set, so on such a volume it may be
// that ceiling rather than the figure on disk. A volume opened with
// Options.Strict fails to open in these cases instead, with a [*StrictError]
// (check "mft-runs" or "mft-coverage"), so this is always nil there.
func (v *Volume) MFTDataRunsError() error {
	return v.mftRunsErr
}

// EachMFTEntry calls fn for every parsable MFT record on the volume, in entry
// number order. Records that fail to parse are skipped silently, so a corrupt or
// unallocated entry does not end the walk. If fn returns a non-nil error,
// iteration stops and that error is returned to the caller. To fail on, or be
// told of, a live record that is skipped, use [Volume.WalkMFT] with
// WalkConfig.StopOnReadError or OnSkip.
//
// Entries visited here pass through the MFT cache, which is bounded by
// DefaultMFTCacheSize, so a full-table walk will not grow memory without limit
// and will not evict its way to a fully cached table either.
func (v *Volume) EachMFTEntry(fn func(entryNum uint64, e *MFTEntry) error) error {
	return v.WalkMFT(context.Background(), WalkConfig{}, fn)
}

func fileReferenceRecordNumber(ref uint64) uint64 {
	return ref & fileReferenceRecordMask
}

// An NTFS file reference is one 64-bit value carrying two things: the MFT record
// number in the low 48 bits and that record's sequence number in the high 16.
// The pair is the identity of a file. The record number alone is not: NTFS
// reuses records, and a reference whose sequence number no longer matches the
// record's names a file that is gone rather than one that changed.
const fileReferenceRecordMask = 0x0000FFFFFFFFFFFF

// FileReferenceEntry returns the MFT record number packed into a file reference.
//
// Use it on the packed values NTFS stores: [FileName.ParentDirectory],
// [File.FileReference], [MFTEntry.BaseRecordRef], and the references carried in
// index entries.
func FileReferenceEntry(ref uint64) uint64 {
	return ref & fileReferenceRecordMask
}

// FileReferenceSequence returns the sequence number packed into a file reference.
//
// A reference whose sequence differs from the live record's [MFTEntry.SequenceNum]
// points at a file that has since been deleted and its record reused.
func FileReferenceSequence(ref uint64) uint16 {
	return uint16(ref >> 48)
}

// MakeFileReference packs an MFT record number and sequence number into the
// 64-bit reference NTFS stores on disk.
func MakeFileReference(entryNum uint64, sequence uint16) uint64 {
	return (entryNum & fileReferenceRecordMask) | uint64(sequence)<<48
}

func buildRunEnds(runs []DataRun, bytesPerCluster uint32) []uint64 {
	if len(runs) == 0 || bytesPerCluster == 0 {
		return nil
	}

	// Every MFT lookup consults this index, so a cumulative that wrapped would
	// alias a huge entry number onto a small, valid offset and read the wrong
	// record. It saturates instead: a lookup past the real table then fails to
	// find a run rather than finding the wrong one.
	runEnds := make([]uint64, len(runs))
	var cumulative uint64
	for i, run := range runs {
		hi, runBytes := bits.Mul64(run.LengthClusters, uint64(bytesPerCluster))
		sum, carry := bits.Add64(cumulative, runBytes, 0)
		if hi != 0 || carry != 0 {
			for ; i < len(runs); i++ {
				runEnds[i] = math.MaxUint64
			}
			return runEnds
		}

		cumulative = sum
		runEnds[i] = cumulative
	}

	return runEnds
}

// rebuildMFTRunIndex recomputes the cumulative run-end index.
//
// It must be called only while the volume is being set up, before any other
// goroutine can see it. Once Open returns, mftDataRunEnds is immutable and every
// reader depends on that: it is consulted on the hot path of every MFT lookup,
// with no lock, and only never being written makes that safe.
func (v *Volume) rebuildMFTRunIndex() {
	v.mftDataRunEnds = buildRunEnds(v.mftDataRuns, v.bytesPerCluster)
}

// mftRunEnds returns the cumulative run-end index for the $MFT.
//
// The index is built during Open and is immutable afterwards. A Volume
// assembled by other means may not have one, so this falls back to computing a
// private copy rather than filling the shared field: writing it here would race
// with every concurrent reader, which is exactly the bug this replaced.
func (v *Volume) mftRunEnds() []uint64 {
	if len(v.mftDataRunEnds) == len(v.mftDataRuns) {
		return v.mftDataRunEnds
	}

	return buildRunEnds(v.mftDataRuns, v.bytesPerCluster)
}

func parseAttributeListEntries(data []byte) ([]AttributeListEntry, error) {
	const minEntryLen = 26

	var entries []AttributeListEntry
	offset := 0

	for offset < len(data) {
		if len(data)-offset < minEntryLen {
			break
		}

		entry := AttributeListEntry{}
		entry.AttributeType = ReadUint32LE(data, offset)
		entry.RecordLength = ReadUint16LE(data, offset+4)
		entry.NameLength = data[offset+6]
		entry.NameOffset = data[offset+7]
		entry.StartingVCN = ReadUint64LE(data, offset+8)
		entry.BaseFileRef = fileReferenceRecordNumber(ReadUint64LE(data, offset+16))
		entry.AttributeID = ReadUint16LE(data, offset+24)

		recordLen := int(entry.RecordLength)
		if recordLen < minEntryLen {
			return nil, fmt.Errorf("%w: invalid attribute list record length %d", ErrInvalidAttribute, recordLen)
		}
		if offset+recordLen > len(data) {
			return nil, fmt.Errorf("%w: attribute list record exceeds buffer", ErrInvalidAttribute)
		}

		if entry.NameLength > 0 {
			nameBytes := int(entry.NameLength) * 2
			nameStart := offset + int(entry.NameOffset)
			nameEnd := nameStart + nameBytes
			if int(entry.NameOffset) < minEntryLen || nameEnd > offset+recordLen {
				return nil, fmt.Errorf("%w: attribute list name out of bounds", ErrInvalidAttribute)
			}

			nameReader := NewBinaryReader(data[nameStart:nameEnd])
			name, err := nameReader.ReadUTF16String(int(entry.NameLength))
			if err != nil {
				return nil, fmt.Errorf("failed to parse attribute list name: %w", err)
			}
			entry.Name = name
		}

		entries = append(entries, entry)
		offset += recordLen
	}

	return entries, nil
}

// attrKey identifies a logical NTFS attribute stream by type and name.
type attrKey struct {
	attrType uint32
	name     string
}

// attrChunk pairs an attribute fragment with its starting VCN for ordering.
type attrChunk struct {
	startVCN uint64
	attr     *Attribute
}

// maxAttributeListSize is the longest $ATTRIBUTE_LIST NTFS allows. A longer one
// is corrupt or forged, and is refused before a buffer is allocated for it.
const maxAttributeListSize = 256 << 10

// maxListFailures is how many of a list's failures are described whatever their
// kind. An entry is cached with its AttributeListError, and records can share
// the clusters of one forged list, so the error must not grow with the list.
const maxListFailures = 8

// listFailureSentinels are the errors a caller can test an AttributeListError
// for with errors.Is. An extension record failing in a new way that callers can
// test for belongs here too, or the limit on failures can hide it.
var listFailureSentinels = [...]error{
	ErrForeignExtensionRecord,
	ErrMFTEntryUnaddressable,
	ErrMFTEntryBlank,
	ErrMFTEntryBAAD,
	ErrInvalidMFTEntry,
	ErrUpdateSequence,
	ErrInvalidAttribute,
	ErrInvalidDataRun,
}

// listFailureKinds returns the kinds err matches, a bit for each sentinel and
// one for an [*IOError].
func listFailureKinds(err error) (kinds uint) {
	for i, sentinel := range listFailureSentinels {
		if errors.Is(err, sentinel) {
			kinds |= 1 << i
		}
	}
	var ioErr *IOError
	if errors.As(err, &ioErr) {
		kinds |= 1 << len(listFailureSentinels)
	}
	return kinds
}

// listFailures collects why parts of an $ATTRIBUTE_LIST could not be merged. It
// keeps the first maxListFailures, and past those the first of each kind not
// kept yet, and counts the rest.
type listFailures struct {
	kept    []error
	kinds   uint // of the kept failures
	omitted int
}

func (f *listFailures) add(err error) {
	kinds := listFailureKinds(err)
	if len(f.kept) >= maxListFailures && kinds&^f.kinds == 0 {
		f.omitted++
		return
	}
	f.kept = append(f.kept, err)
	f.kinds |= kinds
}

// errors returns the failures kept, then the number left out if there are any.
func (f *listFailures) errors() []error {
	if f.omitted == 0 {
		return f.kept
	}
	return append(f.kept, fmt.Errorf("and %d more", f.omitted))
}

// resolveAttributeList merges attributes from MFT extension records into the
// base entry.  For non-resident attributes split across multiple records (e.g.
// large $INDEX_ALLOCATION, $DATA, $MFT) it stitches the data runs in
// VCN order so callers see a single, contiguous run-list.
//
// The merge goes as far as the volume allows: a part that cannot be read or
// found, or that sits in an extension record now another file's, is left out,
// and the rest is still merged, because a damaged file's other attributes are
// still worth reading. The returned error, which [MFTEntry.AttributeListError]
// hands to callers, describes or counts every part left out; nil means the list
// was merged whole.
func (v *Volume) resolveAttributeList(entry *MFTEntry, entryNum uint64) error {
	listData, err := v.readAttributeList(entry)
	if err != nil {
		return incompleteAttributeList(entryNum, fmt.Errorf("read list: %w", err))
	}
	if len(listData) == 0 {
		return nil
	}

	listEntries, err := parseAttributeListEntries(listData)
	if err != nil {
		return incompleteAttributeList(entryNum, fmt.Errorf("parse list: %w", err))
	}
	var failures listFailures

	// Collect extension-record chunks per logical attribute (type + name).
	// We keep startVCN from the attribute list entry, not from the attribute
	// header, because NTFS guarantees the list is sorted by VCN. keyOrder keeps
	// the merge in list order, so the attributes it appends come out the same
	// way on every call.
	chunksByKey := make(map[attrKey][]attrChunk)
	var keyOrder []attrKey

	// Cache loaded extension entries so each record is read at most once, and
	// remember which of their attributes a list entry has already claimed.
	extCache := make(map[uint64]*MFTEntry)
	unusable := make(map[uint64]bool) // reported once, however many entries name it
	claimed := make(map[*Attribute]bool)

	for _, listEntry := range listEntries {
		extNum := listEntry.BaseFileRef
		if extNum == entryNum {
			// Belongs to base record; attributes already parsed.
			continue
		}
		if extNum == MFTEntryMFT {
			// Record 0 is the $MFT's own, never another file's extension, so
			// a list naming it is damaged and the attribute is lost.
			failures.add(fmt.Errorf("attribute 0x%X %q (id %d) is listed in record 0, the $MFT's own",
				listEntry.AttributeType, listEntry.Name, listEntry.AttributeID))
			continue
		}
		if unusable[extNum] {
			continue
		}

		extEntry, ok := extCache[extNum]
		if !ok {
			var fetchErr error
			extEntry, fetchErr = v.readMFTEntry(extNum) // avoid recursive resolveAttributeList
			if fetchErr == nil {
				fetchErr = extensionOwnerError(extEntry, extNum, entry, entryNum)
			}
			if fetchErr != nil {
				unusable[extNum] = true
				failures.add(fetchErr)
				continue
			}
			extCache[extNum] = extEntry
		}

		attr := matchAttributeListEntry(extEntry, listEntry, claimed)
		if attr == nil {
			failures.add(fmt.Errorf("attribute 0x%X %q (id %d) not found in extension record %d",
				listEntry.AttributeType, listEntry.Name, listEntry.AttributeID, extNum))
			continue
		}
		claimed[attr] = true

		key := attrKey{listEntry.AttributeType, listEntry.Name}
		if _, seen := chunksByKey[key]; !seen {
			keyOrder = append(keyOrder, key)
		}
		chunksByKey[key] = append(chunksByKey[key], attrChunk{
			startVCN: listEntry.StartingVCN,
			attr:     attr,
		})
	}

	// Merge each logical attribute's chunks into the base entry.
	for _, key := range keyOrder {
		// Sort fragments by starting VCN so run-lists are contiguous.
		chunks := chunksByKey[key]
		sort.SliceStable(chunks, func(i, j int) bool {
			return chunks[i].startVCN < chunks[j].startVCN
		})

		// A resident attribute cannot be split across records, so each
		// resident chunk is an attribute in its own right -- the second and
		// later $FILE_NAMEs of a file with many hard links, for instance -- and
		// is exposed as such. Only non-resident chunks are fragments to stitch.
		nonResident := chunks[:0:0]
		for _, chunk := range chunks {
			if chunk.attr.NonResident == nil {
				entry.Attributes = append(entry.Attributes, chunk.attr)
				continue
			}
			nonResident = append(nonResident, chunk)
		}
		chunks = nonResident
		if len(chunks) == 0 {
			continue
		}

		// Find the base-record fragment for this (type, name) if present.
		var baseAttr *Attribute
		for _, attr := range entry.Attributes {
			if attr.Header.Type == key.attrType && attributeName(attr) == key.name && attr.NonResident != nil {
				baseAttr = attr
				break
			}
		}

		if baseAttr != nil {
			// Stitch extension runs onto the base attribute's run-list.
			for _, chunk := range chunks {
				if chunk.attr.NonResident == nil {
					continue
				}
				baseAttr.NonResident.DataRuns = append(
					baseAttr.NonResident.DataRuns,
					chunk.attr.NonResident.DataRuns...,
				)
			}
			// Keep the best-known size metadata. Some extension records carry
			// zeroed size fields, so never blindly overwrite base values.
			for _, chunk := range chunks {
				if chunk.attr.NonResident == nil {
					continue
				}
				if chunk.attr.NonResident.LastVCN > baseAttr.NonResident.LastVCN {
					baseAttr.NonResident.LastVCN = chunk.attr.NonResident.LastVCN
				}
				if chunk.attr.NonResident.RealSize > baseAttr.NonResident.RealSize {
					baseAttr.NonResident.RealSize = chunk.attr.NonResident.RealSize
				}
				if chunk.attr.NonResident.AllocatedSize > baseAttr.NonResident.AllocatedSize {
					baseAttr.NonResident.AllocatedSize = chunk.attr.NonResident.AllocatedSize
				}
				if chunk.attr.NonResident.InitializedSize > baseAttr.NonResident.InitializedSize {
					baseAttr.NonResident.InitializedSize = chunk.attr.NonResident.InitializedSize
				}
			}
		} else {
			// No base-record fragment exists; expose the extension fragment,
			// or stitch several together.
			if len(chunks) == 1 {
				entry.Attributes = append(entry.Attributes, chunks[0].attr)
				continue
			}

			// Multiple chunks with no base: stitch into a synthetic attribute.
			first := chunks[0].attr
			merged := &Attribute{
				Header:      first.Header,
				NonResident: &NonResidentAttribute{},
			}
			*merged.NonResident = *first.NonResident
			merged.NonResident.DataRuns = make([]DataRun, len(first.NonResident.DataRuns))
			copy(merged.NonResident.DataRuns, first.NonResident.DataRuns)

			for _, chunk := range chunks[1:] {
				if chunk.attr.NonResident == nil {
					continue
				}
				merged.NonResident.DataRuns = append(
					merged.NonResident.DataRuns,
					chunk.attr.NonResident.DataRuns...,
				)
			}
			for _, chunk := range chunks[1:] {
				if chunk.attr.NonResident == nil {
					continue
				}
				if chunk.attr.NonResident.LastVCN > merged.NonResident.LastVCN {
					merged.NonResident.LastVCN = chunk.attr.NonResident.LastVCN
				}
				if chunk.attr.NonResident.RealSize > merged.NonResident.RealSize {
					merged.NonResident.RealSize = chunk.attr.NonResident.RealSize
				}
				if chunk.attr.NonResident.AllocatedSize > merged.NonResident.AllocatedSize {
					merged.NonResident.AllocatedSize = chunk.attr.NonResident.AllocatedSize
				}
				if chunk.attr.NonResident.InitializedSize > merged.NonResident.InitializedSize {
					merged.NonResident.InitializedSize = chunk.attr.NonResident.InitializedSize
				}
			}
			entry.Attributes = append(entry.Attributes, merged)
		}
	}

	return incompleteAttributeList(entryNum, failures.errors()...)
}

// readAttributeList returns the value of entry's $ATTRIBUTE_LIST, or nil when it
// has none.
func (v *Volume) readAttributeList(entry *MFTEntry) ([]byte, error) {
	attrList := entry.FindAttribute(AttrTypeAttributeList, "")
	switch {
	case attrList == nil:
		return nil, nil
	case attrList.Resident != nil:
		return attrList.Resident.Value, nil
	case attrList.NonResident == nil:
		return nil, nil
	}

	size := attrList.NonResident.RealSize
	if size > maxAttributeListSize {
		return nil, fmt.Errorf("%w: list of %d bytes exceeds %d", ErrInvalidAttribute, size, maxAttributeListSize)
	}

	buf := make([]byte, size)
	n, err := v.ReadDataRuns(attrList.NonResident.DataRuns, 0, buf)
	// Runs that map less than the list's size come back short with no error,
	// and the entries past them are as lost as an unreadable cluster's.
	if n < len(buf) {
		if err == nil {
			err = fmt.Errorf("%w: runs map %d of the list's %d bytes", ErrInvalidDataRun, n, size)
		}
		return nil, err
	}
	return buf, nil
}

// extensionOwnerError is why record extNum, which the $ATTRIBUTE_LIST of record
// baseNum names, cannot be merged into base, or nil when it can.
//
// An extension record names its base record in its header. One that names
// another record, or none, has been taken over since the list was written, as
// a deleted file's extension records often are, and holds another file's
// attributes. While the base is in use the sequence number must match too,
// since a record written for an earlier file at the same number carries that
// file's. Once the base is deleted its own sequence number may have moved on,
// so only the record number is compared.
func extensionOwnerError(ext *MFTEntry, extNum uint64, base *MFTEntry, baseNum uint64) error {
	owner := ext.BaseRecordRef
	if FileReferenceEntry(owner) == baseNum && (!base.IsInUse() || FileReferenceSequence(owner) == base.SequenceNum) {
		return nil
	}
	names := "no base record"
	if owner != 0 {
		names = fmt.Sprintf("record %d sequence %d", FileReferenceEntry(owner), FileReferenceSequence(owner))
	}
	return wrapMFTError(extNum, "check base record", fmt.Errorf("%w: it names %s, not record %d sequence %d",
		ErrForeignExtensionRecord, names, baseNum, base.SequenceNum))
}

// incompleteAttributeList reports the parts of record entryNum's
// $ATTRIBUTE_LIST that could not be merged, or nil when there are none.
func incompleteAttributeList(entryNum uint64, failures ...error) error {
	if len(failures) == 0 {
		return nil
	}
	return wrapMFTError(entryNum, "resolve attribute list",
		fmt.Errorf("%w: %w", ErrIncompleteAttributeList, errors.Join(failures...)))
}

// AttributeListError reports that the entry's $ATTRIBUTE_LIST could not be
// resolved in full: the list itself, or an extension record it names, could not
// be read, an extension record it names belongs to another file
// ([ErrForeignExtensionRecord]), or an attribute it names was not found there.
//
// The entry then holds only what could be read: names, streams or run-list
// extents held in the missing records are absent, and a run list built from it
// maps part of the stream. It is nil when the entry has no list or the list was
// merged whole, and for an entry not read through a Volume. A non-nil error is
// an [*MFTError] on the base record that matches [ErrIncompleteAttributeList].
// A volume opened with Options.Strict refuses such a record in [Volume.Open]
// with a [*StrictError] (check "attribute-list").
//
// The error joins the first few failures and says how many more there were, so
// that a forged list cannot make it large. errors.Is and errors.As still find
// every kind of failure that occurred, such as a disk read's [*IOError],
// wherever it was in the list. A list longer than the 256 KiB NTFS allows is
// not read, and the error then matches [ErrInvalidAttribute].
func (e *MFTEntry) AttributeListError() error {
	return e.attrListErr
}

// matchAttributeListEntry finds the attribute an $ATTRIBUTE_LIST entry names
// in the extension record holding it.
//
// The attribute ID is what identifies it: a record can hold several attributes
// of one type and name, such as the $FILE_NAMEs of a file with many hard links.
// A list whose IDs do not match falls back to the first unclaimed attribute of
// that type and name, which is all a damaged list leaves to go on.
func matchAttributeListEntry(ext *MFTEntry, listEntry AttributeListEntry, claimed map[*Attribute]bool) *Attribute {
	var fallback *Attribute
	for _, attr := range ext.Attributes {
		if attr.Header.Type != listEntry.AttributeType || attributeName(attr) != listEntry.Name || claimed[attr] {
			continue
		}
		if attr.Header.AttributeID == listEntry.AttributeID {
			return attr
		}
		if fallback == nil {
			fallback = attr
		}
	}
	return fallback
}

// readMFTEntry reads an MFT entry from disk.
func (v *Volume) readMFTEntry(entryNum uint64) (*MFTEntry, error) {
	// Calculate the offset of the MFT entry
	offset, err := v.mftEntryVolumeOffset(entryNum)
	if err != nil {
		return nil, wrapMFTError(entryNum, "calculate offset", err)
	}

	return v.readMFTEntryAt(entryNum, offset)
}

// readMFTEntryAt reads an MFT entry from a specific offset.
func (v *Volume) readMFTEntryAt(entryNum uint64, offset int64) (*MFTEntry, error) {
	// Read MFT entry data
	buf := make([]byte, v.mftRecordSize)
	if _, err := v.reader.ReadAt(buf, offset); err != nil {
		// The IOError names the offset; the record number is what a caller
		// walking the table needs to report, so both travel together.
		return nil, wrapMFTError(entryNum, "read", v.ioErrorAt("read", offset, int(v.mftRecordSize), err))
	}

	// Parse MFT entry
	entry, err := v.parseMFTEntry(buf, entryNum)
	if err != nil {
		return nil, wrapMFTError(entryNum, "parse", err)
	}

	return entry, nil
}

// mftEntryVolumeOffset calculates the volume-relative byte offset of an MFT
// entry.
//
// The result is in the space v.reader reads in, which is what the two read
// paths here want. residentFragments is the one caller that reports the offset
// rather than reading from it, and it adds Options.BaseOffset itself — hence
// the name, so neither use has to guess.
func (v *Volume) mftEntryVolumeOffset(entryNum uint64) (int64, error) {
	// Calculate which cluster the MFT entry is in
	entryOffset := entryNum * uint64(v.mftRecordSize)

	if len(v.mftDataRuns) == 0 {
		return 0, errMFTEntryBeyondRuns(entryNum)
	}

	runEnds := v.mftRunEnds()

	runIdx := sort.Search(len(runEnds), func(i int) bool {
		return runEnds[i] > entryOffset
	})
	if runIdx >= len(v.mftDataRuns) {
		return 0, errMFTEntryBeyondRuns(entryNum)
	}

	run := v.mftDataRuns[runIdx]
	runStart := uint64(0)
	if runIdx > 0 {
		runStart = runEnds[runIdx-1]
	}
	offsetInRun := entryOffset - runStart

	if run.IsSparse {
		return 0, fmt.Errorf("%w: MFT entry %d is in a sparse run", ErrMFTEntryUnaddressable, entryNum)
	}

	// A run reaching past the volume is reported by MFTDataRunsError, but a
	// record there is no more this volume's than one past the runs: its bytes
	// are whatever follows the volume in the image.
	recordSize := uint64(v.mftRecordSize)
	start, inside := v.bytesInVolume(run.StartCluster, offsetInRun, recordSize)
	if inside < recordSize {
		return 0, fmt.Errorf("%w: MFT entry %d lies outside the volume", ErrMFTEntryUnaddressable, entryNum)
	}
	return int64(start), nil
}

// errMFTEntryBeyondRuns is why record entryNum cannot be located: it lies past
// the $MFT's run list.
func errMFTEntryBeyondRuns(entryNum uint64) error {
	return fmt.Errorf("%w: MFT entry %d beyond MFT size", ErrMFTEntryUnaddressable, entryNum)
}

// errMFTEntryPastRuns is the error GetMFTEntry gives for record entryNum when
// it lies past the $MFT's run list, for a walk to report without reading.
func errMFTEntryPastRuns(entryNum uint64) error {
	return wrapMFTError(entryNum, "calculate offset", errMFTEntryBeyondRuns(entryNum))
}

// parseMFTEntry parses an MFT entry from raw bytes.
func (v *Volume) parseMFTEntry(buf []byte, entryNum uint64) (*MFTEntry, error) {
	entry := &MFTEntry{}
	if err := parseMFTRecordCore(entry, buf, entryNum, v.mftRecordSize); err != nil {
		return nil, err
	}

	return entry, nil
}

// parseMFTRecordCore parses an MFT entry from raw bytes into entry, without
// requiring a Volume. recordSize is the on-disk MFT record size; it replaces the
// volume-scoped value so the same parser serves both volume-backed reads and
// standalone $MFT buffers.
//
// entry is reset first, so a caller may reuse one across many records. On error
// its contents are undefined.
//
// buf is modified in place by the update sequence (fixup) array.
func parseMFTRecordCore(entry *MFTEntry, buf []byte, entryNum uint64, recordSize uint32) error {
	if len(buf) < int(recordSize) {
		return ErrInvalidMFTEntry
	}

	// Reset the fields the header parse below does not assign, and keep the
	// attribute slice's backing array so reuse avoids regrowing it.
	entry.Reserved = 0
	entry.attrListErr = nil
	entry.UpdateSeqArray = entry.UpdateSeqArray[:0]
	entry.Attributes = entry.Attributes[:0]
	entry.RecordNumber = uint32(entryNum)

	r := NewBinaryReader(buf)

	// Parse MFT entry header
	entry.Magic, _ = r.ReadUint32()
	entry.UpdateSeqOffset, _ = r.ReadUint16()
	entry.UpdateSeqSize, _ = r.ReadUint16()
	entry.LogFileSeqNum, _ = r.ReadUint64()
	entry.SequenceNum, _ = r.ReadUint16()
	entry.HardLinkCount, _ = r.ReadUint16()
	entry.FirstAttrOffset, _ = r.ReadUint16()
	entry.Flags, _ = r.ReadUint16()
	entry.UsedSize, _ = r.ReadUint32()
	entry.AllocatedSize, _ = r.ReadUint32()
	entry.BaseRecordRef, _ = r.ReadUint64()
	entry.NextAttrID, _ = r.ReadUint16()

	// Validate magic number
	if entry.Magic != MFTMagicFILE {
		if entry.Magic == MFTMagicBAAD {
			return ErrMFTEntryBAAD
		}
		if entry.Magic == MFTMagicZERO {
			return ErrMFTEntryBlank
		}
		return fmt.Errorf("%w: invalid magic 0x%X", ErrInvalidMFTEntry, entry.Magic)
	}

	// Validate sizes
	if entry.UsedSize > entry.AllocatedSize || entry.AllocatedSize > recordSize {
		return fmt.Errorf("%w: invalid sizes (used=%d, allocated=%d, max=%d)",
			ErrInvalidMFTEntry, entry.UsedSize, entry.AllocatedSize, recordSize)
	}

	// Apply update sequence array (fixup)
	if err := applyUpdateSequence(buf, entry.UpdateSeqOffset, entry.UpdateSeqSize); err != nil {
		return fmt.Errorf("%w: update sequence failed: %w", ErrInvalidMFTEntry, err)
	}

	// Parse attributes
	if entry.FirstAttrOffset < MFTEntryHeaderSize || uint32(entry.FirstAttrOffset) >= entry.UsedSize {
		return fmt.Errorf("%w: invalid first attribute offset %d",
			ErrInvalidMFTEntry, entry.FirstAttrOffset)
	}

	attrs, err := parseAttributesInto(entry.Attributes, buf,
		int(entry.FirstAttrOffset), int(entry.UsedSize))
	if err != nil {
		return fmt.Errorf("parse attributes failed: %w", err)
	}

	// Record which MFT entry these attribute bytes came from, so an in-place
	// edit knows which record to write back.
	for _, attr := range attrs {
		attr.sourceRecord = entryNum
		attr.sourceKnown = true
	}

	entry.Attributes = attrs

	return nil
}

// ApplyFixup checks and removes the update sequence protection of a
// multi-sector record (FILE, INDX, RCRD, RSTR) in place.
//
// buf must hold the whole record. The update sequence array's offset and count
// are read from bytes 4 and 6, as every protected NTFS record stores them. The
// last two bytes of each 512-byte sector must equal the update sequence number;
// a sector where they do not was torn by an interrupted write, and ApplyFixup
// returns an error wrapping ErrUpdateSequence. buf is modified even then, up to
// the torn sector.
//
// [ProtectFixup] is the inverse.
func ApplyFixup(buf []byte) error {
	offset, count, err := fixupArray(buf)
	if err != nil {
		return err
	}
	return applyUpdateSequence(buf, offset, count)
}

// fixupArray returns the update sequence array's offset and count from a
// record header, checked against the record: the array has to fit, and so do
// the count-1 sectors it protects.
func fixupArray(buf []byte) (offset, count uint16, err error) {
	if len(buf) < 8 {
		return 0, 0, fmt.Errorf("%w: record is %d bytes, too short for a header", ErrUpdateSequence, len(buf))
	}
	offset, count = ReadUint16LE(buf, 4), ReadUint16LE(buf, 6)
	if count == 0 || int(offset) < 8 || int(offset)+2*int(count) > len(buf) ||
		(int(count)-1)*UpdateSequenceStride > len(buf) {
		return 0, 0, fmt.Errorf("%w: malformed update sequence array (offset %d, count %d, record %d bytes)",
			ErrUpdateSequence, offset, count, len(buf))
	}
	return offset, count, nil
}

// applyUpdateSequence applies the update sequence array to fix torn writes.
// The update sequence array is NTFS's mechanism for detecting incomplete writes.
func applyUpdateSequence(buf []byte, offset, size uint16) error {
	if size == 0 {
		return nil // No update sequence
	}

	if int(offset)+int(size)*2 > len(buf) {
		return ErrUpdateSequence
	}

	// Read the update sequence number
	usn := ReadUint16LE(buf, int(offset))

	// Apply fixups
	// Each sector should have the USN at its end, which gets replaced with the real value
	numFixups := int(size) - 1
	for i := 0; i < numFixups; i++ {
		sectorOffset := (i + 1) * UpdateSequenceStride
		if sectorOffset > len(buf) {
			break
		}

		// Check if the last 2 bytes of the sector match the USN
		sectorEnd := sectorOffset - 2
		storedUSN := ReadUint16LE(buf, sectorEnd)

		if storedUSN != usn {
			return fmt.Errorf("%w: mismatch at sector %d (expected 0x%X, got 0x%X)",
				ErrUpdateSequence, i, usn, storedUSN)
		}

		// Replace with the actual value from the update sequence array
		actualValue := ReadUint16LE(buf, int(offset)+2+i*2)
		WriteUint16LE(buf, sectorEnd, actualValue)
	}

	return nil
}

// parseAttributes parses all attributes in an MFT entry.
// parseAttributesInto appends the parsed attributes to dst, which may be nil or
// a zero-length slice retained from an earlier parse so its capacity is reused.
func parseAttributesInto(dst []*Attribute, buf []byte, startOffset, endOffset int) ([]*Attribute, error) {
	attrs := dst[:0]
	offset := startOffset

	for offset < endOffset {
		// Check for end marker
		if offset+4 > len(buf) {
			break
		}

		attrType := ReadUint32LE(buf, offset)
		if attrType == AttrTypeEnd {
			// End of attributes
			break
		}

		// Parse attribute
		attr, err := parseAttribute(buf, offset)
		if err != nil {
			// Some attributes may be partially damaged; continue if possible
			return attrs, fmt.Errorf("at offset %d: %w", offset, err)
		}

		attrs = append(attrs, attr)

		// Move to next attribute
		if attr.Header.Length == 0 {
			break // Prevent infinite loop
		}
		offset += int(attr.Header.Length)

		// Align to 8-byte boundary
		offset = AlignUp(offset, 8)
	}

	return attrs, nil
}

// parseAttribute parses a single attribute (calls attributes.go functions).
func parseAttribute(buf []byte, offset int) (*Attribute, error) {
	// This will be implemented in attributes.go
	// For now, provide a stub that reads the header
	return parseAttributeHeader(buf, offset)
}

// IsDirectory returns true if the MFT entry represents a directory.
func (e *MFTEntry) IsDirectory() bool {
	return e.Flags&MFTFlagDirectory != 0
}

// IsInUse returns true if the MFT entry is currently in use.
func (e *MFTEntry) IsInUse() bool {
	return e.Flags&MFTFlagInUse != 0
}

// FindAttribute finds the first attribute of the given type and name.
// If name is empty, it matches any attribute of that type.
func (e *MFTEntry) FindAttribute(attrType uint32, name string) *Attribute {
	for _, attr := range e.Attributes {
		if attr.Header.Type != attrType {
			continue
		}

		// Get attribute name
		attrName := ""
		if attr.Resident != nil {
			attrName = attr.Resident.Name
		} else if attr.NonResident != nil {
			attrName = attr.NonResident.Name
		}

		// Match name if specified
		if name == "" || attrName == name {
			return attr
		}
	}

	return nil
}

// FindAllAttributes finds all attributes of the given type.
func (e *MFTEntry) FindAllAttributes(attrType uint32) []*Attribute {
	var results []*Attribute
	for _, attr := range e.Attributes {
		if attr.Header.Type == attrType {
			results = append(results, attr)
		}
	}
	return results
}

func attributeName(attr *Attribute) string {
	if attr == nil {
		return ""
	}

	if attr.Resident != nil {
		return attr.Resident.Name
	}

	if attr.NonResident != nil {
		return attr.NonResident.Name
	}

	return ""
}

// FindPrimaryDataAttribute returns the best $DATA stream for regular file reads.
// It prefers unnamed streams to avoid selecting alternate named streams first.
func (e *MFTEntry) FindPrimaryDataAttribute() *Attribute {
	dataAttrs := e.FindAllAttributes(AttrTypeData)
	if len(dataAttrs) == 0 {
		return nil
	}

	for _, attr := range dataAttrs {
		if attributeName(attr) == "" {
			return attr
		}
	}

	return dataAttrs[0]
}

// FindPrimaryNonResidentDataAttribute returns the best non-resident $DATA stream.
// It is primarily used for $MFT, which must be located via non-resident data runs.
func (e *MFTEntry) FindPrimaryNonResidentDataAttribute() *Attribute {
	dataAttrs := e.FindAllAttributes(AttrTypeData)
	if len(dataAttrs) == 0 {
		return nil
	}

	for _, attr := range dataAttrs {
		if attr.NonResident != nil && attributeName(attr) == "" {
			return attr
		}
	}

	for _, attr := range dataAttrs {
		if attr.NonResident != nil {
			return attr
		}
	}

	for _, attr := range dataAttrs {
		if attributeName(attr) == "" {
			return attr
		}
	}

	return dataAttrs[0]
}

// FileNames returns every $FILE_NAME of the entry in attribute order: those in
// the base record first, then those $ATTRIBUTE_LIST brought in from extension
// records. A file with several hard links has one per link, and a long name
// usually has a DOS 8.3 twin.
//
// It returns ErrAttributeNotFound when the entry has none. A $FILE_NAME that
// does not parse is skipped, and the error for the first such one is returned
// alongside the names that did.
func (e *MFTEntry) FileNames() ([]*FileName, error) {
	attrs := e.FindAllAttributes(AttrTypeFileName)
	if len(attrs) == 0 {
		return nil, ErrAttributeNotFound
	}

	names := make([]*FileName, 0, len(attrs))
	var firstErr error
	for _, attr := range attrs {
		var fn *FileName
		err := fmt.Errorf("%w: $FILE_NAME is not resident", ErrInvalidAttribute)
		if attr.Resident != nil {
			fn, err = ParseFileName(attr.Resident.Value)
		}
		if err != nil {
			if firstErr == nil {
				firstErr = wrapAttributeError(AttrTypeFileName, "", "parse", err)
			}
			continue
		}
		names = append(names, fn)
	}
	return names, firstErr
}

// GetFileName returns the primary file name for this entry.
// It prefers Win32 namespace over DOS namespace.
func (e *MFTEntry) GetFileName() (*FileName, error) {
	attrs := e.FindAllAttributes(AttrTypeFileName)
	if len(attrs) == 0 {
		return nil, ErrAttributeNotFound
	}

	var bestName *FileName
	var bestNamespace uint8 = 0xFF

	for _, attr := range attrs {
		if attr.Resident == nil {
			continue
		}

		fn, err := ParseFileName(attr.Resident.Value)
		if err != nil {
			continue
		}

		// Prefer Win32 > WinDOS > POSIX > DOS
		if bestName == nil {
			bestName = fn
			bestNamespace = fn.Namespace
		} else if fn.Namespace == NamespaceWin32 && bestNamespace != NamespaceWin32 {
			bestName = fn
			bestNamespace = fn.Namespace
		} else if fn.Namespace == NamespaceWinDOS && bestNamespace != NamespaceWin32 {
			bestName = fn
			bestNamespace = fn.Namespace
		}
	}

	if bestName == nil {
		return nil, ErrAttributeNotFound
	}

	return bestName, nil
}

// GetStandardInformation returns the standard information for this entry.
//
// It returns ErrAttributeNotFound only when the entry has no
// $STANDARD_INFORMATION, as an extension record has none. One that is there but
// non-resident, which NTFS never writes, or too short to parse is damage, and
// the error matches [ErrInvalidStandardInformation].
func (e *MFTEntry) GetStandardInformation() (*StandardInformation, error) {
	attr := e.FindAttribute(AttrTypeStandardInfo, "")
	if attr == nil {
		return nil, ErrAttributeNotFound
	}
	if attr.Resident == nil {
		return nil, fmt.Errorf("%w: it is non-resident", ErrInvalidStandardInformation)
	}

	return parseStandardInformationAttribute(attr.Resident.Value)
}

// ReadDataRuns reads data from non-resident data runs.
//
// A read the runs end before filling comes back short. A read the volume
// underneath cannot satisfy comes back as an *IOError, and never as io.EOF,
// even when the cause is a run naming clusters past the end of the image: to a
// caller, io.EOF means the stream ended, and that one did not.
//
// Nothing outside the volume is read. A run naming clusters before its first
// or past its last fails the read where it leaves the volume, after the bytes
// inside it, with an error matching [ErrInvalidCluster]: on a partitioned disk
// those clusters are the next partition's. A run so long its byte length
// overflows fails with [ErrInvalidDataRun], since every run after it would be
// read at the wrong offset.
func (v *Volume) ReadDataRuns(runs []DataRun, offset int64, buf []byte) (int, error) {
	if len(buf) == 0 {
		return 0, nil
	}
	if offset < 0 {
		return 0, ErrInvalidOffset
	}

	bytesRead := 0
	offsetU := uint64(offset)
	bytesPerCluster := uint64(v.bytesPerCluster)

	startRun := 0
	currentOffset := uint64(0)

	// Fast-path for $MFT runs where cumulative run ends are cached on Volume.
	if len(runs) > 0 && len(runs) == len(v.mftDataRuns) && len(v.mftDataRunEnds) == len(v.mftDataRuns) {
		if &runs[0] == &v.mftDataRuns[0] {
			startRun = sort.Search(len(v.mftDataRunEnds), func(i int) bool {
				return v.mftDataRunEnds[i] > offsetU
			})
			if startRun >= len(runs) {
				// Past every run: short, as any read the runs end before is.
				return 0, nil
			}
			if startRun > 0 {
				currentOffset = v.mftDataRunEnds[startRun-1]
			}
		}
	}

	for runIdx := startRun; runIdx < len(runs); runIdx++ {
		run := runs[runIdx]
		hi, runBytes := bits.Mul64(run.LengthClusters, bytesPerCluster)
		runEnd, carry := bits.Add64(currentOffset, runBytes, 0)
		if hi != 0 || carry != 0 {
			return bytesRead, fmt.Errorf("%w: run %d, %d clusters long, overflows the stream's byte offsets",
				ErrInvalidDataRun, runIdx, run.LengthClusters)
		}

		// Skip runs before our offset
		if runEnd <= offsetU {
			currentOffset = runEnd
			continue
		}

		// Calculate read position within this run
		offsetInRun := uint64(0)
		if offsetU > currentOffset {
			offsetInRun = offsetU - currentOffset
		}

		readLen := int(min(uint64(len(buf)-bytesRead), runBytes-offsetInRun))

		if run.IsSparse {
			// Sparse run - fill with zeros
			clear(buf[bytesRead : bytesRead+readLen])
			bytesRead += readLen
		} else {
			n, err := v.readRun(run, offsetInRun, buf[bytesRead:bytesRead+readLen])
			bytesRead += n
			if err != nil {
				return bytesRead, err
			}
		}

		currentOffset = runEnd

		if bytesRead >= len(buf) {
			break
		}
	}

	return bytesRead, nil
}

// readRun fills dst from offsetInRun bytes into the allocated run. It reads
// what lies inside the volume, then fails where the run leaves it.
func (v *Volume) readRun(run DataRun, offsetInRun uint64, dst []byte) (int, error) {
	start, inside := v.bytesInVolume(run.StartCluster, offsetInRun, uint64(len(dst)))

	n := 0
	if inside > 0 {
		var err error
		// start came from cluster arithmetic, so it is volume-relative.
		n, err = v.readAtVolume(dst[:inside], int64(start))
		// An io.ReaderAt may report io.EOF alongside a read it filled.
		if err != nil && (n < int(inside) || !errors.Is(err, io.EOF)) {
			return n, v.runReadError(int64(start), n, int(inside), err)
		}
	}

	if int(inside) < len(dst) {
		return n, v.runOutsideVolumeError(run)
	}
	return n, nil
}

// runReadError is why a read of readLen bytes at readOffset, inside a run,
// stopped after n. io.EOF there means the run names clusters the image does not
// hold, so it is reported as io.ErrUnexpectedEOF from where the image ran out.
func (v *Volume) runReadError(readOffset int64, n, readLen int, err error) error {
	var ioErr *IOError
	switch {
	case errors.Is(err, ErrVolumeClosed):
		return err
	case errors.Is(err, io.EOF):
		return v.ioErrorAt("read", readOffset+int64(n), readLen-n, io.ErrUnexpectedEOF)
	case errors.As(err, &ioErr):
		return err
	default:
		return v.ioErrorAt("read", readOffset, readLen, err)
	}
}
