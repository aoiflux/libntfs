package libntfs

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
)

// SDSStreamName is the $Secure stream holding security descriptors.
const SDSStreamName = "$SDS"

// maxSDSSize bounds how much of $SDS is read, guarding against a corrupt
// attribute claiming an implausible length.
const maxSDSSize = 256 << 20

// sdsChunkSize is how much of $SDS is read at a time.
const sdsChunkSize = 1 << 20

// sdsMirrorDistance is how far apart the two copies of every $SDS entry lie:
// NTFS writes $SDS in 256 KiB blocks, each followed by a copy of itself.
const sdsMirrorDistance = 256 << 10

// maxDetailedSDSLosses is how many lost security IDs are described in full. The
// table is kept for the life of the Volume, and a forged $SDS can lose an ID
// every 32 bytes, each description taking several times that.
const maxDetailedSDSLosses = 256

// errSDSDetailOmitted is the one cause shared by every ID lost past
// maxDetailedSDSLosses to a copy that read but did not hold its descriptor.
var errSDSDetailOmitted = fmt.Errorf("%w: details left out, as %d lost security IDs are already described",
	ErrInvalidSecurityDescriptor, maxDetailedSDSLosses)

// sdsStreamName names $SDS in the errors a walk returns.
const sdsStreamName = "$Secure:" + SDSStreamName

// siiIndexName is the $Secure index listing every security ID in use, keyed
// by ID, each entry carrying the $SDS header of that ID's descriptor.
const siiIndexName = "$SII"

// siiKeySize is the size of a $SII key: the security ID.
const siiKeySize = 4

// SecurityWalkConfig configures [Volume.EachSecurityDescriptorWithConfig]. The
// zero value walks exactly as [Volume.EachSecurityDescriptor] does.
//
// Setting either field makes the walk account for every security ID that
// $Secure:$SII lists. $SII is the authority on which IDs exist, as the $MFT
// $BITMAP is for MFT records: each ID it lists is delivered, reported, or
// stops the walk. An $SDS entry $SII does not list is not an omission, and
// neither is a listed entry whose copy at the offset $SII gives is lost but
// whose mirror copy reads: it is delivered from the mirror. A stretch of $SDS
// that will not read therefore fails these walks only through the listed IDs
// it took with it. Without a usable $SII the walk cannot keep that promise,
// so it returns an error matching ErrInvalidSecurityIndex before delivering
// anything.
type SecurityWalkConfig struct {
	// StopOnReadError makes the walk fail at the lowest listed security ID it
	// cannot deliver, returning the [*SecurityDescriptorError] that names it,
	// after delivering every descriptor with a lower ID. OnSkip is not called.
	StopOnReadError bool

	// OnSkip is called once for each listed security ID the walk cannot
	// deliver, in ascending ID order among the descriptors it does deliver,
	// with the reason and the [*SecurityDescriptorError] naming it:
	// SkipReadError or SkipUnaddressable when the copy $SII points at could
	// not be read, SkipCorruptRecord when it was read but does not hold that
	// ID's descriptor. The skipped ID is not delivered. A nil return continues
	// the walk; an error stops it and is returned unchanged. It is called from
	// the goroutine that calls fn, never concurrently with it.
	OnSkip func(securityID uint32, reason SkipReason, err error) error
}

// SecurityDescriptorByID returns the security descriptor with the given security
// ID, as referenced by StandardInformation.SecurityID.
//
// $Secure is read and indexed on first use, then cached for the life of the
// Volume. $Secure:$SII, which lists every security ID in use, says whether an
// ID exists: one it does not list returns ErrSecurityDescriptorNotFound, and
// one it lists whose descriptor neither copy in $SDS yields returns a
// [*SecurityDescriptorError] saying why. Without a usable $SII, an ID no $SDS
// entry carries is reported absent only when all of $SDS could be read;
// otherwise the error names the stretches that could not, and does not match
// ErrSecurityDescriptorNotFound. Up to v0.3.6 every one of these IDs was
// reported absent.
func (v *Volume) SecurityDescriptorByID(securityID uint32) (*SecurityDescriptor, error) {
	table, err := v.ensureSecurityTable(context.Background())
	if err != nil {
		return nil, err
	}

	if sd, ok := table.descriptors[securityID]; ok {
		return sd, nil
	}
	if lost, ok := table.damaged[securityID]; ok {
		return nil, lost
	}
	if table.indexErr != nil && len(table.lost) > 0 {
		return nil, fmt.Errorf("security ID %d is in no part of %s that could be read, and %w, so the rest may hold it: %w",
			securityID, sdsStreamName, table.indexErr, table.lostError())
	}

	return nil, fmt.Errorf("%w: security ID %d", ErrSecurityDescriptorNotFound, securityID)
}

// EachSecurityDescriptor calls fn for every descriptor $Secure:$SDS yields, in
// ascending security ID order. If fn returns a non-nil error, iteration stops
// and that error is returned.
//
// $Secure is read and indexed once per Volume, as for
// [Volume.SecurityDescriptorByID]. Every $SDS entry has a mirror copy, which
// is used when the first copy is lost, and a descriptor $SII lists that a scan
// of $SDS steps over is read from where $SII places it. An entry that does not
// parse is passed over. So is a stretch of $SDS that will not read, or lies
// past the stream's run list, but this walk does not ask $SII what it held:
// once every other descriptor has been delivered, the walk returns a
// [*StreamError] naming it, joined with the others when there are several. Up
// to v0.3.6 a read that failed past the start of $SDS cut it short and the
// walk returned nil. [Volume.EachSecurityDescriptorWithConfig] accounts for
// each security ID instead.
func (v *Volume) EachSecurityDescriptor(fn func(securityID uint32, sd *SecurityDescriptor) error) error {
	return v.EachSecurityDescriptorWithConfig(context.Background(), SecurityWalkConfig{}, fn)
}

// EachSecurityDescriptorWithConfig is [Volume.EachSecurityDescriptor] with
// cancellation and a walk configuration: see [SecurityWalkConfig]. With the
// zero configuration it walks exactly as EachSecurityDescriptor does.
//
// Cancelling ctx stops the walk, or the first read of $Secure, and returns the
// context's error; descriptors already handed to fn stay handed over.
func (v *Volume) EachSecurityDescriptorWithConfig(ctx context.Context, cfg SecurityWalkConfig, fn func(securityID uint32, sd *SecurityDescriptor) error) error {
	if ctx == nil {
		ctx = context.Background()
	}

	table, err := v.ensureSecurityTable(ctx)
	if err != nil {
		return err
	}

	guaranteed := cfg.StopOnReadError || cfg.OnSkip != nil
	if guaranteed && table.indexErr != nil {
		return table.indexErr
	}

	ids := slices.Collect(maps.Keys(table.descriptors))
	if guaranteed {
		// With a usable $SII, damaged holds exactly the IDs it lists that no
		// copy in $SDS yields.
		ids = slices.AppendSeq(ids, maps.Keys(table.damaged))
	}
	slices.Sort(ids)

	for _, id := range ids {
		if err := ctx.Err(); err != nil {
			return err
		}

		if sd, ok := table.descriptors[id]; ok {
			if err := fn(id, sd); err != nil {
				return err
			}
			continue
		}

		lost := table.damaged[id]
		if cfg.StopOnReadError {
			return lost
		}
		if err := cfg.OnSkip(id, lost.Reason, lost); err != nil {
			return err
		}
	}

	if guaranteed {
		return nil
	}
	return table.lostError()
}

// SecurityDescriptor returns the security descriptor governing this file.
//
// A $SECURITY_DESCRIPTOR attribute on the file itself takes precedence, which is
// how older NTFS volumes and some system files store it. Otherwise the file's
// StandardInformation.SecurityID is resolved through $Secure:$SDS. A file with
// neither returns an error matching ErrSecurityDescriptorNotFound; one whose
// $STANDARD_INFORMATION is damaged, so its security ID cannot be read, returns
// one matching [ErrInvalidStandardInformation] instead.
func (f *File) SecurityDescriptor() (*SecurityDescriptor, error) {
	if f.volume.IsClosed() {
		return nil, ErrVolumeClosed
	}

	// Prefer a descriptor stored directly on the entry.
	if attr := f.entry.FindAttribute(AttrTypeSecurityDesc, ""); attr != nil {
		if attr.Resident != nil {
			return ParseSecurityDescriptor(attr.Resident.Value)
		}

		if attr.NonResident != nil {
			size := attr.NonResident.RealSize
			if size == 0 || size > maxSDSSize {
				return nil, fmt.Errorf("%w: $SECURITY_DESCRIPTOR is %d bytes",
					ErrInvalidSecurityDescriptor, size)
			}

			// Read whole or not at all: a descriptor whose runs end early
			// would parse from the part that read, with the rest zero.
			buf, err := f.volume.readAttributeValue(attr, int64(size))
			if err != nil {
				return nil, fmt.Errorf("read $SECURITY_DESCRIPTOR: %w", err)
			}

			return ParseSecurityDescriptor(buf)
		}
	}

	si, err := f.entry.GetStandardInformation()
	switch {
	case errors.Is(err, ErrAttributeNotFound):
		return nil, fmt.Errorf("%w: no $SECURITY_DESCRIPTOR and no $STANDARD_INFORMATION",
			ErrSecurityDescriptorNotFound)
	case err != nil:
		// The security ID naming the descriptor is in the damaged attribute,
		// so whether the file has one cannot be told.
		return nil, fmt.Errorf("read the file's security ID: %w", err)
	}

	return f.volume.SecurityDescriptorByID(si.SecurityID)
}

// securityTable is what one read of $Secure yields. It is not changed once
// built, so walks and lookups share it without locking.
type securityTable struct {
	descriptors map[uint32]*SecurityDescriptor      // every descriptor $SDS yields
	damaged     map[uint32]*SecurityDescriptorError // IDs known to exist whose descriptor $SDS does not yield
	lost        []*StreamError                      // stretches of $SDS that could not be read, in stream order
	indexErr    error                               // why $SII cannot list the security IDs; nil when it can
}

// sdsLocation is where $SII places a security ID's $SDS entry.
type sdsLocation struct {
	offset uint64
	length uint32
}

// ensureSecurityTable reads and indexes $Secure once per Volume. A cancelled
// read, or a closed volume, says nothing about $Secure, so it is not kept:
// the next caller reads again.
func (v *Volume) ensureSecurityTable(ctx context.Context) (*securityTable, error) {
	if v.IsClosed() {
		return nil, ErrVolumeClosed
	}

	v.securityMu.RLock()
	if v.securityInit {
		table, err := v.security, v.securityErr
		v.securityMu.RUnlock()
		return table, err
	}
	v.securityMu.RUnlock()

	v.securityMu.Lock()
	defer v.securityMu.Unlock()
	if v.securityInit {
		return v.security, v.securityErr
	}

	table, err := v.loadSecurity(ctx)
	if err != nil && (ctx.Err() != nil || errors.Is(err, ErrVolumeClosed)) {
		return nil, err
	}
	v.security, v.securityErr, v.securityInit = table, err, true

	return table, err
}

// loadSecurity reads $Secure: every descriptor $SDS yields, the stretches of
// $SDS that would not read, and, when $SII can be read, the IDs it lists that
// no copy in $SDS yields.
func (v *Volume) loadSecurity(ctx context.Context) (*securityTable, error) {
	entry, err := v.GetMFTEntry(MFTEntrySecure)
	if err != nil {
		return nil, fmt.Errorf("read $Secure: %w", err)
	}
	secure := &File{volume: v, entry: entry, entryNum: MFTEntrySecure, name: "$Secure"}

	stream, err := secure.OpenStream(SDSStreamName)
	if err != nil {
		// An $ATTRIBUTE_LIST that could not be resolved in full may be why.
		return nil, errors.Join(err, entry.AttributeListError())
	}
	size := stream.Size()
	if size > maxSDSSize {
		return nil, fmt.Errorf("%w: %s is %d bytes", ErrInvalidSecurityDescriptor, SDSStreamName, size)
	}

	table := &securityTable{}
	sds := make([]byte, size)
	if size > 0 {
		err = readStreamChunks(ctx, stream, sdsStreamName, 0, size, make([]byte, min(sdsChunkSize, size)),
			int64(v.BytesPerCluster()),
			func(data []byte, at int64) error { copy(sds[at:], data); return nil },
			table.lose)
		if err != nil {
			return nil, err
		}
	}

	var unparsed map[uint32]*SecurityDescriptorError
	table.descriptors, unparsed = parseSDSStream(sds)

	listed, err := secure.listedSecurityIDs()
	switch {
	case errors.Is(err, ErrVolumeClosed):
		return nil, err

	case err != nil:
		// Nothing says which IDs exist, so an entry header naming an ID whose
		// descriptor did not parse is the best witness that one did.
		table.indexErr = fmt.Errorf("%w: %w", ErrInvalidSecurityIndex, err)
		table.damaged = unparsed
		return table, nil
	}

	table.damaged = make(map[uint32]*SecurityDescriptorError)
	// In ID order, so that the same IDs are described in full every time.
	for _, id := range slices.Sorted(maps.Keys(listed)) {
		if _, ok := table.descriptors[id]; ok {
			continue
		}
		sd, lost := table.listedCopy(sds, id, listed[id])
		if sd != nil {
			table.descriptors[id] = sd
			continue
		}
		table.damaged[id] = lost
	}

	return table, nil
}

// lose records a stretch of $SDS that could not be read. Units lost one after
// another for the same reason make one stretch, so a dead region of the disk
// reads as one loss rather than one per cluster.
func (t *securityTable) lose(at, length int64, reason SkipReason, err error) error {
	if n := len(t.lost); n > 0 {
		last := t.lost[n-1]
		if last.Reason == reason && last.Offset+last.Length == at {
			last.Length += length
			return nil
		}
	}
	t.lost = append(t.lost, &StreamError{Stream: sdsStreamName, Offset: at, Length: length, Reason: reason, Err: err})
	return nil
}

// lostError returns the stretches of $SDS that could not be read as one
// error, or nil when all of it was read.
func (t *securityTable) lostError() error {
	switch len(t.lost) {
	case 0:
		return nil
	case 1:
		return t.lost[0]
	}
	errs := make([]error, len(t.lost))
	for i, l := range t.lost {
		errs[i] = l
	}
	return errors.Join(errs...)
}

// listedCopy reads security ID id's descriptor from the $SDS entry $SII places
// at at, or failing that from the entry's mirror copy. When neither yields it,
// the error says what happened to each, in brief once maxDetailedSDSLosses IDs
// are damaged.
func (t *securityTable) listedCopy(sds []byte, id uint32, at sdsLocation) (*SecurityDescriptor, *SecurityDescriptorError) {
	sd, reason, err := t.sdsCopy(sds, id, at.offset, at.length)
	if sd != nil {
		return sd, nil
	}
	errs := []error{err}

	// Each 256 KiB block is followed by its copy, so this one bit tells the
	// two halves of a pair apart.
	size := uint64(len(sds))
	if mirror := at.offset ^ sdsMirrorDistance; at.offset < size && mirror < size {
		copySD, _, copyErr := t.sdsCopy(sds, id, mirror, at.length)
		if copySD != nil {
			return copySD, nil
		}
		errs = append(errs, fmt.Errorf("mirror copy: %w", copyErr))
	}

	if len(t.damaged) >= maxDetailedSDSLosses {
		errs = briefSDSCauses(errs)
	}
	cause := errs[0]
	if len(errs) > 1 {
		cause = errors.Join(errs...)
	}
	return nil, &SecurityDescriptorError{SecurityID: id, Offset: at.offset, Reason: reason, Err: cause}
}

// briefSDSCauses replaces why each copy was lost with errors that exist already:
// the lost stretch it lies in, or errSDSDetailOmitted.
func briefSDSCauses(errs []error) []error {
	var brief []error
	for _, err := range errs {
		cause := errSDSDetailOmitted
		var stretch *StreamError
		if errors.As(err, &stretch) {
			cause = stretch
		}
		if !slices.Contains(brief, cause) {
			brief = append(brief, cause)
		}
	}
	return brief
}

// sdsCopy reads security ID id's descriptor from the length-byte $SDS entry at
// offset, returning it, or why that copy does not yield it.
func (t *securityTable) sdsCopy(sds []byte, id uint32, offset uint64, length uint32) (*SecurityDescriptor, SkipReason, error) {
	size := uint64(len(sds))
	if offset > size || uint64(length) > size-offset {
		return nil, SkipCorruptRecord, fmt.Errorf("%w: a %d-byte entry at 0x%X runs past the %d bytes of %s",
			ErrInvalidSecurityDescriptor, length, offset, size, sdsStreamName)
	}
	if length < SDSEntryHeaderSize {
		return nil, SkipCorruptRecord, fmt.Errorf("%w: the entry at 0x%X is %d bytes, shorter than its header",
			ErrInvalidSecurityDescriptor, offset, length)
	}

	start, end := int64(offset), int64(offset)+int64(length)
	for _, l := range t.lost {
		if l.Offset < end && start < l.Offset+l.Length {
			return nil, l.Reason, l
		}
	}

	entry := sds[start:end]
	if got := ReadUint32LE(entry, 4); got != id {
		return nil, SkipCorruptRecord, fmt.Errorf("%w: the entry at 0x%X carries security ID %d",
			ErrInvalidSecurityDescriptor, offset, got)
	}
	if got := ReadUint32LE(entry, 16); got != length {
		return nil, SkipCorruptRecord, fmt.Errorf("%w: the entry at 0x%X is %d bytes long, $SII says %d",
			ErrInvalidSecurityDescriptor, offset, got, length)
	}
	sd, err := ParseSecurityDescriptor(entry[SDSEntryHeaderSize:])
	if err != nil {
		return nil, SkipCorruptRecord, fmt.Errorf("the entry at 0x%X: %w", offset, err)
	}

	return sd, "", nil
}

// listedSecurityIDs reads $SII: every security ID in use and where its $SDS
// entry lies. An entry it cannot interpret makes the whole index unusable,
// since the IDs it might have listed would go unaccounted for.
func (f *File) listedSecurityIDs() (map[uint32]sdsLocation, error) {
	listed := make(map[uint32]sdsLocation)

	err := f.WalkIndex(siiIndexName, func(e IndexEntry, _ int, _ int64) error {
		if len(e.Key) != siiKeySize || len(e.Data) < SDSEntryHeaderSize {
			return fmt.Errorf("%w: %s entry has a %d-byte key and %d bytes of data, want %d and %d",
				ErrCorruptIndex, siiIndexName, len(e.Key), len(e.Data), siiKeySize, SDSEntryHeaderSize)
		}
		id := ReadUint32LE(e.Key, 0)
		if header := ReadUint32LE(e.Data, 4); header != id {
			return fmt.Errorf("%w: %s key %d carries the $SDS header of security ID %d",
				ErrCorruptIndex, siiIndexName, id, header)
		}
		if _, dup := listed[id]; dup {
			return fmt.Errorf("%w: %s lists security ID %d twice", ErrCorruptIndex, siiIndexName, id)
		}
		listed[id] = sdsLocation{offset: ReadUint64LE(e.Data, 8), length: ReadUint32LE(e.Data, 16)}
		return nil
	})

	return listed, err
}

// parseSDSStream walks $SDS and returns its descriptors keyed by security ID,
// and, for each ID whose entry header it found but no copy of which parsed,
// why the first copy did not, in brief past maxDetailedSDSLosses IDs.
//
// $SDS repeats its contents in mirrored blocks, so entries are deduplicated by
// security ID rather than by modelling the block layout. Malformed entries are
// skipped rather than ending the walk, so damage in one region does not hide the
// descriptors around it.
func parseSDSStream(sds []byte) (map[uint32]*SecurityDescriptor, map[uint32]*SecurityDescriptorError) {
	descriptors := make(map[uint32]*SecurityDescriptor)
	unparsed := make(map[uint32]*SecurityDescriptorError)

	for offset := 0; offset+SDSEntryHeaderSize <= len(sds); {
		securityID := ReadUint32LE(sds, offset+4)
		entryLength := int(ReadUint32LE(sds, offset+16))

		// A zero header marks unused space, which on a mirrored $SDS means the
		// remainder of this block is padding. Skip to the next 16-byte slot and
		// keep looking rather than stopping outright.
		if entryLength == 0 {
			offset = AlignUp(offset+1, 16)
			continue
		}

		if entryLength < SDSEntryHeaderSize || offset+entryLength > len(sds) {
			offset = AlignUp(offset+1, 16)
			continue
		}

		if _, seen := descriptors[securityID]; !seen {
			descriptorBytes := sds[offset+SDSEntryHeaderSize : offset+entryLength]
			sd, err := ParseSecurityDescriptor(descriptorBytes)
			switch {
			case err == nil:
				descriptors[securityID] = sd
				delete(unparsed, securityID)
			case unparsed[securityID] == nil:
				cause := errSDSDetailOmitted
				if len(unparsed) < maxDetailedSDSLosses {
					cause = fmt.Errorf("the entry at 0x%X: %w", offset, err)
				}
				unparsed[securityID] = &SecurityDescriptorError{
					SecurityID: securityID, Offset: uint64(offset), Reason: SkipCorruptRecord, Err: cause,
				}
			}
		}

		offset = AlignUp(offset+entryLength, 16)
	}

	return descriptors, unparsed
}
