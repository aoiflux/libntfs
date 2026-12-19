package libntfs

import (
	"time"
)

// BootSector represents the NTFS boot sector (located at sector 0 in $Boot).
// It contains critical file system parameters and volume information.
type BootSector struct {
	Jump                   [3]byte   // Jump instruction
	OEMName                [8]byte   // OEM Name (usually "NTFS    ")
	BytesPerSector         uint16    // Bytes per sector (usually 512)
	SectorsPerCluster      uint8     // Sectors per cluster
	Reserved1              [26]byte  // Reserved
	MediaDescriptor        uint8     // Media descriptor
	Reserved2              [2]byte   // Reserved (always 0)
	SectorsPerTrack        uint16    // Sectors per track
	NumberOfHeads          uint16    // Number of heads
	HiddenSectors          uint32    // Hidden sectors
	Reserved3              [8]byte   // Reserved
	TotalSectors           uint64    // Total sectors in volume
	MFTCluster             uint64    // Starting cluster of $MFT
	MFTMirrorCluster       uint64    // Starting cluster of $MFTMirr
	ClustersPerMFTRecord   int8      // Clusters per MFT record (can be negative)
	Reserved4              [3]byte   // Reserved
	ClustersPerIndexRecord int8      // Clusters per index record
	Reserved5              [3]byte   // Reserved
	VolumeSerialNumber     uint64    // Volume serial number
	Checksum               uint32    // Checksum
	BootCode               [426]byte // Boot code
	EndMarker              uint16    // End of sector marker (0xAA55)
}

// MFTEntry represents a Master File Table entry.
// Each file and directory has at least one MFT entry.
type MFTEntry struct {
	Magic           uint32 // Magic number ("FILE" = 0x454C4946)
	UpdateSeqOffset uint16 // Offset to update sequence
	UpdateSeqSize   uint16 // Size of update sequence (entries + 1)
	LogFileSeqNum   uint64 // $LogFile sequence number
	SequenceNum     uint16 // Sequence number (for reuse detection)
	HardLinkCount   uint16 // Hard link count
	FirstAttrOffset uint16 // Offset to first attribute
	Flags           uint16 // Flags (in use, directory)
	UsedSize        uint32 // Used size of MFT entry
	AllocatedSize   uint32 // Allocated size of MFT entry
	BaseRecordRef   uint64 // Base file record reference
	NextAttrID      uint16 // Next attribute ID
	Reserved        uint16 // Reserved (XP+)
	RecordNumber    uint32 // MFT record number (XP+)

	// Parsed data (not from disk)
	UpdateSeqArray []uint16     // Update sequence array
	Attributes     []*Attribute // List of attributes

	attrListErr error // Why $ATTRIBUTE_LIST was not merged in full; see AttributeListError
}

// MFT entry flags
const (
	MFTFlagInUse     = 0x0001 // Entry is in use
	MFTFlagDirectory = 0x0002 // Entry has a $I30 index (a directory)
	MFTFlagIsExtend  = 0x0004 // Entry is in $Extend (libntfs-3g MFT_RECORD_IS_4)
	MFTFlagViewIndex = 0x0008 // Entry has a view index ($Secure, $Quota, $ObjId, $Reparse)
)

// MFT magic values
const (
	MFTMagicFILE = 0x454C4946 // "FILE"
	MFTMagicBAAD = 0x44414142 // "BAAD" - corrupted entry
	MFTMagicZERO = 0x00000000 // Unallocated entry
)

// Well-known MFT entry numbers
const (
	MFTEntryMFT     = 0  // $MFT - Master File Table
	MFTEntryMFTMirr = 1  // $MFTMirr - MFT Mirror
	MFTEntryLogFile = 2  // $LogFile - Transaction log
	MFTEntryVolume  = 3  // $Volume - Volume metadata
	MFTEntryAttrDef = 4  // $AttrDef - Attribute definitions
	MFTEntryRoot    = 5  // Root directory "."
	MFTEntryBitmap  = 6  // $Bitmap - Cluster allocation bitmap
	MFTEntryBoot    = 7  // $Boot - Boot sector
	MFTEntryBadClus = 8  // $BadClus - Bad cluster list
	MFTEntrySecure  = 9  // $Secure - Security descriptors
	MFTEntryUpCase  = 10 // $UpCase - Uppercase conversion table
	MFTEntryExtend  = 11 // $Extend - Extended metadata directory

	// SystemEntryCount is the number of entries reserved for NTFS metadata
	// files: 0 to 15. 0 to 11 are the named files above; 12 to 15 are
	// reserved and unnamed.
	SystemEntryCount = 16

	// FirstUserEntry is the first entry that is not reserved. Windows and
	// mkntfs mark 0 to 23 in use and allocate $Extend's children and every
	// ordinary file from 24 on.
	FirstUserEntry = 24
)

// AttributeHeader is the common header for all NTFS attributes.
type AttributeHeader struct {
	Type        uint32 // Attribute type
	Length      uint32 // Length of attribute (including header)
	NonResident uint8  // 0 = resident, 1 = non-resident
	NameLength  uint8  // Length of attribute name
	NameOffset  uint16 // Offset to attribute name
	Flags       uint16 // Attribute flags
	AttributeID uint16 // Unique attribute ID within MFT entry

	// RecordOffset is the attribute's byte offset within the MFT record it was
	// parsed from, which locates it for in-place edits and for reporting.
	RecordOffset int
}

// Attribute flags
const (
	AttrFlagCompressed = 0x0001 // Attribute is compressed
	AttrFlagEncrypted  = 0x4000 // Attribute is encrypted
	AttrFlagSparse     = 0x8000 // Attribute is sparse
)

// ResidentAttribute represents a resident attribute (data stored in MFT).
type ResidentAttribute struct {
	Header      AttributeHeader
	ValueLength uint32 // Length of attribute value
	ValueOffset uint16 // Offset to attribute value
	IndexedFlag uint8  // Indexed flag
	Reserved    uint8  // Reserved
	Name        string // Attribute name (UTF-16 converted to UTF-8)
	Value       []byte // Attribute value
}

// NonResidentAttribute represents a non-resident attribute (data outside MFT).
type NonResidentAttribute struct {
	Header          AttributeHeader
	StartingVCN     uint64    // Starting Virtual Cluster Number
	LastVCN         uint64    // Last Virtual Cluster Number
	DataRunOffset   uint16    // Offset to data runs
	CompressionUnit uint16    // Compression unit size (2^x)
	Reserved        uint32    // Reserved
	AllocatedSize   uint64    // Allocated size of stream
	RealSize        uint64    // Actual size of stream
	InitializedSize uint64    // Initialized stream size
	Name            string    // Attribute name
	DataRuns        []DataRun // Parsed data runs
}

// DataRun represents a contiguous run of clusters.
type DataRun struct {
	LengthClusters uint64 // Length in clusters
	StartCluster   int64  // Starting cluster (relative or absolute)
	IsSparse       bool   // True if sparse (no allocated clusters)
}

// Attribute wraps either resident or non-resident attributes.
type Attribute struct {
	Header      AttributeHeader
	Resident    *ResidentAttribute
	NonResident *NonResidentAttribute

	// sourceRecord is the MFT entry the attribute was parsed from, which is not
	// necessarily the entry holding it once $ATTRIBUTE_LIST merging has run.
	// sourceKnown is false for attributes synthesised by merging, whose bytes
	// exist in no single record.
	sourceRecord uint64
	sourceKnown  bool
}

// Attribute types
const (
	AttrTypeStandardInfo    = 0x10  // Standard information
	AttrTypeAttributeList   = 0x20  // Attribute list
	AttrTypeFileName        = 0x30  // File name
	AttrTypeObjectID        = 0x40  // Object ID
	AttrTypeSecurityDesc    = 0x50  // Security descriptor
	AttrTypeVolumeName      = 0x60  // Volume name
	AttrTypeVolumeInfo      = 0x70  // Volume information
	AttrTypeData            = 0x80  // Data
	AttrTypeIndexRoot       = 0x90  // Index root
	AttrTypeIndexAllocation = 0xA0  // Index allocation
	AttrTypeBitmap          = 0xB0  // Bitmap
	AttrTypeReparsePoint    = 0xC0  // Reparse point
	AttrTypeEAInfo          = 0xD0  // EA information
	AttrTypeEA              = 0xE0  // EA
	AttrTypePropertySet     = 0xF0  // Property set
	AttrTypeLoggedUtility   = 0x100 // Logged utility stream

	// AttrTypeEnd is the type that ends a record's attribute list.
	AttrTypeEnd = 0xFFFFFFFF
)

// $AttrDef flags, as libntfs-3g's layout.h names them. Each $AttrDef entry
// carries them in the le32 at offset 0x8C.
const (
	AttrDefIndexable      = 0x02 // The attribute can be indexed
	AttrDefMultiple       = 0x04 // A record can hold more than one
	AttrDefNotZero        = 0x08 // The value must hold at least one non-zero byte
	AttrDefIndexedUnique  = 0x10 // An indexed value must be unique
	AttrDefNamedUnique    = 0x20 // A named attribute's name must be unique
	AttrDefMustBeResident = 0x40 // The attribute is always resident
	// AttrDefAlwaysLog marks an attribute whose changes are always logged,
	// resident or not. Some references call 0x80 "always non-resident"; on
	// disk it is set for $ATTRIBUTE_LIST, $DATA, $EA and
	// $LOGGED_UTILITY_STREAM, which can all be resident.
	AttrDefAlwaysLog = 0x80
)

// StandardInformation represents the $STANDARD_INFORMATION attribute.
type StandardInformation struct {
	CreateTime        time.Time // File creation time
	ModifyTime        time.Time // File modification time
	MFTChangeTime     time.Time // MFT entry change time
	AccessTime        time.Time // File access time
	FileAttributes    uint32    // DOS file attributes
	MaxVersions       uint32    // Maximum versions
	VersionNumber     uint32    // Version number
	ClassID           uint32    // Class ID
	OwnerID           uint32    // Owner ID (2K+)
	SecurityID        uint32    // Security ID (2K+)
	QuotaCharged      uint64    // Quota charged (2K+)
	UpdateSequenceNum uint64    // Update sequence number (2K+)
}

// File attribute flags
const (
	FileAttrReadOnly          = 0x0001
	FileAttrHidden            = 0x0002
	FileAttrSystem            = 0x0004
	FileAttrDirectory         = 0x0010
	FileAttrArchive           = 0x0020
	FileAttrDevice            = 0x0040
	FileAttrNormal            = 0x0080
	FileAttrTemporary         = 0x0100
	FileAttrSparseFile        = 0x0200
	FileAttrReparsePoint      = 0x0400
	FileAttrCompressed        = 0x0800
	FileAttrOffline           = 0x1000
	FileAttrNotContentIndexed = 0x2000
	FileAttrEncrypted         = 0x4000

	// FileAttrRecallOnDataAccess is how Windows marks a file whose content is
	// not all on local storage: reading it makes a filter fetch the rest, as the
	// cloud files filter and Azure File Sync do. Only such a filter sets it.
	FileAttrRecallOnDataAccess = 0x00400000

	// FileAttrDupFileNameIndexPresent is how NTFS marks a directory in the
	// FileAttributes field of $FILE_NAME and $STANDARD_INFORMATION.
	//
	// It is not FileAttrDirectory. That constant is the Win32
	// FILE_ATTRIBUTE_DIRECTORY value the API reports to applications, and NTFS
	// does not store it on disk: a real directory carries 0x10000000 here and
	// leaves 0x0010 clear. Testing the Win32 bit against on-disk bytes reports
	// every directory as a file.
	//
	// The MFT record header's MFTFlagDirectory is the authoritative source where
	// the record is available; this bit is what an index entry carries, which is
	// all a directory listing has to work from.
	FileAttrDupFileNameIndexPresent = 0x10000000

	// FileAttrViewIndex is how NTFS marks a record holding a view index (an
	// index over something other than $FILE_NAME, such as $Secure's $SII and
	// $SDH) in the FileAttributes field of $FILE_NAME and $STANDARD_INFORMATION.
	FileAttrViewIndex = 0x20000000
)

// FileName represents the $FILE_NAME attribute.
type FileName struct {
	ParentDirectory uint64    // MFT entry of parent directory
	ParentSeqNum    uint16    // Sequence number of parent
	CreateTime      time.Time // File creation time
	ModifyTime      time.Time // File modification time
	MFTChangeTime   time.Time // MFT change time
	AccessTime      time.Time // File access time
	AllocatedSize   uint64    // Allocated size
	RealSize        uint64    // Real size
	FileAttributes  uint32    // File attributes (le32 at 0x38)
	ReparseValue    uint32    // Reparse tag if FileAttrReparsePoint is set, else packed EA size (le32 at 0x3C)
	NameLength      uint8     // Length of file name
	Namespace       uint8     // Namespace
	Name            string    // File name (UTF-16 converted to UTF-8)
}

// File name namespace types
const (
	NamespacePOSIX  = 0 // Case sensitive, any characters except NULL and \
	NamespaceWin32  = 1 // Case insensitive, restricted characters
	NamespaceDOS    = 2 // 8.3 format, uppercase
	NamespaceWinDOS = 3 // Both Win32 and DOS compatible
)

// IndexRoot represents the $INDEX_ROOT attribute.
type IndexRoot struct {
	AttributeType    uint32 // Attribute type being indexed
	CollationRule    uint32 // Collation sorting rule
	IndexBlockSize   uint32 // Size of index allocation entries
	ClustersPerIndex uint8  // Clusters per index record
	Reserved         [3]byte
	NodeHeader       IndexNodeHeader
	Entries          []IndexEntry
}

// IndexNodeHeader describes the index entry list.
type IndexNodeHeader struct {
	EntryListOffset uint32 // Offset to first entry
	EntryListEnd    uint32 // End of entry list
	EntryListAlloc  uint32 // Allocated size
	Flags           uint32 // Flags
}

// Index node flags
const (
	IndexNodeLeaf = 0x00 // Leaf node (no children)
	IndexNodeNode = 0x01 // Non-leaf node (has children)
)

// IndexEntry represents an entry in an index (e.g., directory entry).
type IndexEntry struct {
	FileReference uint64 // MFT entry reference
	SequenceNum   uint16 // Sequence number
	EntryLength   uint16 // Length of this entry
	StreamLength  uint16 // Length of stream data
	Flags         uint8  // Flags
	Deleted       bool   // True if entry was recovered from deleted/unallocated index space
	Reserved      [3]byte
	Stream        []byte // Stream data (e.g., FileName attribute)
	SubNodeVCN    uint64 // VCN of sub-node (if IndexFlagNode)

	// Key is the indexed value: a $FILE_NAME in $I30, the tag and file
	// reference in $Reparse:$R, the security ID in $Secure:$SII. It holds the
	// same bytes as Stream.
	Key []byte

	// Data is a view index entry's value, located by the data offset and
	// length at the start of the entry: the security descriptor header in
	// $SII and $SDH, the quota record in $Quota:$Q. It is nil for $I30, whose
	// entries carry a file reference there instead, and when the entry has
	// none. It is filled by [File.ReadIndexRoot], [File.ReadIndexBlock] and
	// [File.WalkIndex].
	Data []byte

	// Parsed data
	FileName *FileName // Parsed file name (if available)
}

// Index entry flags
const (
	IndexFlagNode = 0x01 // Entry points to sub-node
	IndexFlagLast = 0x02 // Last entry in list
)

// IndexAllocation represents the $INDEX_ALLOCATION attribute.
// This contains the B-tree nodes for large directories.
type IndexAllocation struct {
	Magic           uint32 // "INDX" = 0x58444E49
	UpdateSeqOffset uint16
	UpdateSeqSize   uint16
	LogFileSeqNum   uint64
	VCN             uint64 // VCN of this index buffer
	NodeHeader      IndexNodeHeader
	UpdateSeqArray  []uint16
	Entries         []IndexEntry
}

// AttributeList represents the $ATTRIBUTE_LIST attribute.
// Used when a file has too many attributes to fit in one MFT entry.
type AttributeListEntry struct {
	AttributeType uint32 // Attribute type
	RecordLength  uint16 // Length of this entry
	NameLength    uint8  // Length of attribute name
	NameOffset    uint8  // Offset to name
	StartingVCN   uint64 // Starting VCN (or 0 for resident)
	BaseFileRef   uint64 // MFT entry containing attribute
	AttributeID   uint16 // Attribute ID
	Name          string // Attribute name
}

// VolumeInformation represents the $VOLUME_INFORMATION attribute.
type VolumeInformation struct {
	Reserved     uint64
	MajorVersion uint8
	MinorVersion uint8
	Flags        uint16
	Reserved2    uint32
}

// Volume info flags
const (
	VolumeFlagDirty          = 0x0001 // Volume is dirty
	VolumeFlagResizeLog      = 0x0002 // Resize log file
	VolumeFlagUpgradeMount   = 0x0004 // Upgrade on mount
	VolumeFlagMountedNT4     = 0x0008 // Mounted on NT4
	VolumeFlagDeleteUSN      = 0x0010 // Delete USN underway
	VolumeFlagRepairObjID    = 0x0020 // Repair object IDs
	VolumeFlagModifiedChkdsk = 0x8000 // Modified by chkdsk
)

// ObjectID represents the $OBJECT_ID attribute.
type ObjectID struct {
	ObjectID      [16]byte // GUID of the object
	BirthVolumeID [16]byte // Volume where created
	BirthObjectID [16]byte // Original object ID
	BirthDomainID [16]byte // Domain where created
}

// ReparsePoint represents the $REPARSE_POINT attribute.
type ReparsePoint struct {
	ReparseType uint32   // Reparse tag identifying who owns the data
	DataLength  uint16   // Length of reparse data as recorded in the header
	Reserved    uint16   //
	GUID        [16]byte // Owner GUID; present only on third-party reparse points
	Data        []byte   // Tag-specific data, excluding the header and any GUID
}

// Common reparse point types
const (
	ReparsePointSymlink     = 0xA000000C // Symbolic link
	ReparsePointMountPoint  = 0xA0000003 // Mount point
	ReparsePointHSM         = 0xC0000004 // Hierarchical Storage Management
	ReparsePointHSM2        = 0x80000006 // Hierarchical Storage Management, second form
	ReparsePointSIS         = 0x80000007 // Single Instance Storage
	ReparsePointDFS         = 0x8000000A // Distributed File System
	ReparsePointDedup       = 0x80000013 // Data deduplication
	ReparsePointNFS         = 0x80000014 // NFS share
	ReparsePointWOF         = 0x80000017 // Windows Overlay Filter (compressed file)
	ReparsePointWCI         = 0x80000018 // Windows Container Isolation
	ReparsePointWCI1        = 0x90001018 // Windows Container Isolation, second form
	ReparsePointAppExec     = 0x8000001B // App execution alias (Store app stub)
	ReparsePointCloud       = 0x9000001A // Cloud files placeholder (OneDrive)
	ReparsePointProjFS      = 0x9000001C // Projected file system placeholder
	ReparsePointStorageSync = 0x8000001E // Azure File Sync tiered file
	ReparsePointOneDrive    = 0x80000021 // OneDrive placeholder, Windows 8.1
	ReparsePointLXSymlink   = 0xA000001D // WSL symbolic link
	ReparsePointAFUnix      = 0x80000023 // WSL AF_UNIX socket
	ReparsePointLXFIFO      = 0x80000024 // WSL FIFO
	ReparsePointLXChr       = 0x80000025 // WSL character device
	ReparsePointLXBlk       = 0x80000026 // WSL block device
)

// UpdateSequenceArray is used to detect torn writes and ensure data integrity.
type UpdateSequenceArray struct {
	SequenceNumber uint16   // Current sequence number
	Array          []uint16 // Array of original values
}
