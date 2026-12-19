package libntfs

import (
	"errors"
	"testing"
)

// Up to v0.3.6 a $STANDARD_INFORMATION stored non-resident was reported as
// missing, and File.SecurityDescriptor, which takes the file's security ID from
// it, said the file had no security descriptor at all when it was damaged
// either way. Damage read as absence (NTFS-W16).

// TestStandardInformationTellsDamageFromAbsence covers both lookups that read a
// file's $STANDARD_INFORMATION directly: a damaged one is reported as damaged,
// and only a missing one as not found.
func TestStandardInformationTellsDamageFromAbsence(t *testing.T) {
	const file = 40
	tests := []struct {
		name  string
		si    []byte // nil for none
		siErr error  // what GetStandardInformation matches
		sdErr error  // what File.SecurityDescriptor matches
	}{
		{"cut short", shortStandardInfoAttr(), ErrInvalidStandardInformation, ErrInvalidStandardInformation},
		{"non-resident", nonResidentStandardInfoAttr(t), ErrInvalidStandardInformation, ErrInvalidStandardInformation},
		{"missing", nil, ErrAttributeNotFound, ErrSecurityDescriptorNotFound},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			image := buildTestNTFSImageAt(t, map[uint64][]byte{file: walkSkipFileWithSI(t, file, tt.si)})
			vol := openTestVolume(t, image, Options{})

			entry, err := vol.GetMFTEntry(file)
			if err != nil {
				t.Fatalf("GetMFTEntry(%d): %v", file, err)
			}
			_, err = entry.GetStandardInformation()
			if !errors.Is(err, tt.siErr) {
				t.Errorf("GetStandardInformation = %v, want it to match %v", err, tt.siErr)
			}
			if tt.siErr != ErrAttributeNotFound && errors.Is(err, ErrAttributeNotFound) {
				t.Errorf("GetStandardInformation = %v, which reads as absent", err)
			}

			f, err := vol.Open(file)
			if err != nil {
				t.Fatalf("Open(%d): %v", file, err)
			}
			_, err = f.SecurityDescriptor()
			if !errors.Is(err, tt.sdErr) {
				t.Errorf("SecurityDescriptor = %v, want it to match %v", err, tt.sdErr)
			}
			if tt.sdErr != ErrSecurityDescriptorNotFound && errors.Is(err, ErrSecurityDescriptorNotFound) {
				t.Errorf("SecurityDescriptor = %v, which reads as a file with no descriptor", err)
			}
		})
	}
}
