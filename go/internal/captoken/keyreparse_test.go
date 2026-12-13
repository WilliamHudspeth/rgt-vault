package captoken

import (
	"errors"
	"testing"
)

// The Windows opener refuses a reparse point through this rule (the opener
// itself is Windows-only; see keyopen_windows_test.go).
func TestReparseRefusal(t *testing.T) {
	if err := reparseRefusal(0x20); err != nil { // FILE_ATTRIBUTE_ARCHIVE
		t.Errorf("a normal file: %v", err)
	}
	for _, attrs := range []uint32{0x400, 0x400 | 0x20, 0x400 | 0x10} {
		if err := reparseRefusal(attrs); !errors.Is(err, errReparsePoint) {
			t.Errorf("attributes %#x: %v", attrs, err)
		}
	}
}
