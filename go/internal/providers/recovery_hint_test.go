package providers

import (
	"path/filepath"
	"strings"
	"testing"
)

// RGT-562: the recovery hint keeps the current key before it goes back to the
// previous one: a handle that re-keyed the vault under the current key in the
// meantime must not lose it.
func TestRecoveryHintKeepsCurrentKey(t *testing.T) {
	dir := secureDir(t)
	pv, _ := NewFileProvider(FileOptions{Path: filepath.Join(dir, "master.key"), Warn: func(string) {}, Getenv: func(string) string { return "" }})
	h := pv.(*FileProvider).RecoveryHint()
	cp := strings.Index(h, "cp -p")
	mv := strings.Index(h, "mv ")
	if cp < 0 || mv < 0 || cp > mv || !strings.Contains(h, "master.key.current") {
		t.Fatalf("hint must copy the current key before moving .prev over it: %s", h)
	}
}
