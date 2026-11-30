//go:build windows

package providers

import (
	"path/filepath"
	"testing"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/winacltest"
)

// The DPAPI blob is sealed with the machine scope, so the file's ACL is its
// only protection: SealDPAPI must leave an owner+SYSTEM-only DACL, for a new
// blob and for a replaced one (RGT-541).
func TestSealDPAPIBlobHasOwnerOnlyDACL(t *testing.T) {
	useFakeDPAPI(t)
	path := filepath.Join(t.TempDir(), "sub", "sealed.bin")
	if err := SealDPAPI(seq32(), path, nil); err != nil {
		t.Fatal(err)
	}
	winacltest.AssertOwnerOnly(t, path)
	if err := SealDPAPI(seq32(), path, nil); err != nil { // replaced
		t.Fatal(err)
	}
	winacltest.AssertOwnerOnly(t, path)
}
