//go:build windows

package auth

import (
	"path/filepath"
	"testing"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/winacltest"
)

// The token store is rewritten through a temp file on every mint/revoke; the
// result must keep the owner+SYSTEM-only DACL, not the folder's (RGT-541).
func TestStoreKeepsOwnerOnlyDACL(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "tokens.json")
	st := OpenStore(path)
	if _, _, err := st.Mint(MintOptions{Agent: "alice", Scopes: []Scope{ScopeAgent}}); err != nil {
		t.Fatal(err)
	}
	winacltest.AssertOwnerOnly(t, path)
	if _, _, err := st.Mint(MintOptions{Agent: "bob", Scopes: []Scope{ScopeAgent}}); err != nil {
		t.Fatal(err)
	}
	winacltest.AssertOwnerOnly(t, path)
}

// The legacy shared token file too.
func TestTokenFileOwnerOnlyDACL(t *testing.T) {
	ts := &TokenStore{Path: filepath.Join(t.TempDir(), "sub", "server.token")}
	if err := ts.Write("abc"); err != nil {
		t.Fatal(err)
	}
	winacltest.AssertOwnerOnly(t, ts.Path)
	if err := ts.Write("def"); err != nil { // replaced
		t.Fatal(err)
	}
	winacltest.AssertOwnerOnly(t, ts.Path)
}
