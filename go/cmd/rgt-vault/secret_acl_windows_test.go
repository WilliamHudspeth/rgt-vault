//go:build windows

package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/winacltest"
)

func TestWriteSecretFileDACL(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "sub", "s.txt")
	if c, err := writeSecretFile(p, []byte("one\n"), false); err != nil || !c {
		t.Fatalf("create: %v %v", c, err)
	}
	winacltest.AssertOwnerOnly(t, p)
	// No clobber without overwrite.
	if c, err := writeSecretFile(p, []byte("two\n"), false); err != nil || c {
		t.Fatalf("second create: created=%v err=%v", c, err)
	}
	if b, _ := os.ReadFile(p); string(b) != "one\n" {
		t.Errorf("clobbered: %q", b)
	}
	// Overwrite replaces the file and the replacement is protected too.
	if c, err := writeSecretFile(p, []byte("three\n"), true); err != nil || !c {
		t.Fatalf("overwrite: %v %v", c, err)
	}
	if b, _ := os.ReadFile(p); string(b) != "three\n" {
		t.Errorf("not replaced: %q", b)
	}
	winacltest.AssertOwnerOnly(t, p)
	// No temp file is left behind.
	ents, _ := os.ReadDir(filepath.Dir(p))
	if len(ents) != 1 {
		t.Errorf("leftovers in %s: %v", filepath.Dir(p), ents)
	}
}

// Every secret file that init, token mint and enroll-2fa write, and the token
// store as it is rewritten by later commands, is owner+SYSTEM only.
func TestSecretFilesHaveOwnerOnlyDACL(t *testing.T) {
	e := newVaultEnv(t)
	cfg := filepath.Join(e.dir, "cfg")
	store := filepath.Join(cfg, "tokens.json")
	op := filepath.Join(cfg, "operator.token")
	hk := filepath.Join(cfg, "harness.key")
	initArgs := []string{"init", "--token-store", store, "--operator-token-file", op, "--harness-key-file", hk}
	e.mustCLI("", initArgs...)
	for _, p := range []string{store, op, hk} {
		winacltest.AssertOwnerOnly(t, p)
	}

	// token mint --out writes a new token file and rewrites the store.
	agentTok := filepath.Join(cfg, "agent.token")
	e.mustCLI("", "token", "--store", store, "mint", "--agent", "alice", "--out", agentTok)
	winacltest.AssertOwnerOnly(t, agentTok)
	winacltest.AssertOwnerOnly(t, store) // replaced by a temp file: still protected

	// enroll-2fa --out: the TOTP secret.
	totp := filepath.Join(e.dir, "sec", "totp.secret")
	e.mustCLI("", "enroll-2fa", "--out", totp)
	winacltest.AssertOwnerOnly(t, totp)
	e.mustCLI("", "enroll-2fa", "--out", totp, "--force", "--i-am-offline-operator")
	winacltest.AssertOwnerOnly(t, totp)

	// init --force replaces the operator token and harness key.
	e.mustCLI("", append(initArgs, "--force")...)
	for _, p := range []string{store, op, hk} {
		winacltest.AssertOwnerOnly(t, p)
	}
}

// A file that already exists with an inherited or loose ACL is repaired the
// next time init (or serve) looks at it: TightenFile.
func TestInitRepairsLooseACL(t *testing.T) {
	e := newVaultEnv(t)
	cfg := filepath.Join(e.dir, "cfg")
	store := filepath.Join(cfg, "tokens.json")
	op := filepath.Join(cfg, "operator.token")
	initArgs := []string{"init", "--token-store", store, "--operator-token-file", op}
	e.mustCLI("", initArgs...)
	winacltest.Loosen(t, op)
	e.mustCLI("", initArgs...) // idempotent: keeps the file, tightens it
	winacltest.AssertOwnerOnly(t, op)
}
