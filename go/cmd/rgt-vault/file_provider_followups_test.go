package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/providers"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/secfile"
)

// RGT-545 (PR #67 review): `seal file --force` takes <key>.lock. While
// another process holds it, the key, its binding and its directory stay as
// they were, and nothing is kept as ".replaced-*".
func TestSealForceRefusedWhileKeyLocked(t *testing.T) {
	e := newFileEnv(t)
	keyPath := filepath.Join(e.home, "keys", "master.key")
	e.mustInit("--master-key-file", keyPath)
	before := assertKeyFile(t, keyPath)

	old := sealForceLockWait
	t.Cleanup(func() { sealForceLockWait = old })
	sealForceLockWait = 200 * time.Millisecond

	unlock, err := secfile.Lock(providers.LockPath(keyPath)) // "another process" (a rotation)
	if err != nil {
		t.Fatal(err)
	}
	code, out, stderr := runCLI(t, "", "provider", "seal", "file", "--generate", "--force", "--out", keyPath)
	unlock()
	if code == 0 || !strings.Contains(stderr, "refusing to replace") || !strings.Contains(stderr, "may be rotating it") {
		t.Fatalf("seal --force with the key locked: %d %q %q", code, out, stderr)
	}
	if got := assertKeyFile(t, keyPath); !bytes.Equal(got, before) {
		t.Fatal("a refused seal --force changed the key")
	}
	if kept, _ := filepath.Glob(keyPath + ".replaced-*"); len(kept) != 0 {
		t.Fatalf("a refused seal --force kept %v", kept)
	}
	if _, err := os.Stat(providers.VaultIDPath(keyPath)); err != nil {
		t.Fatal("a refused seal --force removed the binding")
	}
	// With the lock free it replaces the key.
	if code, _, stderr := runCLI(t, "", "provider", "seal", "file", "--generate", "--force", "--out", keyPath); code != 0 {
		t.Fatalf("seal --force with the lock free: %d %q", code, stderr)
	}
	if got := assertKeyFile(t, keyPath); bytes.Equal(got, before) {
		t.Fatal("seal --force did not replace the key")
	}
}

// RGT-545: a master rotation that FAILS after it took <key>.lock releases it
// (it used to be checked only by hand): the lock is free at once, the next
// rotation needs no wait, and nothing was changed.
func TestFailedRotateMasterReleasesKeyLock(t *testing.T) {
	e := newFileEnv(t)
	keyPath := filepath.Join(e.home, "keys", "master.key")
	e.mustInit("--master-key-file", keyPath)
	st, prov, err := openFileStack(t, e.db, keyPath, writePolicy(t, e.home))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	t.Cleanup(func() { _ = prov.(*providers.FileProvider).Close() })
	before := assertKeyFile(t, keyPath)
	epoch := st.Vault.KeyEpoch()

	// Make the rotation fail AFTER the lock is taken (it reads keychain.json
	// next to the database).
	kc := filepath.Join(filepath.Dir(e.db), "keychain.json")
	hidden := kc + ".hidden"
	if err := os.Rename(kc, hidden); err != nil {
		t.Fatal(err)
	}
	err = st.Vault.RotateMaster(context.Background())
	if err == nil || errors.Is(err, providers.ErrKeyLocked) {
		t.Fatalf("rotation without a keychain: %v", err)
	}
	// Free now, from another handle: not held until the process exits.
	unlock, lerr := secfile.TryLock(providers.LockPath(keyPath), 0)
	if lerr != nil {
		t.Fatalf("the key lock is still held after a failed rotation: %v", lerr)
	}
	unlock()
	if got := assertKeyFile(t, keyPath); !bytes.Equal(got, before) || st.Vault.KeyEpoch() != epoch {
		t.Fatal("a failed rotation changed the key or the epoch")
	}
	if _, err := os.Stat(providers.PrevPath(keyPath)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(".prev written by a failed rotation")
	}
	if err := os.Rename(hidden, kc); err != nil {
		t.Fatal(err)
	}
	if err := st.Vault.RotateMaster(context.Background()); err != nil {
		t.Fatalf("rotation after the failed one: %v", err)
	}
}
