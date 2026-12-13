package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/providers"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/server"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/vault"
)

// RGT-552 item 1: `provider keyring migrate` and `restore-previous` driven against the REAL
// KeyringProvider (real per-vault flock, real vault open and confirm) over an in-memory keyring, so the
// lock handling of keyringcmd.go itself is tested and not a fake that ignores it.

type memKeyring struct {
	mu          sync.Mutex
	shared, own map[string]string
}

func (m *memKeyring) backend() providers.KeyringBackend {
	get := func(mp map[string]string) func(string, string) (string, error) {
		return func(svc, acct string) (string, error) {
			m.mu.Lock()
			defer m.mu.Unlock()
			v, ok := mp[svc+"\x00"+acct]
			if !ok {
				return "", providers.ErrKeyringEntryNotFound
			}
			return v, nil
		}
	}
	set := func(mp map[string]string) func(string, string, string) error {
		return func(svc, acct, v string) error {
			m.mu.Lock()
			defer m.mu.Unlock()
			mp[svc+"\x00"+acct] = v
			return nil
		}
	}
	return providers.KeyringBackend{
		Get: get(m.shared), Set: set(m.shared), OwnGet: get(m.own), OwnSet: set(m.own),
		OwnDelete: func(svc, acct string) error {
			m.mu.Lock()
			defer m.mu.Unlock()
			delete(m.own, svc+"\x00"+acct)
			return nil
		},
	}
}

func (m *memKeyring) ownGet(acct string) (string, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.own["rgt_vault\x00"+acct]
	return v, ok
}

func (m *memKeyring) ownPut(acct, v string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.own["rgt_vault\x00"+acct] = v
}

func (m *memKeyring) ownDel(acct string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.own, "rgt_vault\x00"+acct)
}

func (m *memKeyring) sharedGet() (string, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.shared["rgt_vault\x00master_key"]
	return v, ok
}

func randSecret() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.URLEncoding.EncodeToString(b)
}

// lockHookKR is the first provider `provider keyring ...` builds; before runs just before it takes the
// vault's lock, which is where another process can change the keyring (the race the re-checks under
// the lock exist for).
type lockHookKR struct {
	*providers.KeyringProvider
	before func()
}

func (h *lockHookKR) LockVault() (func(), error) {
	if h.before != nil {
		h.before()
	}
	return h.KeyringProvider.LockVault()
}

type realKR struct {
	*vaultEnv
	mem      *memKeyring
	registry string
	acct     string // the vault's own account
	prev     string // its :prev account
	id       string

	mu    sync.Mutex
	warns []string
	// beforeLock runs once, in the first provider's LockVault.
	beforeLock func()
	built      int
}

// warnings are the warnings that signal a problem: the standing "uses the SHARED entry" notice that
// every open of a shared-entry vault prints is not one.
func (r *realKR) warnings() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for _, w := range r.warns {
		if !strings.Contains(w, "uses the SHARED OS keyring entry") {
			out = append(out, w)
		}
	}
	return out
}

func (r *realKR) newProv() *providers.KeyringProvider {
	p := providers.NewKeyringProvider("", "")
	p.RegistryPath = r.registry
	p.Warn = func(s string) { r.mu.Lock(); r.warns = append(r.warns, s); r.mu.Unlock() }
	return p
}

// newRealKR creates a vault with the real keyring provider (it gets its own entry, as every new vault
// does). shared: turn it into a vault of the shared entry, as the Python line made them.
func newRealKR(t *testing.T, shared bool) *realKR {
	t.Helper()
	e := newVaultEnv(t)
	if err := os.Chmod(e.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	r := &realKR{vaultEnv: e, mem: &memKeyring{shared: map[string]string{}, own: map[string]string{}},
		registry: filepath.Join(e.dir, "config", providers.KeyringRegistryFile)}
	t.Cleanup(providers.SetKeyringBackend(r.mem.backend()))
	t.Cleanup(providers.SetKeyringLockTimeouts(150*time.Millisecond, 100*time.Millisecond))
	if err := os.MkdirAll(filepath.Dir(e.db), 0o700); err != nil {
		t.Fatal(err)
	}
	stack, err := server.OpenStack(context.Background(), server.StackOptions{DBPath: e.db, PolicyFile: e.policy,
		MasterProvider: r.newProv(), KDFParams: kdfParams})
	if err != nil {
		t.Fatal(err)
	}
	if err := stack.Close(); err != nil {
		t.Fatal(err)
	}
	for k := range r.mem.own {
		r.acct = strings.TrimPrefix(k, "rgt_vault\x00")
	}
	if !strings.HasPrefix(r.acct, "master_key:") {
		t.Fatalf("a new vault must get its own entry, entries: %v", r.mem.own)
	}
	r.id = strings.TrimPrefix(r.acct, "master_key:")
	r.prev = r.acct + ":prev"
	if shared {
		v, _ := r.mem.ownGet(r.acct)
		r.mem.shared["rgt_vault\x00master_key"] = v
		r.mem.ownDel(r.acct)
		if err := os.Remove(filepath.Join(filepath.Dir(e.db), providers.KeyringOwnMarkerFile)); err != nil {
			t.Fatal(err)
		}
	}
	old := newProvider
	t.Cleanup(func() { newProvider = old })
	newProvider = func(string) (vault.MasterProvider, error) {
		p := r.newProv()
		r.mu.Lock()
		first := r.built == 0
		r.built++
		hook := r.beforeLock
		r.mu.Unlock()
		if first && hook != nil {
			return &lockHookKR{KeyringProvider: p, before: hook}, nil
		}
		return p, nil
	}
	return r
}

// holdLock takes the vault's keyring lock the way another rgt-vault process does, until the test ends.
func (r *realKR) holdLock(t *testing.T) func() {
	t.Helper()
	p := r.newProv()
	p.BindVaultPath(filepath.Join(filepath.Dir(r.db), "keychain.json"))
	if err := p.BindVault(r.id); err != nil {
		t.Fatal(err)
	}
	unlock, err := p.LockVault()
	if err != nil {
		t.Fatal(err)
	}
	released := false
	rel := func() {
		if !released {
			released = true
			unlock()
		}
	}
	t.Cleanup(rel)
	return rel
}

// interrupt makes the own entry hold a secret that does not open the vault and :prev the one that does
// (a master rotation that died after switching the entry). It returns the good secret.
func (r *realKR) interrupt() string {
	good, _ := r.mem.ownGet(r.acct)
	r.mem.ownPut(r.prev, good)
	r.mem.ownPut(r.acct, randSecret())
	return good
}

func (r *realKR) opens(t *testing.T) bool {
	t.Helper()
	stack, err := server.OpenStack(context.Background(), server.StackOptions{DBPath: r.db, PolicyFile: r.policy,
		MasterProvider: r.newProv(), KDFParams: kdfParams})
	if err != nil {
		return false
	}
	_ = stack.Close()
	return true
}

func TestKeyringCmdRealMigrate(t *testing.T) {
	r := newRealKR(t, true)
	shared, _ := r.mem.sharedGet()
	code, out, errOut := r.cli("", "provider", "keyring", "migrate")
	if code != 0 || !strings.Contains(out, "now uses its own keyring entry") {
		t.Fatalf("exit %d %q %q", code, out, errOut)
	}
	if own, ok := r.mem.ownGet(r.acct); !ok || own != shared {
		t.Fatalf("own entry %q (%v) is not a copy of the shared secret", own, ok)
	}
	if now, _ := r.mem.sharedGet(); now != shared {
		t.Fatal("migrate changed the shared entry")
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(r.db), providers.KeyringOwnMarkerFile)); err != nil {
		t.Fatalf("no own-entry marker after migrate: %v", err)
	}
	if !r.opens(t) {
		t.Fatal("the vault does not open after migrate")
	}
	if w := r.warnings(); len(w) != 0 {
		t.Fatalf("warnings: %q", w)
	}
}

// migrate holds the lock across its verifying open (ShareLock): an open under it can remove a leftover
// :prev. Without ShareLock that open cannot take the lock the migrate holds, warns and keeps :prev.
func TestKeyringCmdRealMigrateVerifyOpenSharesTheLock(t *testing.T) {
	r := newRealKR(t, true)
	shared, _ := r.mem.sharedGet()
	// A leftover from a rotation that finished in another process just before migrate took the lock.
	r.beforeLock = func() { r.mem.ownPut(r.prev, shared) }
	code, out, errOut := r.cli("", "provider", "keyring", "migrate")
	if code != 0 {
		t.Fatalf("exit %d %q %q", code, out, errOut)
	}
	if _, ok := r.mem.ownGet(r.prev); ok {
		t.Fatalf("the leftover :prev was kept (warnings %q)", r.warnings())
	}
	if w := r.warnings(); len(w) != 0 {
		t.Fatalf("warnings: %q", w)
	}
}

func TestKeyringCmdRealMigrateBusy(t *testing.T) {
	r := newRealKR(t, true)
	r.holdLock(t)
	code, _, errOut := r.cli("", "provider", "keyring", "migrate")
	if code == 0 || !strings.Contains(errOut, "being changed by another rgt-vault process") {
		t.Fatalf("exit %d %q", code, errOut)
	}
	if _, ok := r.mem.ownGet(r.acct); ok {
		t.Fatal("migrate wrote the own entry without the lock")
	}
}

func TestKeyringCmdRealRestoreWritesPreviousAndConfirmsUnderTheLock(t *testing.T) {
	r := newRealKR(t, false)
	good := r.interrupt()
	if r.opens(t) {
		t.Fatal("precondition: the vault must not open with the current secret")
	}
	code, out, errOut := r.cli("", "provider", "keyring", "restore-previous")
	if code != 0 || !strings.Contains(out, "Restored the previous master secret") {
		t.Fatalf("exit %d %q %q", code, out, errOut)
	}
	if own, _ := r.mem.ownGet(r.acct); own != good {
		t.Fatal("the previous secret was not written back")
	}
	// The verifying open runs under the lock restore-previous holds (ShareLock) and so can confirm:
	// remove :prev. Without that it warns and keeps it.
	if _, ok := r.mem.ownGet(r.prev); ok {
		t.Fatalf(":prev was not removed after the restore (warnings %q)", r.warnings())
	}
	if w := r.warnings(); len(w) != 0 {
		t.Fatalf("warnings: %q", w)
	}
	if !r.opens(t) {
		t.Fatal("the vault does not open after the restore")
	}
}

// The rotation that was running when restore-previous looked has finished by the time restore holds
// the lock: the check is repeated under the lock and nothing is restored.
func TestKeyringCmdRealRestoreRechecksUnderTheLock(t *testing.T) {
	r := newRealKR(t, false)
	good := r.interrupt()
	r.beforeLock = func() { // the rotation completes: the entry holds a secret that opens, :prev is gone
		r.mem.ownPut(r.acct, good)
		r.mem.ownDel(r.prev)
	}
	code, out, errOut := r.cli("", "provider", "keyring", "restore-previous")
	if code != 0 || !strings.Contains(out, "opens vault") || !strings.Contains(out, "nothing to restore") || strings.Contains(out, "Restored") {
		t.Fatalf("exit %d %q %q", code, out, errOut)
	}
	if own, _ := r.mem.ownGet(r.acct); own != good {
		t.Fatal("restore changed the entry")
	}
}

func TestKeyringCmdRealRestoreBusyChangesNothing(t *testing.T) {
	r := newRealKR(t, false)
	good := r.interrupt()
	bad, _ := r.mem.ownGet(r.acct)
	r.holdLock(t)
	code, _, errOut := r.cli("", "provider", "keyring", "restore-previous")
	if code == 0 || !strings.Contains(errOut, "being changed by another rgt-vault process") {
		t.Fatalf("exit %d %q", code, errOut)
	}
	if own, _ := r.mem.ownGet(r.acct); own != bad {
		t.Fatal("restore wrote while another process held the lock")
	}
	if prev, _ := r.mem.ownGet(r.prev); prev != good {
		t.Fatal("restore removed :prev while another process held the lock")
	}
}

// RGT-552 item 3: "nothing to restore" says what is true about the leftover previous secret.
func TestKeyringCmdRealRestoreNothingToRestoreTellsTheTruth(t *testing.T) {
	t.Run("removed", func(t *testing.T) {
		r := newRealKR(t, false)
		cur, _ := r.mem.ownGet(r.acct)
		r.mem.ownPut(r.prev, cur)
		code, out, errOut := r.cli("", "provider", "keyring", "restore-previous")
		if code != 0 || !strings.Contains(out, "nothing to restore") || strings.Contains(out, "still kept") {
			t.Fatalf("exit %d %q %q", code, out, errOut)
		}
		if _, ok := r.mem.ownGet(r.prev); ok {
			t.Fatal("the open did not remove the leftover :prev")
		}
	})
	t.Run("kept because another process holds the lock", func(t *testing.T) {
		r := newRealKR(t, false)
		cur, _ := r.mem.ownGet(r.acct)
		r.mem.ownPut(r.prev, cur)
		r.holdLock(t)
		code, out, errOut := r.cli("", "provider", "keyring", "restore-previous")
		if code != 0 || !strings.Contains(out, "nothing to restore") {
			t.Fatalf("exit %d %q %q", code, out, errOut)
		}
		if strings.Contains(out, "has been removed") || !strings.Contains(out, "still kept") {
			t.Fatalf("the output must say the previous secret is still kept: %q", out)
		}
		if _, ok := r.mem.ownGet(r.prev); !ok {
			t.Fatal("precondition: :prev must have been kept")
		}
	})
}
