package providers

import (
	"encoding/json"
	"os"
	"testing"
	"time"
)

// FakeKeyringFile is a keyring backend kept in a JSON file, so a child
// process killed mid-operation (crash tests) and the parent test see the
// same entries. Crash, when set, runs before and after every write/delete
// ("set"/"del", phase "before"/"after") and may os.Exit.
type FakeKeyringFile struct {
	Path  string
	Crash func(op, account, phase string)
}

// ErrFakeNotFound is the backend's "no such entry" (errKeyNotFound).
var ErrFakeNotFound = errKeyNotFound

func (f *FakeKeyringFile) load() map[string]string {
	m := map[string]string{}
	if b, err := os.ReadFile(f.Path); err == nil {
		_ = json.Unmarshal(b, &m)
	}
	return m
}

func (f *FakeKeyringFile) save(m map[string]string) {
	b, _ := json.Marshal(m)
	tmp := f.Path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		panic(err)
	}
	if err := os.Rename(tmp, f.Path); err != nil {
		panic(err)
	}
}

// Key names an entry: kind is "shared" (Python's addressing) or "own".
func FakeKey(kind, service, account string) string { return kind + "|" + service + "|" + account }

// Entries returns every entry.
func (f *FakeKeyringFile) Entries() map[string]string { return f.load() }

// Put writes an entry directly (test setup).
func (f *FakeKeyringFile) Put(kind, service, account, value string) {
	m := f.load()
	m[FakeKey(kind, service, account)] = value
	f.save(m)
}

func (f *FakeKeyringFile) get(kind string) func(string, string) (string, error) {
	return func(svc, acct string) (string, error) {
		v, ok := f.load()[FakeKey(kind, svc, acct)]
		if !ok {
			return "", errKeyNotFound
		}
		return v, nil
	}
}

func (f *FakeKeyringFile) crash(op, acct, phase string) {
	if f.Crash != nil {
		f.Crash(op, acct, phase)
	}
}

func (f *FakeKeyringFile) set(kind string) func(string, string, string) error {
	return func(svc, acct, val string) error {
		f.crash("set", acct, "before")
		m := f.load()
		m[FakeKey(kind, svc, acct)] = val
		f.save(m)
		f.crash("set", acct, "after")
		return nil
	}
}

// InstallFakeKeyringFile replaces every keyring seam for the test.
func InstallFakeKeyringFile(t testing.TB, f *FakeKeyringFile) {
	t.Helper()
	g, s, og, os_, od := keyringGet, keyringSet, keyringOwnGet, keyringOwnSet, keyringOwnDelete
	keyringGet, keyringSet = f.get("shared"), f.set("shared")
	keyringOwnGet, keyringOwnSet = f.get("own"), f.set("own")
	keyringOwnDelete = func(svc, acct string) error {
		f.crash("del", acct, "before")
		m := f.load()
		delete(m, FakeKey("own", svc, acct))
		f.save(m)
		f.crash("del", acct, "after")
		return nil
	}
	t.Cleanup(func() { keyringGet, keyringSet, keyringOwnGet, keyringOwnSet, keyringOwnDelete = g, s, og, os_, od })
}

// SetConfirmKeyringHook installs confirmKeyringHook for the test.
func SetConfirmKeyringHook(t testing.TB, h func()) {
	old := confirmKeyringHook
	confirmKeyringHook = h
	t.Cleanup(func() { confirmKeyringHook = old })
}

// DeleteRealEntryForTest removes a per-vault (or :prev) entry from the REAL
// OS keyring, and the shared entry of service when shared is true (live
// tests clean up after themselves).
func DeleteRealEntryForTest(service, account string, shared bool) {
	if shared {
		cleanupLiveKeyring(service, account)
		return
	}
	_ = platformOwnDelete(service, account)
}

// SetKeyringLockTimeouts shortens the lock waits for the test.
func SetKeyringLockTimeouts(t testing.TB, rotate, confirm time.Duration) {
	a, b := keyringLockTimeout, keyringConfirmLockTimeout
	keyringLockTimeout, keyringConfirmLockTimeout = rotate, confirm
	t.Cleanup(func() { keyringLockTimeout, keyringConfirmLockTimeout = a, b })
}

// SetPrevReadBackHook installs prevReadBackHook for the test.
func SetPrevReadBackHook(t testing.TB, h func() bool) {
	old := prevReadBackHook
	prevReadBackHook = h
	t.Cleanup(func() { prevReadBackHook = old })
}

// PrepareLiveKeychainForTest aims the live tests at a throw-away keychain on
// macOS (RGT-507); it does nothing elsewhere.
func PrepareLiveKeychainForTest(t *testing.T) { t.Helper(); prepareLiveKeychain(t) }
