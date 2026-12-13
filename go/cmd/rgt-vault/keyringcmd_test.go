package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/providers/providerstest"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/vault"
)

// krState is the keyring a fakeKR sees: the current and previous secret of
// one vault and which entry it uses.
type krState struct {
	cur, prev []byte
	mode      string
	migrated  int
	restored  int
	locks     int
	lockErr   error
	keepPrev  bool // PreviousSecretKept reports the previous secret
	// stuckShared: the vault still resolves to the shared entry after migrate.
	stuckShared bool
}

type fakeKR struct {
	st      *krState
	usePrev bool
}

func (f *fakeKR) GetMasterSecret() ([]byte, error) {
	if f.usePrev {
		return bytes.Clone(f.st.prev), nil
	}
	return bytes.Clone(f.st.cur), nil
}
func (f *fakeKR) UsePreviousSecret() { f.usePrev = true }
func (f *fakeKR) LockVault() (func(), error) {
	if f.st.lockErr != nil {
		return nil, f.st.lockErr
	}
	f.st.locks++
	return func() { f.st.locks-- }, nil
}
func (f *fakeKR) PreviousSecretKept() (string, bool) {
	return "fake:prev", len(f.st.prev) > 0 && f.st.keepPrev
}
func (f *fakeKR) ShareLock(any)    {}
func (f *fakeKR) Mode() string     { return f.st.mode }
func (f *fakeKR) Location() string { return "fake keyring" }
func (f *fakeKR) MigrateToOwnEntry(verify func() error) error {
	if f.st.locks != 1 {
		return errors.New("migrate without the lock")
	}
	if !f.st.stuckShared {
		f.st.mode = "own"
	}
	if err := verify(); err != nil {
		f.st.mode = "shared"
		return err
	}
	f.st.migrated++
	return nil
}
func (f *fakeKR) RestorePreviousSecret(verify func() error) error {
	if f.st.locks != 1 {
		return errors.New("restore without the lock")
	}
	f.st.cur = f.st.prev
	f.st.restored++
	return verify()
}

func keyringCmdEnv(t *testing.T) (*vaultEnv, *krState) {
	t.Helper()
	e := newVaultEnv(t)
	st := &krState{cur: bytes.Repeat([]byte{1}, 32), mode: "shared"}
	if err := os.MkdirAll(filepath.Dir(e.db), 0o700); err != nil {
		t.Fatal(err)
	}
	v, err := vault.Open(context.Background(), vault.Config{DBPath: e.db, Provider: providerstest.Fixed{Secret: st.cur},
		PolicyYAML: allowAllPolicy, KDFParams: kdfParams})
	if err != nil {
		t.Fatal(err)
	}
	_ = v.Close()
	old := newProvider
	newProvider = func(name string) (vault.MasterProvider, error) { return &fakeKR{st: st}, nil }
	t.Cleanup(func() { newProvider = old })
	return e, st
}

func TestProviderKeyringMigrate(t *testing.T) {
	e, st := keyringCmdEnv(t)
	code, out, errOut := e.cli("", "provider", "keyring", "migrate")
	if code != 0 || st.migrated != 1 || !strings.Contains(out, "now uses its own keyring entry") {
		t.Fatalf("exit %d %q %q", code, out, errOut)
	}
	code, out, _ = e.cli("", "provider", "keyring", "migrate")
	if code != 0 || st.migrated != 1 || !strings.Contains(out, "already has its own") {
		t.Fatalf("second migrate: exit %d %q", code, out)
	}
	// The lock is held by a rotation: fail fast, nothing migrated.
	st.mode = "shared"
	st.lockErr = errors.New("keyring busy")
	if code, _, errOut := e.cli("", "provider", "keyring", "migrate"); code == 0 || st.migrated != 1 || !strings.Contains(errOut, "keyring busy") {
		t.Fatalf("busy: %d %q", code, errOut)
	}
	st.lockErr = nil
	// The vault still resolves to the shared entry after the copy: refused.
	st.stuckShared = true
	if code, _, errOut := e.cli("", "provider", "keyring", "migrate"); code == 0 || st.migrated != 1 || !strings.Contains(errOut, "still resolves to the shared entry") {
		t.Fatalf("stuck shared: %d %q", code, errOut)
	}
	st.stuckShared = false
	// A current secret that does not open the vault: nothing is migrated.
	st.mode, st.cur = "shared", bytes.Repeat([]byte{2}, 32)
	if code, _, _ := e.cli("", "provider", "keyring", "migrate"); code == 0 || st.migrated != 1 {
		t.Fatal("migrated a vault that does not open")
	}
}

func TestProviderKeyringRestorePrevious(t *testing.T) {
	e, st := keyringCmdEnv(t)
	code, out, _ := e.cli("", "provider", "keyring", "restore-previous")
	if code != 0 || st.restored != 0 || !strings.Contains(out, "nothing to restore") {
		t.Fatalf("exit %d %q", code, out)
	}
	good := st.cur
	st.cur, st.prev = bytes.Repeat([]byte{3}, 32), bytes.Repeat([]byte{4}, 32)
	code, _, errOut := e.cli("", "provider", "keyring", "restore-previous")
	if code == 0 || st.restored != 0 || !strings.Contains(errOut, "does not open vault") {
		t.Fatalf("neither secret opens: exit %d %q", code, errOut)
	}
	st.prev = good
	st.lockErr = errors.New("keyring busy")
	if code, _, errOut := e.cli("", "provider", "keyring", "restore-previous"); code == 0 || st.restored != 0 || !strings.Contains(errOut, "keyring busy") {
		t.Fatalf("busy: %d %q", code, errOut)
	}
	st.lockErr = nil
	code, out, errOut = e.cli("", "provider", "keyring", "restore-previous")
	if code != 0 || st.restored != 1 || !bytes.Equal(st.cur, good) || !strings.Contains(out, "Restored the previous master secret") {
		t.Fatalf("restore: exit %d %q %q", code, out, errOut)
	}
}

func TestProviderKeyringRefusals(t *testing.T) {
	e, _ := keyringCmdEnv(t)
	if code, _, errOut := e.cli("", "--provider", "file", "provider", "keyring", "migrate"); code == 0 || !strings.Contains(errOut, "keyring provider") {
		t.Fatalf("file provider: %d %q", code, errOut)
	}
	code, _, errOut := runCLI(t, "", "--db", filepath.Join(t.TempDir(), "none", "vault.db"), "provider", "keyring", "migrate")
	if code == 0 || !strings.Contains(errOut, "no vault at") {
		t.Fatalf("no vault: %d %q", code, errOut)
	}
	newProvider = func(string) (vault.MasterProvider, error) { return providerstest.Fixed{Secret: make([]byte, 32)}, nil }
	if code, _, errOut := e.cli("", "provider", "keyring", "restore-previous"); code == 0 || !strings.Contains(errOut, "does not manage keyring entries") {
		t.Fatalf("non-keyring provider: %d %q", code, errOut)
	}
}

type binderProvider struct {
	secret []byte
	bound  string
}

func (b *binderProvider) GetMasterSecret() ([]byte, error) {
	if b.bound == "" {
		return nil, os.ErrNotExist
	}
	return bytes.Clone(b.secret), nil
}
func (b *binderProvider) BindVault(id string) error { b.bound = id; return nil }

// seal --from-keyring --vault-id reads the entry of that vault.
func TestSealFromKeyringVaultID(t *testing.T) {
	e := newVaultEnv(t)
	oldKR := keyringProvider
	t.Cleanup(func() { keyringProvider = oldKR })
	bp := &binderProvider{secret: bytes.Repeat([]byte{7}, 32)}
	keyringProvider = func() vault.MasterProvider { return bp }
	if err := os.Chmod(e.home, 0o700); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(e.home, "sealed", "v.key")
	if code, _, errOut := runCLI(t, "", "provider", "seal", "file", "--from-keyring", "--vault-id", "vault-1", "--out", out); code != 0 || bp.bound != "vault-1" {
		t.Fatalf("exit %d %q bound %q", code, errOut, bp.bound)
	}
	if code, _, errOut := runCLI(t, "", "provider", "seal", "file", "--generate", "--vault-id", "x", "--out", out+".2"); code == 0 || !strings.Contains(errOut, "--vault-id goes with --from-keyring") {
		t.Fatalf("--vault-id alone: %d %q", code, errOut)
	}
	keyringProvider = func() vault.MasterProvider { return providerstest.Fixed{Secret: make([]byte, 32)} }
	if code, _, errOut := runCLI(t, "", "provider", "seal", "file", "--from-keyring", "--vault-id", "v", "--out", out+".3"); code == 0 || !strings.Contains(errOut, "no per-vault entries") {
		t.Fatalf("non-binder: %d %q", code, errOut)
	}
}
