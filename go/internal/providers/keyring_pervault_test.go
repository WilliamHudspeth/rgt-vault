package providers

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testVaultID = "5a11c0de-0000-4000-8000-000000000002"

func sharedKey() string { return "rgt_vault\x00master_key" }
func ownKey() string    { return "rgt_vault\x00" + OwnAccount("master_key", testVaultID) }
func prevKey() string   { return "rgt_vault\x00" + PrevAccount("master_key", testVaultID) }

func enc(b []byte) string { return base64.URLEncoding.EncodeToString(b) }

func quietProvider(t *testing.T) (*KeyringProvider, *[]string) {
	t.Helper()
	var w []string
	p := NewKeyringProvider("", "")
	p.RegistryPath = "-"
	p.Warn = func(s string) { w = append(w, s) }
	return p, &w
}

func TestKeyringAccountNames(t *testing.T) {
	if got := OwnAccount("master_key", testVaultID); got != "master_key:"+testVaultID || len("rgt_vault:"+got) != 57 {
		t.Fatalf("own account %q", got)
	}
	if got := PrevAccount("master_key", testVaultID); got != "master_key:"+testVaultID+":prev" {
		t.Fatalf("prev account %q", got)
	}
}

func TestKeyringBindVaultValidation(t *testing.T) {
	useFakeKeyring(t)
	p, _ := quietProvider(t)
	for _, bad := range []string{"", "a:b", "-x", "a/b", strings.Repeat("a", 129), "a b"} {
		if err := p.BindVault(bad); err == nil {
			t.Errorf("BindVault(%q) accepted", bad)
		}
	}
	if err := p.BindVault(testVaultID); err != nil {
		t.Fatal(err)
	}
	if err := p.BindVault("other"); err == nil || !strings.Contains(err.Error(), "already bound") {
		t.Fatalf("rebind: %v", err)
	}
	if err := p.BindVault(testVaultID); err != nil {
		t.Fatalf("same id again: %v", err)
	}
}

func TestKeyringBindVaultModes(t *testing.T) {
	f := useFakeKeyring(t)
	p, _ := quietProvider(t)
	if p.Mode() != "unbound" {
		t.Fatal(p.Mode())
	}
	if err := p.BindVault(testVaultID); err != nil || p.Mode() != "shared" {
		t.Fatalf("no own entry: %v %s", err, p.Mode())
	}
	f.own[ownKey()] = enc(seq32())
	q, _ := quietProvider(t)
	if err := q.BindVault(testVaultID); err != nil || q.Mode() != "own" {
		t.Fatalf("own entry: %v %s", err, q.Mode())
	}
	if !strings.Contains(q.Location(), "master_key:"+testVaultID) {
		t.Fatalf("location %q", q.Location())
	}
	f.ownGetErr = errors.New("dbus down")
	r, _ := quietProvider(t)
	if err := r.BindVault(testVaultID); err == nil {
		t.Fatal("a keyring failure must not silently select the shared entry")
	}
}

// An own entry that exists but is empty or corrupt fails closed: the vault
// never falls back to the shared entry.
func TestKeyringOwnEntryNeverFallsBackToShared(t *testing.T) {
	f := useFakeKeyring(t)
	f.store[sharedKey()] = pyVector
	for _, v := range []string{"", "!!!!"} {
		f.own[ownKey()] = v
		p, _ := quietProvider(t)
		if err := p.BindVault(testVaultID); err != nil {
			t.Fatal(err)
		}
		if got, err := p.GetMasterSecret(); err == nil {
			t.Fatalf("own entry %q: got a secret %x", v, got)
		}
	}
}

func TestKeyringBootstrapCreatesOwnEntryOnly(t *testing.T) {
	f := useFakeKeyring(t)
	f.store[sharedKey()] = pyVector
	p, w := quietProvider(t)
	if err := p.BindVault(testVaultID); err != nil {
		t.Fatal(err)
	}
	if err := p.BootstrapMasterSecret(); err != nil {
		t.Fatal(err)
	}
	if f.store[sharedKey()] != pyVector || f.sets != 0 {
		t.Fatal("bootstrap of a new vault wrote the shared entry")
	}
	if f.own[ownKey()] == "" || p.Mode() != "own" {
		t.Fatalf("own entry not created (mode %s)", p.Mode())
	}
	if len(*w) != 1 || !strings.Contains((*w)[0], "gets its own OS keyring entry") {
		t.Fatalf("notice: %q", *w)
	}
	// Bootstrapping again (a crash before keychain.json) keeps the secret.
	first := f.own[ownKey()]
	if err := p.BootstrapMasterSecret(); err != nil || f.own[ownKey()] != first {
		t.Fatal("bootstrap replaced the own entry")
	}
	// No shared entry: no notice.
	g := useFakeKeyring(t)
	q, w2 := quietProvider(t)
	_ = q.BindVault(testVaultID)
	if err := q.BootstrapMasterSecret(); err != nil || len(*w2) != 0 || g.own[ownKey()] == "" {
		t.Fatalf("%v %q", err, *w2)
	}
	g.ownSetErr = errors.New("locked")
	delete(g.own, ownKey())
	r, _ := quietProvider(t)
	_ = r.BindVault(testVaultID)
	if err := r.BootstrapMasterSecret(); err == nil {
		t.Fatal("set failure must surface")
	}
}

func boundOwn(t *testing.T) (*fakeKeyring, *KeyringProvider, *[]string) {
	t.Helper()
	f := useFakeKeyring(t)
	f.own[ownKey()] = enc(seq32())
	p, w := quietProvider(t)
	if err := p.BindVault(testVaultID); err != nil {
		t.Fatal(err)
	}
	return f, p, w
}

func TestKeyringRotateOwnKeepsPrevious(t *testing.T) {
	f, p, _ := boundOwn(t)
	f.store[sharedKey()] = pyVector
	raw, err := p.RotateMasterSecret()
	if err != nil {
		t.Fatal(err)
	}
	if f.own[ownKey()] != enc(raw) || f.own[prevKey()] != enc(seq32()) {
		t.Fatal("rotation must write the new secret to the own entry and keep the old one in :prev")
	}
	if f.store[sharedKey()] != pyVector || f.sets != 0 {
		t.Fatal("an own-entry rotation wrote the shared entry")
	}
	prev, err := p.PreviousMasterSecret()
	if err != nil || !bytes.Equal(prev, seq32()) {
		t.Fatalf("previous: %x %v", prev, err)
	}
	if !strings.Contains(p.RecoveryHint(), "restore-previous") || !strings.Contains(p.RecoveryHint(), ":prev") {
		t.Fatal(p.RecoveryHint())
	}
	// Unconfirmed: a second rotation is refused and :prev is untouched.
	if _, err := p.RotateMasterSecret(); err == nil || !strings.Contains(err.Error(), "not confirmed") {
		t.Fatalf("second rotation: %v", err)
	}
	if f.own[prevKey()] != enc(seq32()) {
		t.Fatal(":prev changed")
	}
	// Confirm with the OLD secret (another process opened before the
	// rotation): :prev stays.
	if err := p.ConfirmMasterSecret(testVaultID, seq32()); err != nil || f.own[prevKey()] == "" {
		t.Fatalf("confirm with a stale secret removed :prev: %v", err)
	}
	// Confirm with the new one: removed.
	if err := p.ConfirmMasterSecret(testVaultID, raw); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.own[prevKey()]; ok {
		t.Fatal(":prev not removed by the confirmation")
	}
	if _, err := p.PreviousMasterSecret(); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("no previous: %v", err)
	}
}

// A crash after :prev was written but before the own entry changed leaves
// :prev == current; that rotation may proceed and the next confirm cleans up.
func TestKeyringRotateAfterCrashBeforeSwitch(t *testing.T) {
	f, p, _ := boundOwn(t)
	f.own[prevKey()] = f.own[ownKey()]
	if _, err := p.RotateMasterSecret(); err != nil {
		t.Fatal(err)
	}
}

func TestKeyringRotateOwnWriteFailureRestores(t *testing.T) {
	f, p, _ := boundOwn(t)
	cur := f.own[ownKey()]
	calls := 0
	keyringOwnSet = func(svc, acct, val string) error {
		calls++
		if acct == OwnAccount("master_key", testVaultID) && calls == 2 {
			f.own[svc+"\x00"+acct] = val // written, but reported as failed
			return errors.New("transient")
		}
		f.own[svc+"\x00"+acct] = val
		return nil
	}
	if _, err := p.RotateMasterSecret(); err == nil {
		t.Fatal("must fail")
	}
	if f.own[ownKey()] != cur || f.own[prevKey()] != cur {
		t.Fatal("a failed write must put the current secret back and keep :prev")
	}
}

func TestKeyringRotateErrors(t *testing.T) {
	f, p, _ := boundOwn(t)
	f.ownSetErr = errors.New("locked")
	if _, err := p.RotateMasterSecret(); err == nil {
		t.Fatal(":prev write failure must abort")
	}
	if f.own[ownKey()] != enc(seq32()) {
		t.Fatal("own entry changed")
	}
	f.ownSetErr = nil
	f.own[ownKey()] = "!!!!"
	if _, err := p.RotateMasterSecret(); err == nil {
		t.Fatal("an undecodable current secret must abort")
	}
	delete(f.own, ownKey())
	if _, err := p.RotateMasterSecret(); err == nil {
		t.Fatal("a missing current secret must abort")
	}
	pp, _ := quietProvider(t)
	pp.UsePreviousSecret()
	if _, err := pp.RotateMasterSecret(); err == nil {
		t.Fatal("a previous-secret provider must not rotate")
	}
}

func TestKeyringRotateSharedWritesSharedAndKeepsPrevious(t *testing.T) {
	f := useFakeKeyring(t)
	f.store[sharedKey()] = pyVector
	p, _ := quietProvider(t)
	if err := p.BindVault(testVaultID); err != nil {
		t.Fatal(err)
	}
	unlock, err := p.LockForRotation()
	if err != nil {
		t.Fatal(err)
	}
	unlock()
	raw, err := p.RotateMasterSecret()
	if err != nil {
		t.Fatal(err)
	}
	if f.store[sharedKey()] != enc(raw) {
		t.Fatal("a shared-entry vault must rotate the shared entry (Python compatibility)")
	}
	if _, ok := f.own[ownKey()]; ok {
		t.Fatal("rotation created an own entry")
	}
	if f.own[prevKey()] != pyVector {
		t.Fatal("the previous shared secret must be kept in :prev until confirmed")
	}
}

// A vault migrated by another process while this one held it open on the
// shared entry must not rotate the shared entry.
func TestKeyringSharedRotationRefusedAfterConcurrentMigrate(t *testing.T) {
	f := useFakeKeyring(t)
	f.store[sharedKey()] = pyVector
	p, _ := quietProvider(t)
	_ = p.BindVault(testVaultID)
	f.own[ownKey()] = pyVector // `provider keyring migrate` elsewhere
	if _, err := p.RotateMasterSecret(); err == nil || !strings.Contains(err.Error(), "its own keyring entry by another process") {
		t.Fatalf("rotate: %v", err)
	}
	if f.store[sharedKey()] != pyVector {
		t.Fatal("shared entry changed")
	}
}

func TestKeyringConfirmBehaviour(t *testing.T) {
	f := useFakeKeyring(t)
	f.store[sharedKey()] = pyVector
	p, w := quietProvider(t)
	if err := p.ConfirmMasterSecret("x", nil); err != nil {
		t.Fatal("unbound confirm is a no-op")
	}
	_ = p.BindVault(testVaultID)
	if err := p.ConfirmMasterSecret("other", seq32()); err == nil {
		t.Fatal("confirm of another vault must fail")
	}
	for i := 0; i < 2; i++ {
		if err := p.ConfirmMasterSecret(testVaultID, seq32()); err != nil {
			t.Fatal(err)
		}
	}
	n := 0
	for _, s := range *w {
		if strings.Contains(s, "uses the SHARED OS keyring entry") {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("shared warning printed %d times, want once per open", n)
	}
	// :prev is removed only when the entry in use still holds master.
	f.own[prevKey()] = "old"
	if err := p.ConfirmMasterSecret(testVaultID, []byte("not it")); err != nil || f.own[prevKey()] != "old" {
		t.Fatal("removed :prev although the entry changed")
	}
	f.ownDelErr = errors.New("locked")
	if err := p.ConfirmMasterSecret(testVaultID, seq32()); err != nil {
		t.Fatalf("a failed removal must not fail the open: %v", err)
	}
	f.ownDelErr = nil
	hooked := false
	SetConfirmKeyringHook(t, func() { hooked = true })
	if err := p.ConfirmMasterSecret(testVaultID, seq32()); err != nil || !hooked {
		t.Fatal(err)
	}
	if _, ok := f.own[prevKey()]; ok {
		t.Fatal(":prev not removed")
	}
	// A previous-secret provider confirms nothing.
	f.own[prevKey()] = pyVector
	q, _ := quietProvider(t)
	q.UsePreviousSecret()
	_ = q.BindVault(testVaultID)
	if err := q.ConfirmMasterSecret(testVaultID, seq32()); err != nil || f.own[prevKey()] != pyVector {
		t.Fatal("a previous-secret provider removed :prev")
	}
	if got, err := q.GetMasterSecret(); err != nil || !bytes.Equal(got, seq32()) {
		t.Fatalf("previous secret: %x %v", got, err)
	}
}

func TestKeyringMigrateUndoAndErrors(t *testing.T) {
	f := useFakeKeyring(t)
	p, _ := quietProvider(t)
	if err := p.MigrateToOwnEntry(nil); err == nil {
		t.Fatal("unbound migrate")
	}
	_ = p.BindVault(testVaultID)
	if err := p.MigrateToOwnEntry(nil); !errors.Is(err, ErrMasterSecretUnavailable) {
		t.Fatalf("no shared entry: %v", err)
	}
	f.store[sharedKey()] = pyVector
	err := p.MigrateToOwnEntry(func() error { return errors.New("does not open") })
	if err == nil || !strings.Contains(err.Error(), "removed again") {
		t.Fatalf("failed verify: %v", err)
	}
	if _, ok := f.own[ownKey()]; ok || p.Mode() != "shared" || f.store[sharedKey()] != pyVector {
		t.Fatal("a failed migration must leave only the shared entry")
	}
	// The own entry is removed only while it holds what migrate wrote.
	err = p.MigrateToOwnEntry(func() error { f.own[ownKey()] = "someone-else"; return errors.New("no") })
	if err == nil || f.own[ownKey()] != "someone-else" {
		t.Fatal("undo removed an entry migrate did not write")
	}
	delete(f.own, ownKey())
	f.ownSetErr = errors.New("locked")
	if err := p.MigrateToOwnEntry(func() error { return nil }); err == nil {
		t.Fatal("write failure")
	}
	f.ownSetErr = nil
	f.store[sharedKey()] = "!!!!"
	if err := p.MigrateToOwnEntry(func() error { return nil }); err == nil {
		t.Fatal("corrupt shared secret must not be copied")
	}
	f.store[sharedKey()] = pyVector
	if err := p.MigrateToOwnEntry(func() error { return nil }); err != nil || p.Mode() != "own" || f.own[ownKey()] != pyVector {
		t.Fatalf("migrate: %v", err)
	}
}

func TestKeyringRestorePrevious(t *testing.T) {
	f, p, _ := boundOwn(t)
	if err := p.RestorePreviousSecret(func() error { return nil }); err == nil || !strings.Contains(err.Error(), "no previous") {
		t.Fatalf("nothing to restore: %v", err)
	}
	f.own[prevKey()] = pyVector
	f.own[ownKey()] = enc(bytes.Repeat([]byte{9}, 32))
	if err := p.RestorePreviousSecret(func() error { return nil }); err != nil || f.own[ownKey()] != pyVector {
		t.Fatalf("restore: %v", err)
	}
	f.own[prevKey()] = "!!!!"
	if err := p.RestorePreviousSecret(func() error { return nil }); err == nil {
		t.Fatal("undecodable :prev must not be restored")
	}
	u, _ := quietProvider(t)
	if err := u.RestorePreviousSecret(nil); err == nil {
		t.Fatal("unbound")
	}
	if _, err := u.PreviousMasterSecret(); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
}

func TestKeyringRegistryRecordsAndRefuses(t *testing.T) {
	f := useFakeKeyring(t)
	f.store[sharedKey()] = pyVector
	dir := secureDir(t)
	reg := filepath.Join(dir, "cfg", KeyringRegistryFile)
	kcA, kcB := filepath.Join(dir, "a.json"), filepath.Join(dir, "b.json")
	for _, k := range []string{kcA, kcB} {
		if err := os.WriteFile(k, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	mk := func(id, kc string) *KeyringProvider {
		p := NewKeyringProvider("", "")
		p.RegistryPath, p.Warn = reg, func(string) {}
		p.BindVaultPath(kc)
		if err := p.BindVault(id); err != nil {
			t.Fatal(err)
		}
		_ = p.ConfirmMasterSecret(id, seq32())
		return p
	}
	a := mk("vault-a", kcA)
	mk("vault-b", kcB)
	if fi, err := os.Stat(reg); err != nil || fi.Mode().Perm()&0o077 != 0 && os.PathSeparator == '/' {
		t.Fatalf("registry %v %v", fi, err)
	}
	_, err := a.LockForRotation()
	if err == nil || !strings.Contains(err.Error(), "vault-b") || !strings.Contains(err.Error(), kcB) {
		t.Fatalf("refusal: %v", err)
	}
	// B migrated (own entry): no longer counts.
	f.own["rgt_vault\x00"+OwnAccount("master_key", "vault-b")] = pyVector
	if _, err := a.LockForRotation(); err != nil {
		t.Fatalf("migrated vault still blocks: %v", err)
	}
	// An own-entry vault's open removes it from the shared list.
	b2 := mk("vault-b", kcB)
	if b2.Mode() != "own" {
		t.Fatal(b2.Mode())
	}
	r, err := readRegistry(reg)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := r.Shared["rgt_vault/master_key"]["vault-b"]; ok {
		t.Fatal("own-entry vault still listed on the shared entry")
	}
	if _, ok := r.Shared["rgt_vault/master_key"]["vault-a"]; !ok {
		t.Fatal("vault-a missing")
	}
	// Own-entry providers never consult the registry; "-" disables it.
	if _, err := b2.LockForRotation(); err != nil {
		t.Fatal(err)
	}
	a.RegistryPath = "-"
	if _, err := a.LockForRotation(); err != nil {
		t.Fatal(err)
	}
}

func TestKeyringRegistryDefaultPath(t *testing.T) {
	home := secureDir(t)
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	p := NewKeyringProvider("", "")
	if got, want := p.registryPath(), filepath.Join(home, ".config", "rgt-vault", KeyringRegistryFile); got != want {
		t.Fatalf("%s != %s", got, want)
	}
}

func TestSecurityDelete(t *testing.T) {
	r := &fakeRunner{}
	if err := securityDelete(context.Background(), r.Run, "svc", "acct"); err != nil {
		t.Fatal(err)
	}
	if got := r.calls[0].String(); got != macOSSecurityTool+" delete-generic-password -s svc -a acct" {
		t.Fatal(got)
	}
	r = &fakeRunner{handle: func(call) ([]byte, error) { return nil, &ExitError{Code: securityItemNotFound} }}
	if err := securityDelete(context.Background(), r.Run, "svc", "acct"); err != nil {
		t.Fatalf("missing item: %v", err)
	}
	r = &fakeRunner{handle: func(call) ([]byte, error) { return nil, &ExitError{Code: 1} }}
	if err := securityDelete(context.Background(), r.Run, "svc", "acct"); err == nil {
		t.Fatal("failure must surface")
	}
}
