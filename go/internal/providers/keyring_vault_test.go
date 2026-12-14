package providers_test

// RGT-535: the keyring provider against real vaults (vault.Open, RotateMaster)
// over a file-backed fake keyring, including real process deaths in the
// middle of a master rotation, a migration and a bootstrap.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/kdf"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/keychain"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/providers"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/vault"
)

const allowAll = `rules:
  - effect: allow
    agent: "*"
    namespace: "*"
    purpose: "*"
    action: "*"
`

var smallKDF = kdf.Params{MemoryCost: 1024, TimeCost: 1, Parallelism: 1}

type krEnv struct {
	t        *testing.T
	root     string
	fake     *providers.FakeKeyringFile
	registry string
	mu       sync.Mutex
	warnings []string
}

func newKREnv(t *testing.T) *krEnv {
	t.Helper()
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil { // the registry directory must pass secfile.CheckDir
		t.Fatal(err)
	}
	e := &krEnv{t: t, root: root, fake: &providers.FakeKeyringFile{Path: filepath.Join(root, "keyring.json")},
		registry: filepath.Join(root, "config", providers.KeyringRegistryFile)}
	providers.InstallFakeKeyringFile(t, e.fake)
	return e
}

func (e *krEnv) provider() *providers.KeyringProvider {
	p := providers.NewKeyringProvider("", "")
	p.RegistryPath = e.registry
	p.Warn = func(s string) { e.mu.Lock(); e.warnings = append(e.warnings, s); e.mu.Unlock() }
	return p
}

func (e *krEnv) warned(sub string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, w := range e.warnings {
		if strings.Contains(w, sub) {
			return true
		}
	}
	return false
}

func (e *krEnv) dir(name string) string {
	d := filepath.Join(e.root, name)
	if err := os.MkdirAll(d, 0o700); err != nil {
		e.t.Fatal(err)
	}
	return d
}

func openWith(dir string, p vault.MasterProvider) (*vault.Vault, error) {
	return vault.Open(context.Background(), vault.Config{DBPath: filepath.Join(dir, "vault.db"), Provider: p,
		PolicyYAML: allowAll, KDFParams: smallKDF})
}

func (e *krEnv) open(dir string, p vault.MasterProvider) *vault.Vault {
	e.t.Helper()
	v, err := openWith(dir, p)
	if err != nil {
		e.t.Fatalf("open %s: %v", dir, err)
	}
	return v
}

func setS(t *testing.T, v *vault.Vault, name, val string) {
	t.Helper()
	if err := v.SetSecret(context.Background(), vault.SetSecretRequest{Name: name, Namespace: "ns", Agent: vault.SystemAgent,
		Value: []byte(val)}); err != nil {
		t.Fatal(err)
	}
}

func getS(v *vault.Vault, ns, name string, version int64) (string, error) {
	var got string
	err := v.Lease(context.Background(), vault.LeaseRequest{Name: name, Namespace: ns, Agent: "ci-bot", Purpose: "t",
		Version: version}, func(b []byte) error { got = string(b); return nil })
	return got, err
}

func mustGet(t *testing.T, v *vault.Vault, name, want string) {
	t.Helper()
	if got, err := getS(v, "ns", name, 0); err != nil || got != want {
		t.Fatalf("%s = %q, %v; want %q", name, got, err, want)
	}
}

// legacy hides BindVault (and everything else optional): a Go provider
// before RGT-535, which only ever used the shared entry.
type legacy struct{ p *providers.KeyringProvider }

func (l legacy) GetMasterSecret() ([]byte, error)    { return l.p.GetMasterSecret() }
func (l legacy) RotateMasterSecret() ([]byte, error) { return l.p.RotateMasterSecret() }
func (l legacy) BootstrapMasterSecret() error        { return l.p.BootstrapMasterSecret() }

func (e *krEnv) sharedKey() string { return providers.FakeKey("shared", "rgt_vault", "master_key") }

func (e *krEnv) ownKey(id string) string {
	return providers.FakeKey("own", "rgt_vault", providers.OwnAccount("master_key", id))
}

func (e *krEnv) prevKey(id string) string {
	return providers.FakeKey("own", "rgt_vault", providers.PrevAccount("master_key", id))
}

// newLegacyVault creates a vault exactly as Go before v0.4.0 (or Python)
// did: its master secret is the shared entry.
func (e *krEnv) newLegacyVault(name, secret string) (string, string) {
	e.t.Helper()
	d := e.dir(name)
	v := e.open(d, legacy{e.provider()})
	setS(e.t, v, "s", secret)
	id := v.VaultID()
	_ = v.Close()
	return d, id
}

func (e *krEnv) newVault(name, secret string) (string, string) {
	e.t.Helper()
	d := e.dir(name)
	v := e.open(d, e.provider())
	setS(e.t, v, "s", secret)
	id := v.VaultID()
	_ = v.Close()
	return d, id
}

func (e *krEnv) rotate(d string) error {
	v, err := openWith(d, e.provider())
	if err != nil {
		return err
	}
	defer v.Close()
	return v.RotateMaster(context.Background())
}

// Acceptance 1 (the assessment's reproduction): two vaults of the same OS
// user, master rotation of A, B must still open. On master (one shared
// entry for everyone) B fails with "unable to unwrap DEK".
func TestKeyringTwoVaultsRotateMasterDoesNotOrphan(t *testing.T) {
	e := newKREnv(t)
	a, idA := e.newVault("a", "secret-a")
	b, idB := e.newVault("b", "secret-b")
	if err := e.rotate(a); err != nil {
		t.Fatal(err)
	}
	vb, err := openWith(b, e.provider())
	if err != nil {
		t.Fatalf("vault B after rotating A's master key: %v", err)
	}
	mustGet(t, vb, "s", "secret-b")
	_ = vb.Close()
	va := e.open(a, e.provider())
	mustGet(t, va, "s", "secret-a")
	_ = va.Close()

	ents := e.fake.Entries()
	if _, ok := ents[e.sharedKey()]; ok {
		t.Fatal("new vaults wrote the shared entry")
	}
	for _, k := range []string{e.ownKey(idA), e.ownKey(idB)} {
		if ents[k] == "" {
			t.Fatalf("missing own entry %s", k)
		}
	}
	for _, k := range []string{e.prevKey(idA), e.prevKey(idB)} {
		if _, ok := ents[k]; ok {
			t.Fatalf("previous-secret entry %s left after a completed rotation", k)
		}
	}
}

// A new vault next to an existing shared entry gets its own entry, says so
// once, and never changes the shared entry.
func TestKeyringNewVaultLeavesSharedEntryAlone(t *testing.T) {
	e := newKREnv(t)
	e.newLegacyVault("old", "old")
	shared := e.fake.Entries()[e.sharedKey()]
	_, id := e.newVault("new", "new")
	if got := e.fake.Entries()[e.sharedKey()]; got != shared {
		t.Fatal("the shared entry changed")
	}
	if e.fake.Entries()[e.ownKey(id)] == shared {
		t.Fatal("the new vault reuses the shared secret")
	}
	if !e.warned("gets its own OS keyring entry") {
		t.Fatalf("no notice about the new entry: %q", e.warnings)
	}
}

// Acceptance 2: a Python-created vault (committed fixture) opens unchanged
// through the shared entry, warns, rotates the SHARED entry (as Python
// would, so the Python line keeps opening it), and a provider that knows
// nothing of per-vault entries (Python's view) opens it afterwards.
func TestKeyringPythonVaultUsesSharedEntry(t *testing.T) {
	e := newKREnv(t)
	src := "../../testdata/pyvault/default"
	d := e.dir("py")
	for _, f := range []string{"vault.db", "keychain.json"} {
		b, err := os.ReadFile(filepath.Join(src, f))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, f), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	master, err := os.ReadFile(filepath.Join(src, "master.bin"))
	if err != nil {
		t.Fatal(err)
	}
	var man struct {
		VaultID string `json:"vault_id"`
		Secrets []struct {
			Namespace, Name, Status, Plaintext string
			Version                            int64
		} `json:"secrets"`
	}
	mb, _ := os.ReadFile(filepath.Join(src, "manifest.json"))
	if err := json.Unmarshal(mb, &man); err != nil {
		t.Fatal(err)
	}
	e.fake.Put("shared", "rgt_vault", "master_key", base64.URLEncoding.EncodeToString(master))

	p := e.provider()
	v := e.open(d, p)
	if p.Mode() != "shared" {
		t.Fatalf("mode %s", p.Mode())
	}
	if !e.warned("uses the SHARED OS keyring entry") {
		t.Fatalf("no shared-entry warning: %q", e.warnings)
	}
	checked := 0
	for _, s := range man.Secrets {
		if s.Status == "ACTIVE" && s.Plaintext != "" {
			if got, err := getS(v, s.Namespace, s.Name, 0); err != nil || got != s.Plaintext {
				t.Fatalf("%s/%s = %q, %v", s.Namespace, s.Name, got, err)
			}
			checked++
		}
	}
	if checked == 0 {
		t.Fatal("no fixture secret checked")
	}
	before := e.fake.Entries()[e.sharedKey()]
	if err := v.RotateMaster(context.Background()); err != nil {
		t.Fatal(err)
	}
	_ = v.Close()
	ents := e.fake.Entries()
	if ents[e.sharedKey()] == before {
		t.Fatal("a shared-entry vault must rotate the shared entry (Python reads only it)")
	}
	if _, ok := ents[e.ownKey(man.VaultID)]; ok {
		t.Fatal("rotation created an own entry for a shared-entry vault")
	}
	if _, ok := ents[e.prevKey(man.VaultID)]; ok {
		t.Fatal("previous-secret entry left after a completed rotation")
	}
	// Python's view: the shared entry only.
	pv := e.open(d, legacy{providers.NewKeyringProvider("", "")})
	if _, err := getS(pv, man.Secrets[1].Namespace, man.Secrets[1].Name, 0); err != nil {
		t.Fatal(err)
	}
	_ = pv.Close()
}

// Two shared-entry vaults that this host has opened: rotating one is
// refused (nothing changes); after `migrate` it rotates its own entry and
// the other vault, and the shared entry, are untouched.
func TestKeyringSharedRotationRefusedThenMigrate(t *testing.T) {
	e := newKREnv(t)
	a, idA := e.newLegacyVault("a", "secret-a")
	b, idB := e.newLegacyVault("b", "secret-b")
	for _, d := range []string{a, b} { // Go v0.4.0 opens both once: they are recorded
		_ = e.open(d, e.provider()).Close()
	}
	shared := e.fake.Entries()[e.sharedKey()]
	err := e.rotate(a)
	if err == nil || !strings.Contains(err.Error(), "shared with 1 other vault") || !strings.Contains(err.Error(), idB) ||
		!strings.Contains(err.Error(), "provider keyring migrate") {
		t.Fatalf("rotation of A: %v", err)
	}
	if e.fake.Entries()[e.sharedKey()] != shared {
		t.Fatal("a refused rotation changed the shared entry")
	}
	if _, ok := e.fake.Entries()[e.prevKey(idA)]; ok {
		t.Fatal("a refused rotation left a previous-secret entry")
	}

	// Migrate A.
	p := e.provider()
	_ = e.open(a, p).Close()
	if err := migrateVault(p, a, e.provider); err != nil {
		t.Fatal(err)
	}
	if e.fake.Entries()[e.ownKey(idA)] != shared {
		t.Fatal("migrate must copy the shared secret unchanged")
	}
	if err := e.rotate(a); err != nil {
		t.Fatalf("rotation after migrate: %v", err)
	}
	if e.fake.Entries()[e.sharedKey()] != shared {
		t.Fatal("rotating a migrated vault changed the shared entry")
	}
	vb := e.open(b, e.provider())
	mustGet(t, vb, "s", "secret-b")
	_ = vb.Close()
	va := e.open(a, e.provider())
	mustGet(t, va, "s", "secret-a")
	_ = va.Close()
	// B is now alone on the shared entry: its rotation is allowed.
	if err := e.rotate(b); err != nil {
		t.Fatalf("rotation of the last shared-entry vault: %v", err)
	}
	// Migrating twice says so.
	q := e.provider()
	_ = e.open(a, q).Close()
	if err := migrateVault(q, a, e.provider); err == nil || !strings.Contains(err.Error(), "already has its own") {
		t.Fatalf("second migrate: %v", err)
	}
}

// A vault recorded in the registry whose keychain.json is gone no longer
// blocks a rotation, and a corrupt registry fails the rotation closed but
// never an open.
func TestKeyringRegistryStaleAndCorrupt(t *testing.T) {
	e := newKREnv(t)
	a, _ := e.newLegacyVault("a", "a")
	b, _ := e.newLegacyVault("b", "b")
	for _, d := range []string{a, b} {
		_ = e.open(d, e.provider()).Close()
	}
	if err := os.RemoveAll(b); err != nil {
		t.Fatal(err)
	}
	if err := e.rotate(a); err != nil {
		t.Fatalf("a vanished vault still blocks: %v", err)
	}
	if err := os.WriteFile(e.registry, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	p := e.provider()
	v, err := openWith(a, p)
	if err != nil {
		t.Fatalf("a corrupt registry failed an open: %v", err)
	}
	if !e.warned("could not update the record") {
		t.Fatalf("no warning: %q", e.warnings)
	}
	err = v.RotateMaster(context.Background())
	_ = v.Close()
	if err == nil || !strings.Contains(err.Error(), "could not be read") {
		t.Fatalf("rotation with a corrupt registry: %v", err)
	}
}

// migrateVault is `rgt-vault provider keyring migrate` on a provider that
// has opened the vault at d: under the vault's keyring lock, verified by an
// open with a fresh provider from mk.
func migrateVault(p *providers.KeyringProvider, d string, mk func() *providers.KeyringProvider) error {
	unlock, err := p.LockVault()
	if err != nil {
		return err
	}
	defer unlock()
	return p.MigrateToOwnEntry(func() error {
		q := mk()
		p.ShareLock(q)
		v, err := openWith(d, q)
		if err != nil {
			return err
		}
		if q.Mode() != "own" {
			return fmt.Errorf("mode %s", q.Mode())
		}
		return v.Close()
	})
}

// restorePrevious is `rgt-vault provider keyring restore-previous`.
func (e *krEnv) restorePrevious(d string) error { return restorePreviousWith(d, e.provider) }

func restorePreviousWith(d string, mk func() *providers.KeyringProvider) error {
	p := mk()
	v, err := openWith(d, p)
	if err == nil {
		return v.Close()
	}
	if !errors.Is(err, keychain.ErrUnwrapFailed) {
		return err
	}
	unlock, err := p.LockVault()
	if err != nil {
		return err
	}
	defer unlock()
	open := func(prev bool) error {
		q := mk()
		if prev {
			q.UsePreviousSecret()
		}
		p.ShareLock(q)
		v, err := openWith(d, q)
		if err != nil {
			return err
		}
		return v.Close()
	}
	if err := open(false); err == nil {
		return nil
	} else if !errors.Is(err, keychain.ErrUnwrapFailed) {
		return err
	}
	if err := open(true); err != nil {
		return fmt.Errorf("previous secret does not open: %w", err)
	}
	return p.RestorePreviousSecret(func() error { return open(false) })
}

const (
	envCrashDir      = "RGT_KR_CRASH_DIR"
	envCrashScenario = "RGT_KR_CRASH_SCENARIO"
)

// TestKeyringCrashHelper is not a test: it is the child process of the
// crash tests. It works on the vault in $RGT_KR_CRASH_DIR/v and kills
// itself (os.Exit: no cleanup, no rollback) at the keyring write named by
// the scenario.
func TestKeyringCrashHelper(t *testing.T) {
	root := os.Getenv(envCrashDir)
	if root == "" {
		t.Skip("helper process")
	}
	sc := os.Getenv(envCrashScenario)
	op, acctSuffix, phase := "", "", ""
	switch sc {
	case "rotate-before-prev":
		op, acctSuffix, phase = "set", ":prev", "before"
	case "rotate-after-prev":
		op, acctSuffix, phase = "set", ":prev", "after"
	case "rotate-before-active", "rotate-shared-before-active":
		op, acctSuffix, phase = "set", "@active", "before"
	case "rotate-after-active", "rotate-shared-after-active", "rotate-onephase-after-active":
		op, acctSuffix, phase = "set", "@active", "after"
	case "rotate-confirm-before-del":
		op, acctSuffix, phase = "del", ":prev", "before"
	case "migrate-after-own", "bootstrap-after-own":
		op, acctSuffix, phase = "set", "@active", "after"
	}
	fake := &providers.FakeKeyringFile{Path: filepath.Join(root, "keyring.json"), Crash: func(o, acct, ph string) {
		match := strings.HasSuffix(acct, acctSuffix)
		if acctSuffix == "@active" {
			match = !strings.HasSuffix(acct, ":prev")
		}
		if o == op && ph == phase && match {
			os.Exit(42)
		}
	}}
	providers.InstallFakeKeyringFile(t, fake)
	p := providers.NewKeyringProvider("", "")
	p.RegistryPath = "-"
	p.Warn = func(string) {}
	d := filepath.Join(root, "v")
	switch {
	case strings.HasPrefix(sc, "rotate"):
		var prov vault.MasterProvider = p
		if sc == "rotate-onephase-after-active" {
			prov = oneStep{p} // a rotator that cannot split its switch: wrap AFTER it
		}
		v, err := openWith(d, prov)
		if err != nil {
			fmt.Fprintln(os.Stderr, "open:", err)
			os.Exit(3)
		}
		err = v.RotateMaster(context.Background())
		if sc == "rotate-confirm-before-del" {
			fmt.Fprintln(os.Stderr, "rotation finished without reaching the crash point:", err)
		}
	case sc == "migrate-after-own":
		v, err := openWith(d, p)
		if err != nil {
			os.Exit(3)
		}
		_ = v.Close()
		_ = migrateVault(p, d, func() *providers.KeyringProvider { return p })
	case sc == "bootstrap-after-own":
		_, _ = openWith(d, p)
	}
	os.Exit(4) // must not get here
}

// oneStep hides the two-phase methods of the keyring provider (the shadowing
// methods have other signatures), so the vault rotates it the old way: switch
// the secret, then wrap the keychain.
type oneStep struct{ *providers.KeyringProvider }

func (oneStep) NewMasterSecret()    {}
func (oneStep) CommitMasterSecret() {}

func runKRCrash(t *testing.T, root, scenario string) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestKeyringCrashHelper$", "-test.count=1")
	cmd.Env = append(os.Environ(), envCrashDir+"="+root, envCrashScenario+"="+scenario)
	out, err := cmd.CombinedOutput()
	var ee *exec.ExitError
	if !errors.As(err, &ee) || ee.ExitCode() != 42 {
		t.Fatalf("child did not crash where expected (%s): %v\n%s", scenario, err, out)
	}
}

// Real process deaths at every keyring write of a master rotation (own and
// shared entry), of the confirmation, of `migrate` and of a bootstrap: the
// vault always opens again, with every secret readable, and nothing is left
// behind. Since RGT-562 no master-rotation kill needs `restore-previous` any
// more (the keychain wrapped under the new secret is written before the entry
// is switched); the helper stays for the cases that still do.
func TestKeyringCrashSafety(t *testing.T) {
	cases := []struct {
		scenario string
		shared   bool // the vault uses the shared entry
		restore  bool // the vault needs restore-previous afterwards
	}{
		{"rotate-before-prev", false, false},
		{"rotate-after-prev", false, false},
		{"rotate-before-active", false, false},
		{"rotate-after-active", false, false}, // RGT-562: the new keychain is written before the switch, so the open completes it
		{"rotate-confirm-before-del", false, false},
		{"rotate-shared-before-active", true, false},
		{"rotate-shared-after-active", true, false},
		// A rotator that wraps after it switches (the one-call path every provider
		// that is not two-phase takes): the window exists, and restore-previous
		// is the way out.
		{"rotate-onephase-after-active", false, true},
		{"migrate-after-own", true, false},
		{"bootstrap-after-own", false, false},
	}
	for _, c := range cases {
		t.Run(c.scenario, func(t *testing.T) {
			e := newKREnv(t)
			d := filepath.Join(e.root, "v")
			var id string
			var sibling string
			if c.scenario == "bootstrap-after-own" {
				_ = os.MkdirAll(d, 0o700)
			} else if c.shared {
				d, id = e.newLegacyVault("v", "value")
				sibling, _ = e.newLegacyVault("sib", "sibling") // never opened by v0.4: not in any registry
			} else {
				d, id = e.newVault("v", "value")
			}
			shared0 := e.fake.Entries()[e.sharedKey()]
			runKRCrash(t, e.root, c.scenario)

			p := e.provider()
			v, err := openWith(d, p)
			switch {
			case c.restore:
				if err == nil || !errors.Is(err, keychain.ErrUnwrapFailed) || !strings.Contains(err.Error(), "restore-previous") {
					t.Fatalf("open after the crash: %v (want an unwrap failure that names restore-previous)", err)
				}
				if err := e.restorePrevious(d); err != nil {
					t.Fatalf("restore-previous: %v", err)
				}
				v = e.open(d, e.provider())
			case err != nil:
				t.Fatalf("open after the crash: %v", err)
			}
			if c.scenario == "bootstrap-after-own" {
				setS(t, v, "s", "value")
				id = v.VaultID()
			}
			mustGet(t, v, "s", "value")
			_ = v.Close()
			if _, ok := e.fake.Entries()[e.prevKey(id)]; ok {
				t.Fatal("previous-secret entry left behind")
			}
			if sibling != "" && c.scenario == "rotate-shared-after-active" {
				// The rotation was completed by the open, as a finished shared
				// rotation is: the unknown sibling on the shared entry is locked
				// out (what LockForRotation guards against when it knows one).
				sibling = ""
			}
			if sibling != "" {
				// The other vault on the shared entry still opens (Python's
				// view, so it is not recorded in the registry).
				sv := e.open(sibling, legacy{providers.NewKeyringProvider("", "")})
				mustGet(t, sv, "s", "sibling")
				_ = sv.Close()
			}
			// A rotation works again afterwards.
			if err := e.rotate(d); err != nil {
				t.Fatalf("rotate after recovery: %v", err)
			}
			v = e.open(d, e.provider())
			mustGet(t, v, "s", "value")
			_ = v.Close()
			if !c.shared && e.fake.Entries()[e.sharedKey()] != shared0 {
				t.Fatal("an own-entry vault changed the shared entry")
			}
		})
	}
}

// TestLiveKeyringTwoVaults is acceptance 1 and the shared-entry path against
// the REAL OS keyring (Credential Manager / Secret Service / Keychain), under
// a throw-away service name. Opt-in: RGT_TEST_REAL_KEYRING=1.
func TestLiveKeyringTwoVaults(t *testing.T) {
	if os.Getenv("RGT_TEST_REAL_KEYRING") != "1" {
		t.Skip("set RGT_TEST_REAL_KEYRING=1 to test against the real OS keyring")
	}
	providers.PrepareLiveKeychainForTest(t) // macOS: a throw-away keychain (RGT-507)
	service := fmt.Sprintf("rgt_vault_live535_%d", os.Getpid())
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	reg := filepath.Join(root, "cfg", providers.KeyringRegistryFile)
	var ids []string
	t.Cleanup(func() {
		providers.DeleteRealEntryForTest(service, "master_key", true)
		for _, id := range ids {
			providers.DeleteRealEntryForTest(service, providers.OwnAccount("master_key", id), false)
			providers.DeleteRealEntryForTest(service, providers.PrevAccount("master_key", id), false)
		}
	})
	mk := func() *providers.KeyringProvider {
		p := providers.NewKeyringProvider(service, "master_key")
		p.RegistryPath = reg
		p.Warn = func(s string) { t.Log(s) }
		return p
	}
	newV := func(name string, prov vault.MasterProvider) string {
		d := filepath.Join(root, name)
		_ = os.MkdirAll(d, 0o700)
		v, err := openWith(d, prov)
		if err != nil {
			t.Fatal(err)
		}
		setS(t, v, "s", name)
		ids = append(ids, v.VaultID())
		_ = v.Close()
		return d
	}
	rotate := func(d string) error {
		v, err := openWith(d, mk())
		if err != nil {
			return err
		}
		defer v.Close()
		return v.RotateMaster(context.Background())
	}
	check := func(d, want string) {
		t.Helper()
		v, err := openWith(d, mk())
		if err != nil {
			t.Fatalf("open %s: %v", want, err)
		}
		mustGet(t, v, "s", want)
		_ = v.Close()
	}
	// 1. Two new vaults: own entries; rotating A leaves B readable.
	a, b := newV("a", mk()), newV("b", mk())
	if err := rotate(a); err != nil {
		t.Fatal(err)
	}
	check(a, "a")
	check(b, "b")
	t.Logf("two new vaults, own entries %q and %q: rotate A ok, B still opens",
		providers.OwnAccount("master_key", ids[0]), providers.OwnAccount("master_key", ids[1]))

	// 2. Two legacy (shared-entry) vaults: rotation refused, migrate, rotate.
	c := newV("c", legacy{providers.NewKeyringProvider(service, "master_key")})
	d := newV("d", legacy{providers.NewKeyringProvider(service, "master_key")})
	check(c, "c")
	check(d, "d")
	if err := rotate(c); err == nil || !strings.Contains(err.Error(), "shared with 1 other vault") {
		t.Fatalf("shared rotation: %v", err)
	}
	t.Log("shared-entry rotation refused while another known vault uses the entry")
	p := mk()
	v, err := openWith(c, p)
	if err != nil {
		t.Fatal(err)
	}
	_ = v.Close()
	if err := migrateVault(p, c, mk); err != nil {
		t.Fatal(err)
	}
	if err := rotate(c); err != nil {
		t.Fatalf("rotate after migrate: %v", err)
	}
	check(c, "c")
	check(d, "d")
	// Python's view of D: the shared entry, unchanged.
	pv, err := openWith(d, legacy{providers.NewKeyringProvider(service, "master_key")})
	if err != nil {
		t.Fatalf("shared-entry view of D: %v", err)
	}
	_ = pv.Close()
	t.Log("migrated C rotated its own entry; D (shared entry) still opens, also without per-vault support")
}
