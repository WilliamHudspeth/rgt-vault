package vault

// Shared by the RGT-562 tests: real providers over a vault directory.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/providers"
)

// dirKeyring is a fake OS keyring whose entries are files in a directory: it
// survives the death of the process that wrote it, like the real keyring
// daemon, and is shared by several processes. Writes are atomic.
func dirKeyring(dir string) *providers.KeyringBackend {
	path := func(service, account string) string {
		h := hex.EncodeToString([]byte(service + "\x00" + account))
		return filepath.Join(dir, h)
	}
	get := func(service, account string) (string, error) {
		b, err := os.ReadFile(path(service, account))
		if errors.Is(err, os.ErrNotExist) {
			return "", providers.ErrKeyringEntryNotFound
		}
		return string(b), err
	}
	set := func(service, account, value string) error {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		var r [6]byte
		_, _ = rand.Read(r[:])
		tmp := path(service, account) + ".tmp" + hex.EncodeToString(r[:])
		if err := os.WriteFile(tmp, []byte(value), 0o600); err != nil {
			return err
		}
		return os.Rename(tmp, path(service, account))
	}
	del := func(service, account string) error {
		err := os.Remove(path(service, account))
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	return &providers.KeyringBackend{Get: get, Set: set, OwnGet: get, OwnSet: set, OwnDelete: del}
}

// provKind builds a fresh provider for a vault directory, the way each CLI
// process would.
type provKind struct {
	name string
	mk   func(t testing.TB, dir string) MasterProvider
}

func realProviders() []provKind {
	return []provKind{
		{"file", func(t testing.TB, dir string) MasterProvider {
			p, err := providers.NewFileProvider(providers.FileOptions{
				Path: filepath.Join(dir, "master.key"), Warn: func(string) {}, Getenv: func(string) string { return "" },
			})
			if err != nil {
				t.Fatal(err)
			}
			return p
		}},
		{"keyring", func(t testing.TB, dir string) MasterProvider {
			return &providers.KeyringProvider{
				Service: "rgt_vault_test", User: "master_key", RegistryPath: "-", Warn: func(string) {},
				Backend:     dirKeyring(filepath.Join(dir, "fake-keyring")),
				LockTimeout: 2 * time.Second, ConfirmLockTimeout: 200 * time.Millisecond,
			}
		}},
	}
}

func openReal(t testing.TB, dir string, k provKind) (*Vault, error) {
	return Open(context.Background(), Config{
		DBPath: filepath.Join(dir, "vault.db"), Provider: k.mk(t, dir), PolicyYAML: allowAllPolicy,
		KDFParams: testParams, RateLimit: 1_000_000,
	})
}

func mustOpenReal(t testing.TB, dir string, k provKind) *Vault {
	t.Helper()
	v, err := openReal(t, dir, k)
	if err != nil {
		t.Fatalf("open (%s): %v", k.name, err)
	}
	return v
}

// rotateOp is one rotation primitive.
type rotateOp struct {
	name string
	run  func(v *Vault) error
}

var (
	opMaster = rotateOp{"master", func(v *Vault) error { return v.RotateMaster(context.Background()) }}
	opDEK    = rotateOp{"dek", func(v *Vault) error { return v.RotateDEK(context.Background()) }}
)

// dpapiLike is a master-secret provider with the semantics of the DPAPI and TPM
// providers: the secret lives in one file that is replaced atomically, no
// previous secret is kept (no MasterRecovery), no lock. It is a two-phase
// rotator, like them. The hooks let a test (or a child process) die inside the
// replacement.
type dpapiLike struct {
	path                      string
	BeforeRename, AfterRename func()
}

func (p *dpapiLike) GetMasterSecret() ([]byte, error) { return os.ReadFile(p.path) }

func (p *dpapiLike) BootstrapMasterSecret() error {
	raw, _ := p.NewMasterSecret()
	f, err := os.OpenFile(p.path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return nil
		}
		return err
	}
	_, werr := f.Write(raw)
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	return werr
}

func (p *dpapiLike) NewMasterSecret() ([]byte, error) {
	b := make([]byte, 32)
	_, err := rand.Read(b)
	return b, err
}

func (p *dpapiLike) CommitMasterSecret(raw []byte) error {
	var r [6]byte
	_, _ = rand.Read(r[:])
	tmp := p.path + ".tmp-" + hex.EncodeToString(r[:])
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	if p.BeforeRename != nil {
		p.BeforeRename()
	}
	if err := os.Rename(tmp, p.path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if p.AfterRename != nil {
		p.AfterRename()
	}
	return nil
}

func (p *dpapiLike) RotateMasterSecret() ([]byte, error) {
	raw, err := p.NewMasterSecret()
	if err != nil {
		return nil, err
	}
	if err := p.CommitMasterSecret(raw); err != nil {
		return nil, err
	}
	return raw, nil
}

// dpapiKind builds a dpapiLike provider; hooks may set its kill points.
func dpapiKind(hooks func(*dpapiLike)) provKind {
	return provKind{"dpapi", func(t testing.TB, dir string) MasterProvider {
		p := &dpapiLike{path: filepath.Join(dir, "dpapi.blob")}
		if hooks != nil {
			hooks(p)
		}
		return p
	}}
}
