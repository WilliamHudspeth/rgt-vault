package providers

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/secfile"
)

// The OS keyrings cannot list "every vault that uses rgt_vault/master_key",
// so a master rotation of a shared-entry vault cannot know who else needs
// that secret. keyring-entries.json is a small per-user record of the vaults
// THIS host has opened on the shared entry (vault id -> its keychain.json),
// written 0600 and atomically by every open. It is advisory:
//
//   - it never blocks or fails an open (an unwritable registry is a warning);
//   - a master rotation of a shared-entry vault is refused while it lists
//     another vault on the same entry whose keychain.json still exists and
//     which has no own entry (LockForRotation);
//   - it cannot know about vaults that Go never opened on this host (for
//     example ones only the Python line used): the warning printed on every
//     open of a shared-entry vault covers those.

// KeyringRegistryFile is the registry's file name.
const KeyringRegistryFile = "keyring-entries.json"

const registryLockTimeout = 2 * time.Second

type keyringRegistry struct {
	Version int `json:"version"`
	// Shared maps "<service>/<account>" to the vaults known to use it.
	Shared map[string]map[string]registryBinding `json:"shared"`
}

type registryBinding struct {
	Keychain string `json:"keychain"`
	LastSeen string `json:"last_seen"`
}

func (p *KeyringProvider) registryPath() string {
	switch p.RegistryPath {
	case "-":
		return ""
	case "":
		home, err := os.UserHomeDir()
		if err != nil || home == "" {
			return ""
		}
		return filepath.Join(home, ".config", "rgt-vault", KeyringRegistryFile)
	}
	return p.RegistryPath
}

func (p *KeyringProvider) registryKey() string { return p.Service + "/" + p.User }

func readRegistry(path string) (*keyringRegistry, error) {
	reg := &keyringRegistry{Version: 1, Shared: map[string]map[string]registryBinding{}}
	b, err := secfile.OpenSecret(path, secfile.Options{MaxSize: 1 << 20})
	if errors.Is(err, fs.ErrNotExist) {
		return reg, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, reg); err != nil {
		return nil, fmt.Errorf("%s is not valid JSON: %w", path, err)
	}
	if reg.Shared == nil {
		reg.Shared = map[string]map[string]registryBinding{}
	}
	return reg, nil
}

// updateRegistry applies fn to the registry under its lock and writes it
// back atomically (0600).
func updateRegistry(path string, fn func(*keyringRegistry)) error {
	if err := secfile.EnsureDir(filepath.Dir(path)); err != nil {
		return err
	}
	unlock, err := secfile.TryLock(path+".lock", registryLockTimeout)
	if err != nil {
		return err
	}
	defer unlock()
	reg, err := readRegistry(path)
	if err != nil {
		return err
	}
	fn(reg)
	b, err := json.MarshalIndent(reg, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
		if err := secfile.CreateSecret(path, b); err == nil || !errors.Is(err, fs.ErrExist) {
			return err
		}
	}
	return secfile.ReplaceSecret(path, b)
}

// recordBinding records (shared mode) or removes (own mode) this vault in
// the registry, and drops shared bindings whose keychain.json is gone.
// Failures are warnings: the registry never fails an open.
func (p *KeyringProvider) recordBinding() {
	path := p.registryPath()
	if path == "" || p.vaultID == "" {
		return
	}
	key := p.registryKey()
	err := updateRegistry(path, func(reg *keyringRegistry) {
		m := reg.Shared[key]
		if m == nil {
			m = map[string]registryBinding{}
		}
		for id, b := range m {
			if id != p.vaultID && b.Keychain != "" {
				if _, err := os.Stat(b.Keychain); errors.Is(err, fs.ErrNotExist) {
					delete(m, id)
				}
			}
		}
		if p.mode == modeShared {
			m[p.vaultID] = registryBinding{Keychain: p.keychainPath, LastSeen: time.Now().UTC().Format(time.RFC3339)}
		} else {
			delete(m, p.vaultID)
		}
		if len(m) == 0 {
			delete(reg.Shared, key)
		} else {
			reg.Shared[key] = m
		}
	})
	if err != nil {
		p.warn(fmt.Sprintf("WARNING: could not update the record of vaults sharing a keyring entry (%s): %v", path, err))
	}
}

// otherSharedVaults lists the other vaults the registry knows on the shared
// entry: keychain.json still present and no own entry.
func (p *KeyringProvider) otherSharedVaults() ([]string, string, error) {
	path := p.registryPath()
	if path == "" {
		return nil, "", nil
	}
	reg, err := readRegistry(path)
	if err != nil {
		return nil, path, err
	}
	var out []string
	for id, b := range reg.Shared[p.registryKey()] {
		if id == p.vaultID {
			continue
		}
		if b.Keychain != "" {
			if _, err := os.Stat(b.Keychain); errors.Is(err, fs.ErrNotExist) {
				continue // that vault is gone
			}
		}
		if _, err := keyringOwnGet(p.Service, OwnAccount(p.User, id)); err == nil {
			continue // it was migrated to its own entry
		}
		desc := id
		if b.Keychain != "" {
			desc += " (" + b.Keychain
			if b.LastSeen != "" {
				desc += ", last opened " + b.LastSeen
			}
			desc += ")"
		}
		out = append(out, desc)
	}
	sort.Strings(out)
	return out, path, nil
}

// LockForRotation implements vault.RotationLocker. RotateMaster calls it
// before anything changes: a shared-entry vault's rotation is refused while
// the registry knows another vault on the same entry. Own-entry vaults
// never share their entry, so nothing is checked for them.
func (p *KeyringProvider) LockForRotation() (func(), error) {
	if p.mode == modeUnbound {
		return func() {}, nil
	}
	// Every bound vault: the per-vault lock, held until the rotation has
	// returned (RotateMaster defers the release after its own confirm), so
	// no open, migrate or restore-previous touches :prev or the entry in use
	// meanwhile. A crash frees it.
	unlock, err := p.LockVault()
	if err != nil {
		return nil, err
	}
	if p.mode != modeShared {
		return unlock, nil
	}
	others, path, err := p.otherSharedVaults()
	if err != nil {
		unlock()
		return nil, fmt.Errorf("refusing to rotate the master key of vault %s, which uses the shared OS keyring entry "+
			"(service %q, account %q): the record of the vaults sharing it could not be read (%w). Fix or remove %s, "+
			"or give this vault its own entry first: `rgt-vault --db <this vault's vault.db> provider keyring migrate`",
			p.vaultID, p.Service, p.User, err, path)
	}
	if len(others) > 0 {
		unlock()
		return nil, fmt.Errorf("refusing to rotate the master key of vault %s: its OS keyring entry (service %q, account %q) "+
			"is shared with %d other vault(s) known on this host: %s. Rotating would replace the secret they need and lock "+
			"them out. Give this vault its own entry first: stop every process using it and run `rgt-vault --db <this "+
			"vault's vault.db> provider keyring migrate`, then rotate. (A listed vault whose keychain.json no longer "+
			"exists is ignored; the list is kept in %s.)",
			p.vaultID, p.Service, p.User, len(others), strings.Join(others, "; "), path)
	}
	return unlock, nil
}
