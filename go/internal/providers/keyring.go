package providers

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/memwipe"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/secfile"
)

// Defaults of python/keychain.py KeyringProvider.
const (
	DefaultKeyringService = "rgt_vault"
	DefaultKeyringUser    = "master_key"
)

// errKeyNotFound is what every keyring backend returns for "no such entry".
var errKeyNotFound = errors.New("keyring entry not found")

// Keyring backend seams. The per-OS backend files (keyring_*.go) install the
// real implementations; tests replace them with fakes.
//
// keyringGet/keyringSet address the SHARED entry the way Python keyring does
// (on Windows: the WinVault convention). keyringOwnGet/Set/Delete address
// the Go-only per-vault entries (RGT-535), which Python never reads; on
// Windows each is its own Credential Manager target "<service>:<account>".
var (
	keyringGet       = platformKeyringGet
	keyringSet       = platformKeyringSet
	keyringOwnGet    = platformOwnGet
	keyringOwnSet    = platformOwnSet
	keyringOwnDelete = platformOwnDelete
)

// keyringMode says which keyring entry a bound provider uses.
type keyringMode int

const (
	// modeUnbound: no vault bound yet (Probe, seal --from-keyring, the
	// legacy API): the shared entry, exactly as before RGT-535.
	modeUnbound keyringMode = iota
	// modeShared: an existing vault without its own entry (every vault
	// created by the Python line or by Go before v0.4.0): the shared entry
	// <service>/<user>, read AND rotated in place as before, so the Python
	// line keeps opening it.
	modeShared
	// modeOwn: the vault's own entry <service>/<user>:<vault-id>, created
	// for every NEW vault and by `provider keyring migrate`. The shared
	// entry is never written in this mode.
	modeOwn
)

// keyringVaultID is what a vault id must look like to name a keyring
// account: the same rule as the file provider's key file names (no ':',
// so "<user>:<id>:prev" is unambiguous), at most 128 characters, which
// keeps the Windows target "<service>:<user>:<id>:prev" far below
// CRED_MAX_GENERIC_TARGET_NAME_LENGTH (32767).
var keyringVaultID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$`)

// KeyringProvider keeps the master secret in the OS keyring (Secret Service,
// macOS Keychain or Windows Credential Manager) as urlsafe-base64 of 32 bytes.
// It is the default CLI provider.
//
// Unbound, and for every vault that already uses it, the entry is the one
// Python's KeyringProvider uses: service "rgt_vault", user "master_key",
// shared by every such vault of the OS user (byte-compatible with Python).
// A vault created by Go v0.4.0 or later gets its own entry, user
// "master_key:<vault-id>" (RGT-535), which the Python line cannot read.
type KeyringProvider struct {
	Service string
	User    string

	// RegistryPath is the advisory per-user record of the vaults known to
	// use the shared entry (keyring-entries.json); "" is the default under
	// ~/.config/rgt-vault, "-" disables it.
	RegistryPath string
	// Warn receives warnings (nil: standard error).
	Warn func(string)
	// Backend replaces the OS keyring for this provider (nil: the OS keyring). For tests.
	Backend *KeyringBackend
	// LockTimeout and ConfirmLockTimeout override the lock waits (0: 5 s and 0.5 s). For tests.
	LockTimeout, ConfirmLockTimeout time.Duration

	vaultID      string
	keychainPath string
	mode         keyringMode
	usePrevious  bool
	warned       bool

	// The per-vault lock (KeyringLockFile beside keychain.json) while this
	// provider holds it, or shares the hold of another provider of the same
	// vault in this process (ShareLock): heldPath is the lock it covers,
	// release frees it (nil for a shared hold).
	heldPath string
	release  func()
}

// KeyringLockFile is the per-vault lock that serialises everything that writes or removes a vault's keyring entries
// across processes: a master rotation (from LockForRotation until it
// returns), the removal of :prev on open, `provider keyring migrate` and
// `restore-previous`. It is an flock/LockFileEx lock (secfile.Lock), freed
// when the process dies; the file itself stays.
const KeyringLockFile = "keyring.lock"

// KeyringLocksDir, in the per-user config directory beside KeyringRegistryFile, holds the per-vault-id
// locks that copies of one vault share (see lockPath); KeyringLockFile beside keychain.json is the
// fallback when the registry is disabled.
const KeyringLocksDir = "keyring-locks"

// KeyringOwnMarkerFile, beside keychain.json, records that the vault uses
// its own keyring entry, so a vault whose own entry was deleted fails with
// that message instead of silently falling back to the shared entry.
const KeyringOwnMarkerFile = "keyring.own-entry"

// Lock waits: a rotation, migrate or restore waits at most
// keyringLockTimeout (with no database lock held); an open waits at most
// keyringConfirmLockTimeout and otherwise keeps :prev.
var (
	keyringLockTimeout        = 5 * time.Second
	keyringConfirmLockTimeout = 500 * time.Millisecond
)

// ErrKeyringBusy means another process holds the vault's keyring lock.
var ErrKeyringBusy = errors.New("the vault's keyring entries are being changed by another rgt-vault process")

// NewKeyringProvider returns a provider for service/user; empty values fall
// back to the Python defaults.
func NewKeyringProvider(service, user string) *KeyringProvider {
	if service == "" {
		service = DefaultKeyringService
	}
	if user == "" {
		user = DefaultKeyringUser
	}
	return &KeyringProvider{Service: service, User: user}
}

// OwnAccount is the account of vaultID's own entry. The id is lower-cased:
// Windows Credential Manager targets are case-insensitive, so every
// platform names the entry the same way (vault ids are lower-case UUIDs;
// two ids that differ only in case would share entries, see the guide).
func OwnAccount(user, vaultID string) string { return user + ":" + strings.ToLower(vaultID) }

// PrevAccount is the account that keeps vaultID's previous master secret
// during a master rotation (the keyring's counterpart of <key>.prev).
func PrevAccount(user, vaultID string) string { return OwnAccount(user, vaultID) + ":prev" }

// The vault's keyring lock is TWO files, always taken in this order and released together:
//
//  1. KeyringLockFile beside keychain.json (the lock every build before the per-vault-id one used,
//     so a process of an older build still excludes this one), then
//  2. the per-vault-id lock in the per-user config directory (the registry's directory, subdirectory
//     KeyringLocksDir), which a `cp -r` copy of the vault (same vault id, same keyring entries) shares
//     with the original although it has its own vault directory.
//
// A fixed order cannot deadlock. The second file is skipped, with one warning, when the registry is
// disabled (RegistryPath "-": no config directory) or when the directory fails the secret-file checks
// (for example mode 0775): then a copy no longer shares the lock. Lock files are never removed; a
// stale one is harmless (it holds nothing once its process is gone) and costs a few bytes.

// legacyLockPath is lock 1 ("" before BindVaultPath).
func (p *KeyringProvider) legacyLockPath() string {
	if p.keychainPath == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(p.keychainPath), KeyringLockFile)
}

// perVaultLockPath is lock 2 ("" when there is none). It touches no file system state.
func (p *KeyringProvider) perVaultLockPath() string {
	if p.vaultID == "" {
		return ""
	}
	rp := p.registryPath()
	if rp == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(rp), KeyringLocksDir, lockFileName(p.Service, p.User, p.vaultID))
}

// lockKey identifies the lock pair of the bound vault ("" when it cannot be taken).
func (p *KeyringProvider) lockKey() string {
	legacy := p.legacyLockPath()
	if legacy == "" {
		return ""
	}
	return legacy + "\x00" + p.perVaultLockPath()
}

// lockDirWarned dedupes the "lock directory cannot be used" warning per directory for the process: the
// CLI builds several providers for one command.
var lockDirWarned sync.Map

// lockFiles are the files to lock, in order, creating the per-vault-id directory when needed.
// degraded is true when the per-vault-id lock is wanted (the registry is enabled) but cannot be used:
// then a copy of the vault in another directory is NOT excluded, which matters to operations that can
// destroy data (see ConfirmMasterSecret).
func (p *KeyringProvider) lockFiles() (files []string, degraded bool) {
	files = []string{p.legacyLockPath()}
	if per := p.perVaultLockPath(); per != "" {
		if err := secfile.EnsureDir(filepath.Dir(per)); err != nil {
			degraded = true
			if _, seen := lockDirWarned.LoadOrStore(filepath.Dir(per), true); !seen {
				p.warn(fmt.Sprintf("WARNING: the per-vault keyring lock directory %s cannot be used (%v); vault %s is "+
					"locked only beside its keychain.json, so a copy of the vault directory does not share the lock",
					filepath.Dir(per), err, p.vaultID))
			}
		} else {
			files = append(files, per)
		}
	}
	return files, degraded
}

// acquireLocks takes every lock file in order, waiting at most timeout in all. On failure nothing is
// held, path names the lock that stayed held, and the error wraps secfile.ErrLockTimeout in that case.
func (p *KeyringProvider) acquireLocks(timeout time.Duration) (release func(), path string, degraded bool, err error) {
	deadline := time.Now().Add(timeout)
	var unlocks []func()
	releaseAll := func() {
		for i := len(unlocks) - 1; i >= 0; i-- {
			unlocks[i]()
		}
	}
	files, degraded := p.lockFiles()
	for _, f := range files {
		left := time.Until(deadline)
		if left < 0 {
			left = 0
		}
		unlock, err := keyringTryLock(f, left)
		if err != nil {
			releaseAll()
			return nil, f, degraded, err
		}
		unlocks = append(unlocks, unlock)
	}
	return releaseAll, "", degraded, nil
}

// keyringTryLock is secfile.TryLock; a seam for tests that check how much of the
// wait budget each lock is given.
var keyringTryLock = secfile.TryLock

var lockNameUnsafe = regexp.MustCompile(`[^A-Za-z0-9_-]`)

func lockFileName(service, user, vaultID string) string {
	return lockNameUnsafe.ReplaceAllString(service+"-"+user, "_") + "-" + strings.ToLower(vaultID) + ".lock"
}

func (p *KeyringProvider) markerPath() string {
	if p.keychainPath == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(p.keychainPath), KeyringOwnMarkerFile)
}

// hasLock reports whether this provider holds (or shares) the lock of the
// vault it is bound to.
func (p *KeyringProvider) hasLock() bool {
	return p.heldPath != "" && p.heldPath == p.lockKey()
}

// LockVault takes the vault's keyring lock, waiting at most 5 s, and
// returns its release. The provider must be bound (BindVault and
// BindVaultPath, i.e. after an open). Taking it again while held is a
// no-op.
func (p *KeyringProvider) LockVault() (func(), error) {
	if p.vaultID == "" {
		return nil, errors.New("keyring provider: no vault bound")
	}
	key := p.lockKey()
	if key == "" {
		return nil, fmt.Errorf("keyring provider: the location of vault %s is unknown, so its keyring lock cannot be taken", p.vaultID)
	}
	if p.hasLock() {
		return func() {}, nil
	}
	unlock, path, _, err := p.acquireLocks(p.lockTimeout())
	if err != nil {
		if errors.Is(err, secfile.ErrLockTimeout) {
			return nil, fmt.Errorf("%w (%s is held: a master-key rotation, `provider keyring migrate` or "+
				"`restore-previous` of vault %s is running); try again once it has finished", ErrKeyringBusy, path, p.vaultID)
		}
		return nil, fmt.Errorf("keyring provider: cannot take the keyring lock of vault %s: %w", p.vaultID, err)
	}
	p.heldPath, p.release = key, unlock
	return func() {
		if p.release != nil {
			p.release()
		}
		p.heldPath, p.release = "", nil
	}, nil
}

// ShareLock lets other, a keyring provider for the SAME vault in this
// process, act under p's lock (the opens that migrate and restore-previous
// make while they hold it: an flock is per open file, so other could not
// take it itself). It has an effect only while p holds the lock, and only
// for the vault p's lock covers.
func (p *KeyringProvider) ShareLock(other any) {
	if q, ok := other.(*KeyringProvider); ok && p.hasLock() {
		q.heldPath, q.release = p.heldPath, nil
	}
}

// markerVault returns what KeyringOwnMarkerFile holds: the vault id it names ("" when absent, empty or
// unreadable) and whether the file exists.
func (p *KeyringProvider) markerVault() (id string, exists bool) {
	path := p.markerPath()
	if path == "" {
		return "", false
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", !errors.Is(err, fs.ErrNotExist)
	}
	return strings.TrimSpace(string(b)), true
}

// markerForeignWarning is the warning for a marker that names another vault (a copied vault directory,
// or a vault.db replaced by another one).
func (p *KeyringProvider) markerForeignWarning(other string) string {
	return fmt.Sprintf("WARNING: %s says that vault %s uses its own keyring entry, but this directory holds vault %s "+
		"(was the directory copied from another vault, or its vault.db replaced?).", p.markerPath(), other, p.vaultID)
}

// recordOwn writes KeyringOwnMarkerFile (best effort). A marker that is empty (a crash left it half
// written) or names ANOTHER vault would never protect this one, so it is replaced; the second case
// also warns, because the directory was probably copied from that other vault.
func (p *KeyringProvider) recordOwn() {
	path := p.markerPath()
	if path == "" {
		return
	}
	data := []byte(p.vaultID + "\n")
	if id, exists := p.markerVault(); exists {
		if id == p.vaultID {
			return
		}
		if id != "" {
			p.warn(p.markerForeignWarning(id) + " Replacing the marker: this vault's own entry exists.")
		}
		if err := replaceMarker(path, data); err != nil {
			p.warn(fmt.Sprintf("WARNING: could not repair the own-entry marker of vault %s (%s): %v", p.vaultID, path, err))
		}
		return
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		switch {
		case !errors.Is(err, fs.ErrExist):
			p.warn(fmt.Sprintf("WARNING: could not record that vault %s uses its own keyring entry (%s): %v", p.vaultID, path, err))
		default:
			// Something is at the path that ReadFile could not read: a dangling symlink. Replace the
			// link itself (rename does not follow it) instead of leaving the vault unprotected silently.
			if fi, lerr := os.Lstat(path); lerr == nil && fi.Mode()&fs.ModeSymlink != 0 {
				p.warn(fmt.Sprintf("WARNING: %s is a symbolic link that leads nowhere; replacing it with the own-entry marker of vault %s", path, p.vaultID))
				if rerr := replaceMarker(path, data); rerr != nil {
					p.warn(fmt.Sprintf("WARNING: could not repair the own-entry marker of vault %s (%s): %v", p.vaultID, path, rerr))
				}
			}
		}
		return
	}
	_, werr := f.Write(data)
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		p.warn(fmt.Sprintf("WARNING: could not record that vault %s uses its own keyring entry (%s): %v", p.vaultID, path, werr))
	}
}

// replaceMarker writes data to a new 0600 file beside path and renames it over path: the same
// best-effort write the create path uses (no secfile directory checks, which refuse a group-writable
// vault directory that the vault itself works in), and atomic, so a crash leaves the old or the new
// marker and never an empty one.
func replaceMarker(path string, data []byte) error {
	var rnd [6]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return err
	}
	tmp := path + ".tmp-" + hex.EncodeToString(rnd[:])
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, werr := f.Write(data)
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr == nil {
		werr = os.Rename(tmp, path)
	}
	if werr != nil {
		_ = os.Remove(tmp)
	}
	return werr
}

// recordedOwn reports whether KeyringOwnMarkerFile names vaultID.
func (p *KeyringProvider) recordedOwn(vaultID string) bool {
	id, exists := p.markerVault()
	return exists && id == vaultID
}

func (p *KeyringProvider) warn(msg string) {
	if p.Warn != nil {
		p.Warn(msg)
		return
	}
	fmt.Fprintln(os.Stderr, msg)
}

// account is the account of the entry in use.
func (p *KeyringProvider) account() string {
	if p.mode == modeOwn {
		return OwnAccount(p.User, p.vaultID)
	}
	return p.User
}

func (p *KeyringProvider) getActive() (string, error) {
	if p.mode == modeOwn {
		return p.kOwnGet(p.Service, p.account())
	}
	return p.kGet(p.Service, p.User)
}

func (p *KeyringProvider) setActive(v string) error {
	if p.mode == modeOwn {
		return p.kOwnSet(p.Service, p.account(), v)
	}
	return p.kSet(p.Service, p.User, v)
}

func (p *KeyringProvider) readErr(account string, err error) error {
	return fmt.Errorf("read OS keyring entry %q/%q: %w", p.Service, account, classifyKeyringError(err))
}

func (p *KeyringProvider) writeErr(account string, err error) error {
	return fmt.Errorf("write OS keyring entry %q/%q: %w", p.Service, account, classifyKeyringError(err))
}

// BindVault implements vault.VaultBinder. The vault calls it once, after
// reading the vault id and before Bootstrap/GetMasterSecret. A vault whose
// own entry exists uses it; any other vault uses the shared entry until
// BootstrapMasterSecret (a NEW vault) gives it its own.
func (p *KeyringProvider) BindVault(vaultID string) error {
	if !keyringVaultID.MatchString(vaultID) {
		return fmt.Errorf("keyring provider: vault id %q cannot name a keyring entry", vaultID)
	}
	if p.vaultID != "" && p.vaultID != vaultID {
		return fmt.Errorf("keyring provider: already bound to vault %s", p.vaultID)
	}
	own := OwnAccount(p.User, vaultID)
	_, err := p.kOwnGet(p.Service, own)
	switch {
	case err == nil:
		// It exists (even empty or undecodable: then GetMasterSecret fails
		// closed rather than falling back to the shared entry).
		p.mode = modeOwn
	case errors.Is(err, errKeyNotFound):
		if p.recordedOwn(vaultID) {
			return fmt.Errorf("%w: vault %s uses its own OS keyring entry (service %q, account %q), which is missing. "+
				"Refusing to fall back to the shared entry %q/%q, which does not hold this vault's secret. Restore the "+
				"entry from a backup of the keyring (or the key file you sealed it to); %s records that the vault "+
				"has its own entry", ErrMasterSecretUnavailable, vaultID, p.Service, own, p.Service, p.User, p.markerPath())
		}
		if other, _ := p.markerVault(); other != "" {
			// A marker for another vault protects nothing here: say so, and use the shared entry.
			p.warn(p.markerForeignWarning(other) + " This vault has no own entry, so it keeps using the shared one.")
		}
		p.mode = modeShared
	default:
		return p.readErr(own, err)
	}
	p.vaultID = vaultID
	return nil
}

// BindVaultPath implements vault.VaultPathBinder: where the vault's
// keychain.json is, for the advisory registry.
func (p *KeyringProvider) BindVaultPath(keychainPath string) { p.keychainPath = keychainPath }

// UsePreviousSecret makes GetMasterSecret return the previous secret of an
// interrupted rotation (PrevAccount) instead of the current one; it is how
// `provider keyring restore-previous` proves that secret opens the vault.
// Such a provider never rotates and never removes anything.
func (p *KeyringProvider) UsePreviousSecret() { p.usePrevious = true }

// GetMasterSecret reads and decodes the stored secret. A missing entry fails
// closed with [ErrMasterSecretUnavailable]; it never regenerates (Python
// P0-2: doing so would brick an existing vault).
func (p *KeyringProvider) GetMasterSecret() ([]byte, error) {
	if p.usePrevious {
		return p.PreviousMasterSecret()
	}
	encoded, err := p.getActive()
	if err != nil {
		if errors.Is(err, errKeyNotFound) {
			return nil, p.missingError()
		}
		return nil, p.readErr(p.account(), err)
	}
	if encoded == "" {
		return nil, p.missingError()
	}
	return decodeKeyringSecret(encoded)
}

func (p *KeyringProvider) missingError() error {
	return fmt.Errorf("%w: no master secret found in OS keyring under service %q / account %q. "+
		"Refusing to regenerate -- doing so would brick the vault. "+
		"If this is a fresh install, call InitializeIfMissing or pass an explicit master provider; "+
		"otherwise recover the keyring entry or re-seal the master secret with the platform provider",
		ErrMasterSecretUnavailable, p.Service, p.account())
}

// RotateMasterSecret generates a new 32-byte secret, stores it in the entry
// in use, and returns it.
//
// Bound to a vault, the current secret is first copied to the vault's
// PrevAccount entry, so a crash between this write and the re-wrapped
// keychain.json leaves a secret that opens the vault (MasterRecovery). A
// shared-entry vault still rotates the SHARED entry (Python keeps opening
// it); LockForRotation refuses first when another known vault uses it.
func (p *KeyringProvider) RotateMasterSecret() ([]byte, error) {
	raw, err := newMasterSecret()
	if err != nil {
		return nil, err
	}
	if err := p.CommitMasterSecret(raw); err != nil {
		memwipe.Wipe(raw)
		return nil, err
	}
	return raw, nil
}

// NewMasterSecret returns a fresh random secret without storing it
// (vault.TwoPhaseRotator).
func (p *KeyringProvider) NewMasterSecret() ([]byte, error) { return newMasterSecret() }

// CommitMasterSecret stores raw in the entry in use, first keeping the
// current secret in the vault's :prev entry (vault.TwoPhaseRotator; see
// RotateMasterSecret). The vault calls it after the keychain wrapped under raw
// is on disk, so a crash after the switch always leaves something Open
// completes (RGT-562). On an error the entry in use is unchanged (best effort:
// a failed write is undone).
func (p *KeyringProvider) CommitMasterSecret(raw []byte) error {
	if p.usePrevious {
		return errors.New("keyring provider: a provider reading the previous secret cannot rotate")
	}
	if p.mode == modeUnbound {
		if err := p.kSet(p.Service, p.User, base64.URLEncoding.EncodeToString(raw)); err != nil {
			return p.writeErr(p.User, err)
		}
		return nil
	}
	if !p.hasLock() {
		return fmt.Errorf("keyring provider: rotating vault %s needs its keyring lock (LockForRotation)", p.vaultID)
	}
	if p.mode == modeShared {
		// `provider keyring migrate` may have run while this process held
		// the vault open: rotating the shared entry now would leave the
		// vault's own entry (which it reads from now on) behind.
		if _, err := p.kOwnGet(p.Service, OwnAccount(p.User, p.vaultID)); err == nil {
			return fmt.Errorf("keyring provider: vault %s was given its own keyring entry by another process "+
				"since it was opened; re-open the vault, then rotate", p.vaultID)
		} else if !errors.Is(err, errKeyNotFound) {
			return p.readErr(OwnAccount(p.User, p.vaultID), err)
		}
	}
	cur, err := p.getActive()
	if err != nil {
		return p.readErr(p.account(), err)
	}
	if cs, err := decodeKeyringSecret(cur); err != nil {
		return err
	} else {
		memwipe.Wipe(cs)
	}
	prevAcct := PrevAccount(p.User, p.vaultID)
	switch prev, err := p.kOwnGet(p.Service, prevAcct); {
	case err == nil && prev != cur:
		return fmt.Errorf("keyring provider: refusing to rotate: the keyring entry %q/%q holds the previous "+
			"master secret of an earlier rotation that was not confirmed (it may be the only secret that opens "+
			"this vault). Open the vault once (it confirms the current secret and removes the entry), or run "+
			"`rgt-vault --db <this vault's vault.db> provider keyring restore-previous`", p.Service, prevAcct)
	case err != nil && !errors.Is(err, errKeyNotFound):
		return p.readErr(prevAcct, err)
	}
	if err := p.kOwnSet(p.Service, prevAcct, cur); err != nil {
		return p.writeErr(prevAcct, err)
	}
	if back, err := p.kOwnGet(p.Service, prevAcct); err != nil || back != cur || prevReadBackHook != nil && prevReadBackHook() {
		return fmt.Errorf("keyring provider: the previous master secret did not read back from %q/%q; nothing rotated", p.Service, prevAcct)
	}
	if err := p.setActive(base64.URLEncoding.EncodeToString(raw)); err != nil {
		// The write may have happened anyway: put the current secret back
		// (best effort; the previous one stays in prevAcct either way).
		_ = p.setActive(cur)
		return p.writeErr(p.account(), err)
	}
	return nil
}

// BootstrapMasterSecret implements [Bootstrapper]. The vault calls it only
// for a NEW vault: bound, it creates the vault's own entry and never touches
// the shared one.
func (p *KeyringProvider) BootstrapMasterSecret() error {
	if p.mode != modeUnbound && p.mode != modeOwn {
		if v, err := p.kGet(p.Service, p.User); err == nil && v != "" {
			p.warn(fmt.Sprintf("rgt-vault: this new vault gets its own OS keyring entry (service %q, account %q); "+
				"the shared entry %q/%q used by older vaults is left unchanged.",
				p.Service, OwnAccount(p.User, p.vaultID), p.Service, p.User))
		}
		p.mode = modeOwn
	}
	secret, err := p.InitializeIfMissing()
	memwipe.Wipe(secret)
	if err == nil && p.mode == modeOwn {
		p.recordOwn()
	}
	return err
}

// InitializeIfMissing creates a new master secret if and only if the entry
// in use is missing, and returns the (existing or new) secret. A keyring
// error other than "not found" is returned as-is and nothing is created.
//
// Like Python, the get-then-set is not atomic: if two processes race, the
// last writer wins and the loser fails on its next DEK unwrap.
func (p *KeyringProvider) InitializeIfMissing() ([]byte, error) {
	existing, err := p.getActive()
	switch {
	case err == nil && existing != "":
		return decodeKeyringSecret(existing)
	case err != nil && !errors.Is(err, errKeyNotFound):
		return nil, p.readErr(p.account(), err)
	}
	if p.mode == modeUnbound {
		return p.RotateMasterSecret()
	}
	raw, err := newMasterSecret()
	if err != nil {
		return nil, err
	}
	if err := p.setActive(base64.URLEncoding.EncodeToString(raw)); err != nil {
		memwipe.Wipe(raw)
		return nil, p.writeErr(p.account(), err)
	}
	return raw, nil
}

// PreviousMasterSecret implements vault.MasterRecovery: the secret kept by
// an interrupted rotation of the bound vault.
func (p *KeyringProvider) PreviousMasterSecret() ([]byte, error) {
	if p.vaultID == "" {
		return nil, fmt.Errorf("keyring provider: no vault bound: %w", fs.ErrNotExist)
	}
	acct := PrevAccount(p.User, p.vaultID)
	v, err := p.kOwnGet(p.Service, acct)
	switch {
	case errors.Is(err, errKeyNotFound), err == nil && v == "":
		return nil, fmt.Errorf("no previous master secret in %q/%q: %w", p.Service, acct, fs.ErrNotExist)
	case err != nil:
		return nil, p.readErr(acct, err)
	}
	return decodeKeyringSecret(v)
}

// ConfirmMasterSecret implements vault.MasterRecovery. master has unwrapped
// the keychain of vaultID: the previous secret of this vault is removed if
// the entry in use still holds master, the advisory registry is updated,
// and a shared-entry vault gets its warning. Nothing here fails an open.
func (p *KeyringProvider) ConfirmMasterSecret(vaultID string, master []byte) error {
	if p.mode == modeUnbound || p.usePrevious {
		return nil
	}
	if vaultID != p.vaultID {
		return fmt.Errorf("keyring provider: bound to vault %s, not %s", p.vaultID, vaultID)
	}
	if p.mode == modeShared && !p.warned {
		p.warned = true
		p.warn(p.sharedWarning())
	}
	p.recordBinding()

	if p.mode == modeOwn {
		p.recordOwn()
	}
	acct := PrevAccount(p.User, vaultID)
	if _, err := p.kOwnGet(p.Service, acct); err != nil {
		return nil // none (or unreadable: then keep whatever is there)
	}
	// :prev may be the only secret that opens the vault while another
	// process rotates: decide and remove only under the vault's lock (the
	// rotator holds it from before :prev is written until it is done).
	if !p.hasLock() {
		if p.lockKey() == "" {
			return nil
		}
		unlock, _, degraded, err := p.acquireLocks(p.confirmLockTimeout())
		if err != nil {
			p.warn(fmt.Sprintf("WARNING: keeping the previous master secret %q/%q for now: %v", p.Service, acct, err))
			return nil
		}
		defer unlock()
		if degraded {
			// Without the per-vault-id lock a COPY of this vault in another directory is not excluded: a
			// rotation of the copy may be running, and :prev is then the only secret that is sure to open
			// the vault. Keep it.
			p.warn(fmt.Sprintf("WARNING: keeping the previous master secret %q/%q: the per-vault keyring lock cannot be "+
				"used (see the warning above), so an open cannot tell whether a copy of vault %s is rotating its master "+
				"key. Fix the permissions of that directory: the next open then removes it", p.Service, acct, p.vaultID))
			return nil
		}
	}
	enc, err := p.getActive()
	if err != nil {
		return nil
	}
	cur, err := decodeKeyringSecret(enc)
	if err != nil {
		return nil
	}
	same := subtle.ConstantTimeCompare(cur, master) == 1
	memwipe.Wipe(cur)
	if !same {
		return nil // the entry changed since master was read: keep the previous secret
	}
	if confirmKeyringHook != nil {
		confirmKeyringHook()
	}
	if err := p.kOwnDelete(p.Service, acct); err != nil {
		p.warn(fmt.Sprintf("WARNING: could not remove the previous master secret %q/%q: %v", p.Service, acct, err))
	}
	return nil
}

// confirmKeyringHook runs in ConfirmMasterSecret just before the previous
// secret is removed (tests only).
var confirmKeyringHook func()

// prevReadBackHook, when it returns true, makes the read-back of :prev in
// RotateMasterSecret fail (tests only).
var prevReadBackHook func() bool

// lockHeldElsewhere reports whether another process holds the vault's keyring lock right now (a master
// rotation, migrate or restore-previous is running). It never waits.
func (p *KeyringProvider) lockHeldElsewhere() bool {
	if p.hasLock() {
		return false
	}
	for _, path := range []string{p.legacyLockPath(), p.perVaultLockPath()} {
		if path == "" {
			continue
		}
		// A probe must not create the lock file or its directory (a failed open would leave them
		// behind): a lock file that does not exist is not held.
		if _, err := os.Lstat(path); err != nil {
			continue
		}
		unlock, err := secfile.TryLock(path, 0)
		if err == nil {
			unlock()
			continue
		}
		if errors.Is(err, secfile.ErrLockTimeout) {
			return true
		}
	}
	return false
}

// PreviousSecretKept reports whether the vault's previous-secret entry (the one an unconfirmed master
// rotation leaves) exists, and its account. The provider must be bound.
func (p *KeyringProvider) PreviousSecretKept() (account string, kept bool) {
	if p.vaultID == "" {
		return "", false
	}
	account = PrevAccount(p.User, p.vaultID)
	_, err := p.kOwnGet(p.Service, account)
	return account, err == nil
}

// RecoveryHint implements vault.MasterRecovery.
func (p *KeyringProvider) RecoveryHint() string {
	if p.lockHeldElsewhere() {
		return fmt.Sprintf("another rgt-vault process is changing this vault's master secret right now (a master-key rotation, "+
			"`provider keyring migrate` or `restore-previous` holds its keyring lock): wait for it to finish and open the vault "+
			"again. Only if it keeps failing after that, the previous master secret is kept in the OS keyring (service %q, "+
			"account %q); stop every process using this vault and run `rgt-vault --db <this vault's vault.db> provider "+
			"keyring restore-previous`", p.Service, PrevAccount(p.User, p.vaultID))
	}
	return fmt.Sprintf("the previous master secret is kept in the OS keyring (service %q, account %q); to go back "+
		"to it, stop every process using this vault and run `rgt-vault --db <this vault's vault.db> provider keyring "+
		"restore-previous`", p.Service, PrevAccount(p.User, p.vaultID))
}

func (p *KeyringProvider) sharedWarning() string {
	return fmt.Sprintf("WARNING: vault %s uses the SHARED OS keyring entry (service %q, account %q). Every vault created "+
		"by the Python line, or by Go before v0.4.0, under this OS user uses that same entry: a master-key rotation "+
		"(rotate --target master) of any one of them replaces the shared secret and locks the others out. Give this "+
		"vault its own entry: stop every process using it, then run `rgt-vault --db <path to its vault.db> provider "+
		"keyring migrate` (after its next master rotation the Python line can no longer open it). "+
		"See docs/guides/providers.md, \"One keyring entry per vault\".", p.vaultID, p.Service, p.User)
}

// MigrateToOwnEntry gives a shared-entry vault its own entry: the shared
// secret is copied (not changed) to OwnAccount, then verify must prove that
// the vault opens with a fresh provider (which now reads the own entry). If
// it does not, the own entry is removed again. The shared entry is never
// written or removed, so a crash at any point leaves a vault that opens:
// before the copy it reads the shared entry, after it an exact copy of it.
//
// Run it with no other process using the vault (a process that keeps the
// vault open on the shared entry refuses to rotate it afterwards).
func (p *KeyringProvider) MigrateToOwnEntry(verify func() error) error {
	if p.mode == modeShared && !p.hasLock() {
		return fmt.Errorf("keyring provider: migrating vault %s needs its keyring lock (LockVault)", p.vaultID)
	}
	if p.mode != modeShared {
		if p.mode == modeOwn {
			return fmt.Errorf("vault %s already has its own keyring entry (service %q, account %q)", p.vaultID, p.Service, p.account())
		}
		return errors.New("keyring provider: no vault bound")
	}
	shared, err := p.kGet(p.Service, p.User)
	if err != nil {
		if errors.Is(err, errKeyNotFound) {
			return p.missingError()
		}
		return p.readErr(p.User, err)
	}
	raw, err := decodeKeyringSecret(shared)
	if err != nil {
		return err
	}
	memwipe.Wipe(raw)
	own := OwnAccount(p.User, p.vaultID)
	// Under the lock: another migrate may have finished since this vault
	// was bound (and its own entry may have been rotated since): never
	// overwrite an own entry with the shared secret.
	if _, err := p.kOwnGet(p.Service, own); err == nil {
		p.mode = modeOwn
		return fmt.Errorf("vault %s already has its own keyring entry (service %q, account %q)", p.vaultID, p.Service, own)
	} else if !errors.Is(err, errKeyNotFound) {
		return p.readErr(own, err)
	}
	if err := p.kOwnSet(p.Service, own, shared); err != nil {
		return p.writeErr(own, err)
	}
	back, err := p.kOwnGet(p.Service, own)
	if err != nil || back != shared {
		p.undoOwn(own, shared)
		return fmt.Errorf("keyring provider: the copied secret did not read back from %q/%q; the vault keeps the shared entry", p.Service, own)
	}
	if err := verify(); err != nil {
		p.undoOwn(own, shared)
		return fmt.Errorf("the vault did not open with its new keyring entry, which was removed again (the vault keeps the shared entry): %w", err)
	}
	p.mode = modeOwn
	p.recordOwn()
	p.recordBinding()
	return nil
}

// undoOwn removes the own entry, but only while it still holds want.
func (p *KeyringProvider) undoOwn(account, want string) {
	if v, err := p.kOwnGet(p.Service, account); err == nil && v == want {
		if err := p.kOwnDelete(p.Service, account); err != nil {
			p.warn(fmt.Sprintf("WARNING: could not remove %q/%q: %v", p.Service, account, err))
		}
	}
}

// RestorePreviousSecret writes the previous secret of an interrupted
// rotation back into the entry in use. The caller must already have proved,
// with a provider on which UsePreviousSecret was called, that the previous
// secret opens the vault and that the current one does not. verify then
// opens the vault normally, which confirms the secret and removes the
// previous-secret entry. If the restore cannot be written nothing is lost:
// the previous-secret entry is only removed by that confirmation.
func (p *KeyringProvider) RestorePreviousSecret(verify func() error) error {
	if p.mode == modeUnbound {
		return errors.New("keyring provider: no vault bound")
	}
	if !p.hasLock() {
		return fmt.Errorf("keyring provider: restoring vault %s needs its keyring lock (LockVault)", p.vaultID)
	}
	acct := PrevAccount(p.User, p.vaultID)
	prev, err := p.kOwnGet(p.Service, acct)
	if err != nil {
		if errors.Is(err, errKeyNotFound) {
			return fmt.Errorf("no previous master secret is kept for vault %s (%q/%q)", p.vaultID, p.Service, acct)
		}
		return p.readErr(acct, err)
	}
	raw, err := decodeKeyringSecret(prev)
	if err != nil {
		return err
	}
	memwipe.Wipe(raw)
	if err := p.setActive(prev); err != nil {
		return p.writeErr(p.account(), err)
	}
	return verify()
}

// Mode reports the entry the bound provider uses: "own", "shared" or
// "unbound" (for messages and tests).
func (p *KeyringProvider) Mode() string {
	switch p.mode {
	case modeOwn:
		return "own"
	case modeShared:
		return "shared"
	}
	return "unbound"
}

// decodeKeyringSecret reproduces base64.urlsafe_b64decode(encoded + padding):
// both alphabets are accepted and missing "=" padding is tolerated (legacy
// Fernet keys were stored unpadded by some versions).
func decodeKeyringSecret(encoded string) ([]byte, error) {
	s := strings.TrimRight(strings.TrimSpace(encoded), "=")
	s = strings.NewReplacer("+", "-", "/", "_").Replace(s)
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(raw) == 0 {
		// Do not include the stored value in the error.
		return nil, fmt.Errorf("%w: keyring entry is empty or not valid urlsafe-base64", ErrMasterSecretUnavailable)
	}
	return raw, nil
}
