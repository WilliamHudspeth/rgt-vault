package vault

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/approval"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/captoken"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/crypto"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/kdf"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/keychain"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/memwipe"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/policy"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/secfile"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/store"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/validation"
)

// RGT-219: rotate the DEK well before the AES-GCM safety bounds (NIST SP
// 800-38D: rekey before 2^32 encryptions with random 96-bit nonces, and
// before 2^39-256 bytes under one key). Same values as python/vault.py.
const (
	DEKMaxEncryptions int64 = 100_000_000
	DEKMaxBytes       int64 = 512 * 1024 * 1024 * 1024 // 512 GiB
)

// Defaults and limits from python/vault.py.
const (
	DefaultRateLimit  = 100
	DefaultRateWindow = time.Hour
	// AuthFailureLimit / AuthFailureWindow cap failed credential
	// verifications per agent (RGT-277); used by the capability path.
	AuthFailureLimit  = 100
	AuthFailureWindow = time.Hour

	// DefaultNamespace and SystemAgent are Python's argument defaults. The
	// Go API never substitutes them implicitly; callers pass them.
	DefaultNamespace = "default"
	SystemAgent      = "system"

	MaxValueBytes   = 1024 * 1024
	MaxNoteChars    = 512
	MaxPurposeChars = 256
	MaxImportBytes  = 10 * 1024 * 1024
	DefaultListSize = 100
)

// Config configures Open. Only Provider is required.
type Config struct {
	// DBPath is the vault database; keychain.json lives next to it.
	// Empty means ~/.secure-vault/vault.db.
	DBPath string
	// Provider supplies the master secret.
	Provider MasterProvider
	// PolicyYAML is the ABAC policy text. Empty means default deny for
	// everything (as in Python); its hash is recorded in audit rows.
	PolicyYAML string
	// RateLimit / RateWindow configure the per-agent lease limiter.
	// Zero means DefaultRateLimit / DefaultRateWindow.
	RateLimit  int
	RateWindow time.Duration
	// Hook is consulted before every sensitive operation. Nil means OffHook.
	Hook Hook
	// Approval is consulted before a secret is unsealed. Nil means
	// approval.AutoAllowGate.
	Approval approval.Gate
	// TokenVerifier verifies v2 capability tokens for ExecuteCapability.
	// Nil means capability execution fails closed (Python: token_verifier).
	TokenVerifier captoken.TokenVerifier
	// Capabilities is the capability registry for ExecuteCapability (see
	// internal/capabilities). Nil means no capability is registered.
	Capabilities CapabilityRegistry
	// HoneyCapabilities are decoy capability names (internal/honeycap).
	// Any ExecuteCapability call naming one is audited as
	// HONEY_CAPABILITY_TRIGGERED and alerted, and still answered like any
	// other unregistered capability. Nil disables the traps. Open fails if
	// a honey name is a registered capability.
	HoneyCapabilities HoneyDetector
	// OnHoneytoken, when set, is called after every touch of a decoy secret
	// has been audited (HONEYTOKEN_TRIGGERED), also when that write failed.
	// It raises the security alert; it must not block for long, panic, or
	// call back into the vault.
	OnHoneytoken func(ctx context.Context, trip HoneytokenTrip)

	// testKeychainSeenMissing, set only by this package's tests (it is
	// unexported, so no other package can), runs in load() right after
	// keychain.json was seen missing, before the init lock is taken: the
	// moment another process may create the vault (RGT-549 ordering test).
	testKeychainSeenMissing func(keychainPath string)
	// testInitLock, also test-only, replaces the blocking acquisition of the
	// init lock; a test's polling version can show that an opener is really
	// waiting for a lock another process holds.
	testInitLock func(path string) (unlock func(), err error)
	// KDFParams are the Argon2 parameters used when a keychain is created or
	// re-wrapped. Zero means kdf.DefaultParams() (what Python always writes).
	// Loading always uses the parameters stored in keychain.json.
	KDFParams kdf.Params
}

// Vault is an open vault (Python: VaultManager). It is safe for concurrent
// use.
type Vault struct {
	store              *store.Store
	engine             *policy.Engine
	policyHash         string
	rateLimiter        *RateLimiter
	authFailureLimiter *RateLimiter
	hook               Hook
	approval           approval.Gate
	tokenVerifier      captoken.TokenVerifier
	capabilities       CapabilityRegistry
	honey              HoneyDetector
	honeyLimit         *honeyLimiter
	onHoneytoken       func(ctx context.Context, trip HoneytokenTrip)
	seenMissingHook    func(keychainPath string) // Config.testKeychainSeenMissing
	initLock           func(path string) (func(), error)
	provider           MasterProvider
	kdfParams          kdf.Params
	vaultID            string
	keychainPath       string

	// aux is the vault's own connection to vault.db, for the rotation
	// transaction and the few reads the store has no method for.
	aux *sql.DB

	// rotMu serialises rotations (held across their hook consultation).
	rotMu sync.Mutex
	// mu guards the key material and lifecycle state below. Store and
	// crypto work holds it shared; the key swap of a rotation, import and
	// Close hold it exclusively, so no row is written under a DEK that is
	// being replaced and no store write waits on SQLite's busy timeout
	// behind a rotation. Hooks and the approval gate are consulted WITHOUT
	// it, so a slow approval never stalls the vault and a hook may call back
	// into the vault.
	mu sync.RWMutex
	km *keychain.Manager
	// dekCipher is the AES-256-GCM cipher of the current DEK, built once when
	// the DEK is installed (Open, reload after another process rotated, a DEK
	// rotation) and shared by every Seal/Open: a bounded number of key
	// schedules per DEK instead of two per operation (the schedule holds the raw
	// key, see crypto.Cipher). The vault keeps no copy of the DEK bytes; the
	// keychain.Manager (km) holds the only one. Replaced under mu
	// exclusively, read under mu shared; crypto.Cipher is safe for concurrent
	// use.
	dekCipher *crypto.Cipher
	keyEpoch  int64
	closed    bool
	broken    error
	// stale is set (from any goroutine) when this handle learned that another
	// process rotated keys since it loaded its own: the next call reloads the
	// keys under mu (reloadKeys) before it does anything else.
	stale atomic.Bool

	// Auto-rotation thresholds (DEKMax*); tests lower them.
	dekMaxEncryptions int64
	dekMaxBytes       int64

	// Test seams for the rotation atomicity tests. nil in production.
	testRewriteRow          func(n int) error // called before each row is rewritten
	testBeforeSwap          func() error      // called after commit, before the rename
	testAfterCommit         func()
	testMasterPreCommit     func() error // RotateMaster: after the provider switched, before the commit
	testBeforeRotationTx    func()       // RotateMaster: the old master was read, the transaction not yet begun
	testAfterNewWritten     func() error // RotateMaster: keychain.json.new written, provider not yet switched
	testAfterRename         func()       // after installPending renamed .new over keychain.json
	testAfterDiscard        func()       // after a rotation removed a leftover .new
	testBeforeDEKTx         func()       // RotateDEK: before its transaction begins
	testBeforeOwnNewRemove  func()       // RotateMaster's abort: just before it removes its own .new
	testBetweenEpochAndLoad func()       // reloadKeys: after it read the epoch, before it loads keychain.json
}

// testRecoverBeforeInstall runs in recoverRotation just before the rename of
// keychain.json.new (tests only).
var testRecoverBeforeInstall func()

// Open runs the cryptographic self-test, opens (creating if needed) the
// database, and loads the DEK, creating a new keychain only when
// keychain.json does not exist (Python P0-2).
func Open(ctx context.Context, cfg Config) (*Vault, error) {
	// 1. Cryptographic self-test, fail closed.
	if err := keychain.SelfTest(); err != nil {
		return nil, err
	}
	if cfg.Provider == nil {
		return nil, errors.New("vault: no master-secret provider configured")
	}

	engine, err := policy.Parse(cfg.PolicyYAML)
	if err != nil {
		return nil, err
	}
	if err := checkHoneyRegistry(cfg.HoneyCapabilities, cfg.Capabilities); err != nil {
		return nil, err
	}

	dbPath := cfg.DBPath
	if dbPath == "" {
		if dbPath, err = store.DefaultDBPath(); err != nil {
			return nil, err
		}
	}
	if cfg.RateLimit < 0 || cfg.RateWindow < 0 {
		return nil, errors.New("vault: RateLimit and RateWindow must not be negative")
	}
	st, err := store.Open(ctx, dbPath)
	if err != nil {
		return nil, err
	}
	reportSchemaRepairs(ctx, st, policy.HashPolicy(cfg.PolicyYAML))
	aux, err := openAux(st.Path())
	if err != nil {
		_ = st.Close()
		return nil, err
	}

	v := &Vault{
		store:              st,
		aux:                aux,
		engine:             engine,
		policyHash:         policy.HashPolicy(cfg.PolicyYAML),
		authFailureLimiter: NewRateLimiter(AuthFailureLimit, AuthFailureWindow),
		hook:               cfg.Hook,
		approval:           cfg.Approval,
		tokenVerifier:      cfg.TokenVerifier,
		capabilities:       cfg.Capabilities,
		honey:              cfg.HoneyCapabilities,
		honeyLimit:         newHoneyLimiter(),
		onHoneytoken:       cfg.OnHoneytoken,
		seenMissingHook:    cfg.testKeychainSeenMissing,
		initLock:           cfg.testInitLock,
		provider:           cfg.Provider,
		kdfParams:          cfg.KDFParams,
		keychainPath:       filepath.Join(filepath.Dir(dbPath), keychain.FileName),
		dekMaxEncryptions:  DEKMaxEncryptions,
		dekMaxBytes:        DEKMaxBytes,
	}
	limit, window := cfg.RateLimit, cfg.RateWindow
	if limit == 0 {
		limit = DefaultRateLimit
	}
	if window == 0 {
		window = DefaultRateWindow
	}
	v.rateLimiter = NewRateLimiter(limit, window)
	if v.hook == nil {
		v.hook = OffHook{}
	}
	if v.approval == nil {
		v.approval = approval.AutoAllowGate{}
	}
	if v.kdfParams == (kdf.Params{}) {
		v.kdfParams = kdf.DefaultParams()
	}

	if err := v.load(ctx); err != nil {
		_ = aux.Close()
		_ = st.Close()
		return nil, err
	}
	return v, nil
}

func (v *Vault) load(ctx context.Context) error {
	var err error
	if v.vaultID, err = v.store.VaultID(ctx); err != nil {
		return err
	}
	if v.keyEpoch, err = v.store.KeyEpoch(ctx); err != nil {
		return err
	}

	// Decision D3: refuse legacy Fernet rows before touching the keychain.
	legacy, err := v.store.HasLegacySecrets(ctx)
	if err != nil {
		return err
	}
	if legacy {
		return newErr([]error{ErrLegacyVault}, nil,
			"vault %s contains legacy Fernet-encrypted secrets (dek_version=0), which the Go line does not "+
				"migrate: open it once with the last Python release of rgt-vault (it upgrades them to AES-256-GCM "+
				"automatically), then open it with Go again", v.store.Path())
	}

	_, statErr := os.Stat(v.keychainPath)
	fresh := false
	switch {
	case statErr == nil:
	case errors.Is(statErr, fs.ErrNotExist):
		if v.seenMissingHook != nil {
			v.seenMissingHook(v.keychainPath)
		}
		// RGT-549: two processes can both see "no keychain.json" for the same
		// new vault. Everything that decides what a missing keychain means
		// (a rotation to recover, secrets that would be orphaned, a vault to
		// create) is decided only while holding a per-vault lock and after
		// looking again: the winner writes keychain.json (fsynced, complete)
		// before it releases the lock, and so before anyone can write a
		// secret, so a loser that gets the lock finds the keychain and takes
		// the normal Load path. Deciding "missing, but the vault holds
		// secrets" before the lock made a legitimate loser fail when the
		// winner had meanwhile created the keychain AND stored a secret.
		lock := secfile.Lock
		if v.initLock != nil {
			lock = v.initLock
		}
		unlock, err := lock(v.keychainPath + ".init.lock")
		if err != nil {
			return fmt.Errorf("vault: lock new-vault creation: %w", err)
		}
		defer unlock()
		if _, err := os.Stat(v.keychainPath); err == nil {
			break // the winner's keychain: load it
		} else if !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("vault: stat keychain: %w", err)
		}
		if _, err := os.Stat(v.keychainPath + ".new"); err == nil {
			break // a rotation died mid-rename: recover below
		}
		var n int64
		if err := v.aux.QueryRowContext(ctx, "SELECT COUNT(*) FROM secrets").Scan(&n); err != nil {
			return fmt.Errorf("vault: count secrets: %w", err)
		}
		if n > 0 {
			return newErr([]error{ErrKeychainMissing}, nil,
				"%s is missing but the vault holds %d secret versions; restore keychain.json from a backup "+
					"(creating a new key would make them permanently unreadable)", v.keychainPath, n)
		}
		fresh = true
	default:
		return fmt.Errorf("vault: stat keychain: %w", statErr)
	}

	if b, ok := v.provider.(VaultPathBinder); ok {
		abs, err := filepath.Abs(v.keychainPath)
		if err != nil {
			return err
		}
		b.BindVaultPath(abs)
	}
	if b, ok := v.provider.(VaultBinder); ok {
		if err := b.BindVault(v.vaultID); err != nil {
			return err
		}
	}
	if fresh {
		if b, ok := v.provider.(Bootstrapper); ok {
			if err := b.BootstrapMasterSecret(); err != nil {
				return err
			}
		}
	}
	if testBeforeOpenMasterGet != nil {
		testBeforeOpenMasterGet()
	}
	master, err := v.provider.GetMasterSecret()
	if err != nil {
		return err
	}
	defer func() { memwipe.Wipe(master) }()

	km := keychain.New(v.keychainPath)
	var dek []byte
	if fresh {
		// Exclusive create: never replace a keychain.json another process
		// wrote first (RGT-549). The init lock above makes this the only
		// creator; the exclusive create is the backstop if it was bypassed.
		dek, err = km.Create(master, v.vaultID, v.keyEpoch, v.kdfParams)
		if errors.Is(err, keychain.ErrKeychainExists) {
			fresh = false
		}
	}
	if !fresh {
		km, dek, master, err = v.openKeychain(ctx, master, openRecoverBudget)
	}
	if err != nil {
		if errors.Is(err, keychain.ErrUnwrapFailed) {
			return v.explainUnwrap(err)
		}
		return err
	}
	if r, ok := v.provider.(MasterRecovery); ok {
		if err := r.ConfirmMasterSecret(v.vaultID, master); err != nil {
			_ = km.Close()
			memwipe.Wipe(dek)
			return err
		}
	}
	c, err := newDEKCipher(dek) // wipes dek
	if err != nil {
		_ = km.Close()
		return err
	}
	v.km, v.dekCipher = km, c
	return nil
}

// newDEKCipher builds the cipher for dek and wipes dek: the caller's copy is
// not needed once the key schedule exists, and the keychain.Manager holds the
// one DEK copy the vault relies on (RGT-517).
func newDEKCipher(dek []byte) (*crypto.Cipher, error) {
	defer memwipe.Wipe(dek)
	c, err := crypto.NewCipher(dek)
	if err != nil {
		return nil, fmt.Errorf("vault: cipher for DEK: %w", err)
	}
	return c, nil
}

// explainUnwrap turns "unable to unwrap DEK" into a message that names the
// key source and the vault, and says whether the previous master secret
// kept by an interrupted rotation (MasterRecovery) would open it. It never
// switches keys on its own.
func (v *Vault) explainUnwrap(orig error) error {
	src := "the master secret"
	if l, ok := v.provider.(keyLocator); ok {
		src += " from " + l.Location()
	}
	if r, ok := v.provider.(MasterRecovery); ok {
		if prev, err := r.PreviousMasterSecret(); err == nil {
			km := keychain.New(v.keychainPath)
			dek, lerr := km.Load(prev, v.vaultID, v.keyEpoch)
			memwipe.Wipe(dek)
			memwipe.Wipe(prev)
			_ = km.Close()
			if lerr == nil {
				return fmt.Errorf("vault %s: %s does not unwrap keychain.json, but the PREVIOUS master secret, kept by an "+
					"interrupted master-key rotation, does. Nothing was changed; %s: %w", v.vaultID, src, r.RecoveryHint(), orig)
			}
		}
	}
	return fmt.Errorf("vault %s: %s does not match this vault (keychain.json cannot be unwrapped with it; is it the "+
		"right key for this vault?): %w", v.vaultID, src, orig)
}

// Budgets for waiting on a rotation that is still running in another process
// (ErrRotationInProgress): Open waits for it, a reload (which holds v.mu) only
// briefly.
var (
	openRecoverBudget   = 15 * time.Second
	reloadRecoverBudget = 3 * time.Second
)

// openKeychain loads keychain.json at v.keyEpoch with master, completing an
// interrupted rotation if needed. It retries with a short backoff for up to
// budget while another process holds the database write lock of a rotation in
// flight (ErrRotationInProgress) and when the rotation it was completing was
// already completed by another process that rotated again
// (errInstallEpochMoved). Every retry re-reads the key epoch AND the master
// secret from the provider: the rotation it waited behind may have switched the
// provider (RGT-562). It returns the master it finally used (the caller wipes
// it; the master passed in is wiped here when it is replaced).
func (v *Vault) openKeychain(ctx context.Context, master []byte, budget time.Duration) (*keychain.Manager, []byte, []byte, error) {
	deadline := time.Now().Add(budget)
	lastFailure := ""
	unknownRetries := 0
	for pause := 50 * time.Millisecond; ; {
		km := keychain.New(v.keychainPath)
		dek, err := km.Load(master, v.vaultID, v.keyEpoch)
		if err != nil && (errors.Is(err, keychain.ErrRollback) || errors.Is(err, keychain.ErrUnwrapFailed) ||
			errors.Is(err, fs.ErrNotExist)) {
			km, dek, err = v.recoverRotation(ctx, master, err, budget)
		}
		retry := err != nil && (errors.Is(err, ErrRotationInProgress) || errors.Is(err, errInstallEpochMoved))
		if err != nil && !retry && (errors.Is(err, keychain.ErrRollback) || errors.Is(err, keychain.ErrUnwrapFailed)) {
			// Any rollback or unwrap failure that survived recoverRotation may be an
			// open racing another one's recovery: the epoch it read, the keychain it
			// loaded and the .new it looked for were not read at one instant. Look
			// again, as long as something moved (the epoch, the master secret, or the
			// files) since the last failure; a genuine rollback or wrong key is the
			// same twice and is reported at once.
			fp, known := v.stateFingerprint(ctx, master)
			switch {
			case !known && unknownRetries < 3: // cannot tell whether anything moved: look a few more times, then report
				unknownRetries++
				retry = true
			case known && fp != lastFailure:
				lastFailure, retry = fp, true
			}
		}
		if !retry || time.Now().After(deadline) {
			return km, dek, master, err
		}
		if km != nil {
			_ = km.Close()
		}
		time.Sleep(pause)
		if pause < 500*time.Millisecond {
			pause *= 2
		}
		if testAfterRecoverWait != nil {
			testAfterRecoverWait()
		}
		if e, eerr := v.store.KeyEpoch(ctx); eerr == nil && e > v.keyEpoch {
			v.keyEpoch = e // only forward: an older database than the one read is a rollback, never "refreshed" into acceptance
		}
		fresh, gerr := v.provider.GetMasterSecret()
		if gerr != nil {
			// Not "retry with the stale master": that would end in a misleading
			// "does not match this vault". Say what the provider said.
			return nil, nil, master, gerr
		}
		memwipe.Wipe(master)
		master = fresh
	}
}

// stateFingerprint summarises what a failed open looked at: the key epoch it
// holds, the master secret it holds (a short hash), keychain.json and
// keychain.json.new (size, time, inode, or absent). Two failures with the same
// fingerprint, the second taken after epoch and master were read again, mean
// nothing moved in between.
func (v *Vault) stateFingerprint(ctx context.Context, master []byte) (fp string, known bool) {
	sum := sha256.Sum256(master)
	e, eerr := v.store.KeyEpoch(ctx)
	files, filesKnown := v.fingerprintFiles()
	return fmt.Sprintf("%d|%d|%x|%s", v.keyEpoch, e, sum[:8], files), eerr == nil && filesKnown
}

// fingerprintFiles describes keychain.json and keychain.json.new. A stat error
// that is not "does not exist" (permission, I/O) says nothing about whether the
// files moved: it is not a stable state, however often it repeats, so known is
// false then.
func (v *Vault) fingerprintFiles() (sig string, known bool) {
	kc, nw := fileSignature(v.keychainPath), fileSignature(v.keychainPath+".new")
	return kc + "|" + nw, !strings.HasPrefix(kc, "err:") && !strings.HasPrefix(nw, "err:")
}

// fileSignature is a stable description of a file for stateFingerprint: "-" when
// it does not exist, "err:<reason>" when it cannot be examined (permission, I/O:
// not the same thing as missing), otherwise its size, modification time and mode
// plus the identity of the file (device and inode on Unix, volume and file index
// on Windows), which a rename over it changes. Only explicit scalar fields: never fi.Sys() formatted
// (a pointer's address differs on every Stat).
func fileSignature(path string) string {
	fi, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return "-"
		}
		var pe *fs.PathError
		if errors.As(err, &pe) {
			err = pe.Err
		}
		return "err:" + err.Error()
	}
	return fmt.Sprintf("%d/%d/%o/%s", fi.Size(), fi.ModTime().UnixNano(), uint32(fi.Mode()), fileIdentity(path, fi))
}

// testRecoverRotationEntry runs at the top of recoverRotation (tests only).
var testRecoverRotationEntry func()

// testBeforeOpenMasterGet runs in Open after the key epoch was read and before
// the provider is asked for the master secret (tests only).
var testBeforeOpenMasterGet func()

// testAfterRecoverWait runs in openKeychain after it waited out a rotation in
// flight, before it reads the epoch and the master again (tests only).
var testAfterRecoverWait func()

// completedMeanwhile is recoverRotation when there is no keychain.json.new (any
// more): either nothing was pending, or another process completed the recovery
// (committed the epoch, renamed the .new) after this open read the epoch and
// loaded keychain.json, so what it loaded is stale. If the key epoch moved, ask
// the retry loop to read epoch and master again; if keychain.json now loads
// under this open's master and epoch, use it. Otherwise orig stands (a
// "does not match this vault" for a vault that had been completed under it would
// be a lie, and a transient failure for concurrent opens).
func (v *Vault) completedMeanwhile(ctx context.Context, master []byte, orig error) (*keychain.Manager, []byte, error) {
	if e, eerr := v.store.KeyEpoch(ctx); eerr == nil && e > v.keyEpoch { // forward only, as above
		return nil, nil, fmt.Errorf("%w: another process completed the rotation", errInstallEpochMoved)
	}
	km := keychain.New(v.keychainPath)
	if dek, err := km.Load(master, v.vaultID, v.keyEpoch); err == nil {
		return km, dek, nil
	}
	_ = km.Close()
	return nil, nil, orig
}

// recoverRotation completes a rotation that was interrupted around the
// replacement of keychain.json by keychain.json.new:
//
//   - RotateDEK or RotateMaster committed the epoch bump but died before the
//     rename: the database epoch equals the .new file's -> rename it.
//   - RotateMaster died after the provider switched to the new master but
//     before the epoch commit: keychain.json no longer unwraps and .new is
//     at the next epoch under the current master -> commit the epoch, rename.
//
// Anything else returns the original error. A .new file is trusted only if
// it unwraps under the provider's current master for this vault id, which
// only the holder of that master can produce.
func (v *Vault) recoverRotation(ctx context.Context, master []byte, orig error, wait time.Duration) (*keychain.Manager, []byte, error) {
	newPath := v.keychainPath + ".new"
	if testRecoverRotationEntry != nil {
		testRecoverRotationEntry()
	}
	if _, err := os.Stat(newPath); err != nil {
		return v.completedMeanwhile(ctx, master, orig)
	}
	pending := keychain.New(newPath)
	defer func() { _ = pending.Close() }()
	epoch := v.keyEpoch
	bump := false
	dek, err := pending.Load(master, v.vaultID, epoch)
	if err != nil && errors.Is(orig, keychain.ErrUnwrapFailed) {
		dek, err = pending.Load(master, v.vaultID, epoch+1)
		bump = true
	}
	if err != nil {
		if _, serr := os.Stat(newPath); serr != nil { // renamed away while we were reading it
			return v.completedMeanwhile(ctx, master, orig)
		}
		return nil, nil, orig
	}
	// The .new key must actually decrypt the stored rows: a stale .new from
	// a RotateDEK that never committed holds a DEK that encrypts nothing.
	ok, verr := v.dekDecryptsRows(ctx, dek)
	memwipe.Wipe(dek)
	if verr != nil {
		return nil, nil, verr
	}
	if !ok {
		return nil, nil, orig
	}
	if bump {
		if err := v.casEpoch(ctx, epoch, epoch+1); err != nil {
			return nil, nil, err
		}
		epoch++
	}
	v.keyEpoch = epoch
	if testRecoverBeforeInstall != nil {
		testRecoverBeforeInstall()
	}
	km, dek, err := v.installPendingWait(master, epoch, wait)
	if err != nil {
		return nil, nil, fmt.Errorf("vault: complete interrupted rotation: %w", err)
	}
	return km, dek, nil
}

// dekDecryptsRows reports whether dek decrypts the newest ACTIVE row, or,
// with no ACTIVE row, any of the newest 50 rows. An empty vault matches.
func (v *Vault) dekDecryptsRows(ctx context.Context, dek []byte) (bool, error) {
	c, err := crypto.NewCipher(dek) // one key schedule for the whole check
	if err != nil {
		return false, err
	}
	rows, err := v.aux.QueryContext(ctx,
		"SELECT namespace, name, ciphertext, status FROM secrets WHERE dek_version = 1 "+
			"ORDER BY (status = 'ACTIVE') DESC, id DESC LIMIT 50")
	if err != nil {
		return false, fmt.Errorf("vault: read secrets: %w", err)
	}
	defer func() { _ = rows.Close() }()
	seen := false
	for rows.Next() {
		var ns, name, status string
		var ct []byte
		if err := rows.Scan(&ns, &name, &ct, &status); err != nil {
			return false, fmt.Errorf("vault: read secrets: %w", err)
		}
		seen = true
		pt, err := c.Open(ct, v.aad(ns, name))
		memwipe.Wipe(pt)
		if err == nil {
			return true, nil
		}
		if status == store.StatusActive {
			return false, nil // the current DEK always decrypts ACTIVE rows
		}
	}
	if err := rows.Err(); err != nil {
		return false, fmt.Errorf("vault: read secrets: %w", err)
	}
	return !seen, nil
}

// casEpoch moves key_epoch from old to new in one durable transaction; an
// epoch already at new (another process recovered first) is accepted.
func (v *Vault) casEpoch(ctx context.Context, old, new int64) error {
	// A rotation in flight in another process holds the database write lock
	// from its provider switch to its commit (well under a second): wait a
	// bounded time, then say so, instead of the 5 s of the busy timeout and a
	// bare "database is locked".
	ctx, cancel := context.WithTimeout(ctx, recoverLockWait)
	defer cancel()
	tx, err := v.aux.BeginTx(ctx, nil)
	if err != nil {
		return busyErr(fmt.Errorf("vault: recover epoch: %w", err))
	}
	defer func() { _ = tx.Rollback() }()
	cur, err := readEpoch(ctx, tx)
	if err != nil {
		return busyErr(err)
	}
	switch cur {
	case new:
		return nil
	case old:
		if _, err := tx.ExecContext(ctx, "UPDATE metadata SET value = ? WHERE key = 'key_epoch'",
			strconv.FormatInt(new, 10)); err != nil {
			return busyErr(fmt.Errorf("vault: recover epoch: %w", err))
		}
		return busyErr(tx.Commit())
	default:
		if cur > new {
			// Another open completed this recovery and a rotation has moved on since:
			// this open's epoch and master are stale, the retry loop reads them again.
			return fmt.Errorf("%w: key_epoch is %d during recovery (expected %d)", errInstallEpochMoved, cur, old)
		}
		return fmt.Errorf("vault: key_epoch is %d during recovery (expected %d)", cur, old)
	}
}

// recoverLockWait bounds how long Open's recovery waits for the database write
// lock of a rotation that is still running in another process.
var recoverLockWait = 2 * time.Second

// busyErr turns a "database is locked" failure into ErrRotationInProgress: the
// lock a recovery waits on is held by a rotation (it is the only long writer
// of the key epoch), so say that and that a retry is the answer.
func busyErr(err error) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	if strings.Contains(msg, "SQLITE_BUSY") || strings.Contains(msg, "database is locked") ||
		errors.Is(err, context.DeadlineExceeded) {
		return newErr([]error{ErrRotationInProgress, ErrInconsistent}, err,
			"vault: another process is rotating keys right now; retry in a moment (%v)", err)
	}
	return err
}

// Close wipes the key material and closes the database.
func (v *Vault) Close() error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.closed {
		return nil
	}
	v.closed = true
	v.dekCipher = nil // drop the key schedule; km.Close wipes the one DEK copy
	if v.km != nil {
		_ = v.km.Close()
	}
	_ = v.aux.Close()
	return v.store.Close()
}

// usable reports ErrClosed / ErrInconsistent; the caller holds mu.
func (v *Vault) usable() error {
	if v.closed {
		return ErrClosed
	}
	if v.broken != nil {
		return newErr([]error{ErrInconsistent}, v.broken, "%s: %v", ErrInconsistent.Error(), v.broken)
	}
	return nil
}

// rlock takes the shared lock and checks the vault is usable. A handle marked
// stale first reloads its keys (RGT-562).
func (v *Vault) rlock() error {
	v.mu.RLock()
	if v.stale.Load() {
		v.mu.RUnlock()
		if err := v.reloadKeys(context.Background()); err != nil {
			return err
		}
		v.mu.RLock()
	}
	if err := v.usable(); err != nil {
		v.mu.RUnlock()
		return err
	}
	return nil
}

// reloadKeys re-reads the key epoch and keychain.json after another process
// rotated keys, by the same path Open takes (including the completion of a
// rotation that was committed but not yet installed), and swaps the new DEK in.
// If the keys cannot be reloaded the handle stays stale (the next call tries
// again) and the call fails with ErrStaleHandle.
func (v *Vault) reloadKeys(ctx context.Context) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if !v.stale.Load() {
		return nil // another goroutine reloaded first
	}
	if v.closed {
		return ErrClosed
	}
	if v.broken != nil {
		return v.usable()
	}
	reloadFailed := func(err error) error {
		return newErr([]error{ErrStaleHandle, ErrInconsistent}, err,
			"vault: this handle is stale (another process rotated keys) and its keys could not be reloaded: %v. Retry, or re-open the vault", err)
	}
	oldEpoch := v.keyEpoch
	var (
		km     *keychain.Manager
		dek    []byte
		master []byte
	)
	defer func() { memwipe.Wipe(master) }()
	// The epoch and keychain.json are two reads: a rotation committing between
	// them makes the second look like a rollback. Read again while the epoch
	// keeps moving.
	for attempt := 0; ; attempt++ {
		dbEpoch, err := readEpoch(ctx, v.aux)
		if err != nil {
			v.keyEpoch = oldEpoch
			return reloadFailed(err)
		}
		v.keyEpoch = dbEpoch
		if v.testBetweenEpochAndLoad != nil {
			v.testBetweenEpochAndLoad()
		}
		memwipe.Wipe(master)
		if master, err = v.provider.GetMasterSecret(); err != nil {
			v.keyEpoch = oldEpoch
			return reloadFailed(err)
		}
		km, dek, master, err = v.openKeychain(ctx, master, reloadRecoverBudget)
		if err == nil {
			break
		}
		if again, rerr := readEpoch(ctx, v.aux); attempt < 5 && rerr == nil && again != dbEpoch {
			continue // a rotation committed while we were reading
		}
		v.keyEpoch = oldEpoch
		if errors.Is(err, keychain.ErrRollback) {
			err = errors.New("keychain.json and the database disagree on the key epoch; another process may be mid-rotation")
		}
		return reloadFailed(err)
	}
	if r, ok := v.provider.(MasterRecovery); ok {
		if err := r.ConfirmMasterSecret(v.vaultID, master); err != nil {
			_ = km.Close()
			memwipe.Wipe(dek)
			v.keyEpoch = oldEpoch
			return reloadFailed(err)
		}
	}
	// Another process rotated the DEK: replace the cached cipher with one for
	// the new DEK and wipe the old key (km.Close wipes the old Manager's copy).
	c, err := newDEKCipher(dek) // wipes dek
	if err != nil {
		_ = km.Close()
		v.keyEpoch = oldEpoch
		return reloadFailed(err)
	}
	if v.km != nil {
		_ = v.km.Close()
	}
	v.km, v.dekCipher = km, c
	v.stale.Store(false)
	return nil
}

// epochMoved reports whether the database's key epoch is no longer the one
// this handle loaded its keys at; the caller holds v.mu.
func (v *Vault) epochMoved(ctx context.Context) bool {
	got, err := readEpoch(ctx, v.aux)
	return err == nil && got != v.keyEpoch
}

// withR runs fn holding the shared lock on a usable vault.
func (v *Vault) withR(fn func() error) error {
	if err := v.rlock(); err != nil {
		return err
	}
	defer v.mu.RUnlock()
	return fn()
}

// VaultID returns the vault's UUID.
func (v *Vault) VaultID() string { return v.vaultID }

// KeyEpoch returns the current master-key epoch.
func (v *Vault) KeyEpoch() int64 {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.keyEpoch
}

// PolicyHash returns the policy hash recorded in audit rows ("" for an
// empty policy).
func (v *Vault) PolicyHash() string { return v.policyHash }

// Policy returns the ABAC engine.
func (v *Vault) Policy() *policy.Engine { return v.engine }

// HookID returns the configured hook's id.
func (v *Vault) HookID() string { return v.hook.ID() }

// RateLimiter returns the per-agent lease limiter.
func (v *Vault) RateLimiter() *RateLimiter { return v.rateLimiter }

// AuthFailureLimiter returns the failed-credential limiter (RGT-277).
func (v *Vault) AuthFailureLimiter() *RateLimiter { return v.authFailureLimiter }

// Store returns the underlying store, for read-only status queries (CLI
// status). Writing through it bypasses policy, hooks and audit semantics.
func (v *Vault) Store() *store.Store { return v.store }

// KeychainPath returns the keychain.json path.
func (v *Vault) KeychainPath() string { return v.keychainPath }

func (v *Vault) aad(namespace, name string) []byte {
	return []byte(v.vaultID + ":" + namespace + ":" + name)
}

// logAudit appends one audit row (VaultManager._log_audit). Audit rows are
// written even if ctx was cancelled mid-operation.
func (v *Vault) logAudit(ctx context.Context, action string, secretName sql.NullString, details string) error {
	return v.store.LogAudit(context.WithoutCancel(ctx), store.AuditEvent{
		Action:     action,
		SecretName: secretName,
		Details:    details,
		PolicyHash: v.policyHash,
	})
}

// Audit appends an audit row on behalf of a caller (VaultManager.audit).
func (v *Vault) Audit(ctx context.Context, event string, secretName sql.NullString, details string, agentID sql.NullString) error {
	if err := v.rlock(); err != nil {
		return err
	}
	defer v.mu.RUnlock()
	return v.store.LogAudit(context.WithoutCancel(ctx), store.AuditEvent{
		Action:     event,
		SecretName: secretName,
		Details:    details,
		PolicyHash: v.policyHash,
		AgentID:    agentID,
	})
}

func isPySpace(r rune) bool {
	switch r {
	case ' ', '\t', '\n', '\v', '\f', '\r', 0x1c, 0x1d, 0x1e, 0x1f, 0x85, 0xa0, 0x1680,
		0x2028, 0x2029, 0x202f, 0x205f, 0x3000:
		return true
	}
	return r >= 0x2000 && r <= 0x200a
}

// Parameter kinds for validateParam.
const (
	paramName      = "name"
	paramNamespace = "namespace"
	paramAgent     = "agent"
	paramNote      = "note"
	paramPurpose   = "purpose"
)

// validateParam is VaultManager._validate_string_param: blank check, length
// in characters, then the input_validation allowlist for the parameter.
func validateParam(param, value string, maxLen int, allowEmpty bool) error {
	if !utf8.ValidString(value) {
		return validationErr("'%s' must be valid UTF-8.", param)
	}
	if !allowEmpty && strings.TrimFunc(value, isPySpace) == "" {
		return validationErr("'%s' cannot be empty or just whitespace.", param)
	}
	if utf8.RuneCountInString(value) > maxLen {
		return validationErr("'%s' exceeds the maximum allowed length of %d characters.", param, maxLen)
	}
	var err error
	switch param {
	case paramName:
		_, err = validation.ValidateName(value)
	case paramNamespace:
		_, err = validation.ValidateNamespace(value)
	case paramAgent:
		_, err = validation.ValidateAgent(value)
	case paramNote, paramPurpose:
		// Python validates but stores/evaluates the ORIGINAL text.
		_, err = validation.ValidateFreeText(value, maxLen)
	}
	return err
}

type param struct {
	kind, value string
	max         int
	allowEmpty  bool
	optional    bool // validate only when non-empty
}

func validateParams(ps ...param) error {
	for _, p := range ps {
		if p.optional && p.value == "" {
			continue
		}
		if err := validateParam(p.kind, p.value, p.max, p.allowEmpty); err != nil {
			return err
		}
	}
	return nil
}

func pName(v string) param { return param{kind: paramName, value: v, max: validation.MaxNameLen} }
func pNamespace(v string) param {
	return param{kind: paramNamespace, value: v, max: validation.MaxNamespaceLen}
}
func pAgent(v string) param { return param{kind: paramAgent, value: v, max: validation.MaxAgentLen} }
func pPurpose(v string, optional bool) param {
	return param{kind: paramPurpose, value: v, max: MaxPurposeChars, optional: optional}
}

// SetRecoverBudgets changes how long Open and a key reload wait for a rotation
// that is still running in another process, and returns a function that puts
// the old values back. For tests of other packages.
func SetRecoverBudgets(open, reload time.Duration) (restore func()) {
	o, r := openRecoverBudget, reloadRecoverBudget
	openRecoverBudget, reloadRecoverBudget = open, reload
	return func() { openRecoverBudget, reloadRecoverBudget = o, r }
}
