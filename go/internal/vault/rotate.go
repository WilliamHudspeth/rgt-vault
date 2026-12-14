package vault

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	// The pure-Go SQLite driver the store already uses (registered as
	// "sqlite"); imported here for the vault's own rotation connection.
	_ "modernc.org/sqlite"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/crypto"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/keychain"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/memwipe"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/store"
)

// auxConnParams are the store's connection parameters (the PRAGMAs of
// Python's _get_conn plus BEGIN IMMEDIATE), except synchronous=FULL: a
// rotation commit must be durable before keychain.json is replaced.
const auxConnParams = "_pragma=busy_timeout(5000)" +
	"&_pragma=foreign_keys(ON)" +
	"&_pragma=journal_mode(WAL)" +
	"&_pragma=synchronous(FULL)" +
	"&_txlock=immediate"

// rewritePage bounds the rows held in memory during RotateDEK.
const rewritePage = 256

func openAux(path string) (*sql.DB, error) {
	db, err := sql.Open("sqlite", path+"?"+auxConnParams)
	if err != nil {
		return nil, fmt.Errorf("vault: open database: %w", err)
	}
	db.SetMaxOpenConns(2)
	return db, nil
}

// syncDir makes a rename in dir durable (best effort; not supported on
// every platform).
func syncDir(dir string) {
	if f, err := os.Open(dir); err == nil {
		_ = f.Sync()
		_ = f.Close()
	}
}

// installPending renames keychain.json.new over keychain.json and loads it.
// A missing .new whose target already holds the new epoch (another process
// completed the rename on Open) counts as success.
//
// The rename happens under the database write lock (BEGIN IMMEDIATE), with the
// database epoch re-read and required to equal epoch, and only if the .new's
// own key_epoch is epoch (RGT-562). Every rotation stages its .new only inside
// its own write transaction, so with the lock held none is in flight: a late
// installer (a rotation paused between its commit and its rename, or an open
// completing one) can no longer rename the UNCOMMITTED .new of a newer
// rotation over keychain.json, which would leave keychain.json at an epoch the
// database never reached and the real wrap destroyed.
func (v *Vault) installPending(master []byte, epoch int64) (*keychain.Manager, []byte, error) {
	return v.installPendingWait(master, epoch, installLockBudget)
}

// errInstallEpochMoved: the database is already past the epoch being installed,
// because another process completed this rotation and rotated again. Nothing is
// wrong with the rotation; this handle's keys are merely stale.
var errInstallEpochMoved = errors.New("the key epoch moved on")

// isBusy reports a SQLite "database is locked" failure.
func isBusy(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "SQLITE_BUSY") || strings.Contains(msg, "database is locked")
}

// installPendingWait is installPending that waits at most wait for the lock.
func (v *Vault) installPendingWait(master []byte, epoch int64, wait time.Duration) (*keychain.Manager, []byte, error) {
	newPath := v.keychainPath + ".new"
	ctx := context.Background()
	// Each attempt waits at most the 5 s busy timeout; a rotation that already
	// committed keeps trying (on a BUSY lock only, with a short pause) for wait
	// before it gives up (and Open completes it later): the lock is held by
	// another rotation's transaction, which ends. Any other error is final.
	var tx *sql.Tx
	var err error
	for deadline, pause := time.Now().Add(wait), 20*time.Millisecond; ; {
		if tx, err = v.aux.BeginTx(ctx, nil); err == nil {
			break
		}
		if !isBusy(err) || time.Now().After(deadline) {
			return nil, nil, busyErr(fmt.Errorf("install new keychain: take the database write lock: %w", err))
		}
		time.Sleep(pause)
		if pause < 250*time.Millisecond {
			pause *= 2
		}
	}
	defer func() { _ = tx.Rollback() }()
	cur, err := readEpoch(ctx, tx)
	if err != nil {
		return nil, nil, err
	}
	if cur > epoch {
		return nil, nil, fmt.Errorf("install new keychain: the database is at key epoch %d, past %d: %w", cur, epoch, errInstallEpochMoved)
	}
	if cur != epoch {
		return nil, nil, fmt.Errorf("install new keychain: the database is at key epoch %d, not %d: another rotation committed; re-open the vault", cur, epoch)
	}
	if pe, ok := pendingEpoch(newPath); ok && pe == epoch && v.pendingUnwraps(newPath, master, epoch) {
		if err := os.Rename(newPath, v.keychainPath); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, nil, fmt.Errorf("install new keychain: %w", err)
		}
		syncDir(filepath.Dir(v.keychainPath))
		if v.testAfterRename != nil {
			v.testAfterRename()
		}
	}
	_ = tx.Rollback() // nothing was written to the database; release the lock
	km := keychain.New(v.keychainPath)
	dek, err := km.Load(master, v.vaultID, epoch)
	if err != nil {
		return nil, nil, fmt.Errorf("reload new keychain: %w", err)
	}
	return km, dek, nil
}

// installLockBudget is how long installPending keeps trying to take the
// database write lock (a seam for tests).
var installLockBudget = 30 * time.Second

// pendingUnwraps reports whether the .new at path unwraps under master for this
// vault at epoch: only such a file is renamed over keychain.json, so a .new that
// carries the right epoch but belongs to another key or vault never replaces it.
func (v *Vault) pendingUnwraps(path string, master []byte, epoch int64) bool {
	m := keychain.New(path)
	defer func() { _ = m.Close() }()
	dek, err := m.Load(master, v.vaultID, epoch)
	memwipe.Wipe(dek)
	return err == nil
}

// pendingEpoch reads the key_epoch recorded in a keychain file without
// unwrapping it.
func pendingEpoch(path string) (int64, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	var f struct {
		KeyEpoch *int64 `json:"key_epoch"`
	}
	if json.Unmarshal(b, &f) != nil || f.KeyEpoch == nil {
		return 0, false
	}
	return *f.KeyEpoch, true
}

// failAfterCommit marks the vault unusable after a rotation committed to the
// database but could not install the new key in memory; the caller holds
// v.mu exclusively. Open completes the rotation from keychain.json.new.
func (v *Vault) failAfterCommit(err error) error {
	v.dekCipher = nil
	if v.km != nil {
		_ = v.km.Close() // wipes the DEK
	}
	v.broken = err
	return newErr([]error{ErrInconsistent}, err, "%s: %v", ErrInconsistent.Error(), err)
}

// RotateMaster rotates the master secret and re-wraps the SAME DEK under it
// with a new epoch; no secret is re-encrypted (python rotate_master_key).
//
// Only providers implementing Rotator support it. The capability is checked
// BEFORE anything changes (Python P1-4): platform providers (DPAPI, TPM,
// macOS Keychain) must be re-sealed out-of-band, then use RotateDEK.
//
// The new wrap is staged in keychain.json.new (created exclusively, inside the
// transaction, after the epoch was compared with this handle's: a stale handle
// is refused and never touches a .new it did not create, RGT-562) and the epoch
// bump committed before it replaces keychain.json, so a crash at any point
// leaves a state Open can complete. (As in Python, the provider switches to the
// new master secret before the commit; if the commit then fails,
// keychain.json.new holds the only wrap under the new master and Open uses it.)
func (v *Vault) RotateMaster(ctx context.Context) error {
	if err := v.withR(func() error { return nil }); err != nil {
		return err
	}
	rot, ok := v.provider.(Rotator)
	if !ok {
		return newErr([]error{ErrRotateNotSupported}, nil,
			"%T does not support automated master-key rotation. Re-seal the master secret out-of-band "+
				"(DPAPI/TPM/Keychain) and use RotateDEK instead.", v.provider)
	}
	v.rotMu.Lock()
	defer v.rotMu.Unlock()
	if err := v.hookConsult(ctx, OpRotate, SystemAgent, "_admin", "rotate_master_key", nil); err != nil {
		return err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if err := v.usable(); err != nil {
		return err
	}

	if l, ok := v.provider.(RotationLocker); ok { // before the transaction (RGT-522 review MED-B)
		unlock, err := l.LockForRotation()
		if err != nil {
			return err
		}
		defer unlock()
	}
	oldMaster, err := v.provider.GetMasterSecret()
	if err != nil {
		return err
	}
	defer memwipe.Wipe(oldMaster)
	if v.testBeforeRotationTx != nil {
		v.testBeforeRotationTx()
	}

	// RGT-562: everything that touches keychain.json.new happens inside the
	// transaction, so the key lock (taken above) and the database write lock
	// are both held and the database epoch has already been compared with this
	// handle's. A .new this call did not create is never overwritten or
	// deleted: a stale handle meets a mismatch before reaching this function,
	// and a leftover of a rotation that did not commit is replaced only after
	// keychain.json is proven to still hold the committed state.
	newPath := v.keychainPath + ".new"
	created := false     // this call created newPath
	switched := false    // the provider now holds the new master
	rewrapped := false   // newPath holds the DEK wrapped under the new master
	commitTried := false // CommitMasterSecret was called: the provider may hold the new master
	tp, twoPhase := rot.(TwoPhaseRotator)
	// The provider is rotated inside the transaction, after the epoch
	// checks, so a failure before that point changes nothing.
	var newMaster []byte
	defer func() { memwipe.Wipe(newMaster) }()
	newEpoch, err := v.inRotationTx(ctx, func(_ *sql.Tx, newEpoch int64) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		// keychain.json must still unwrap under the current master at this
		// handle's epoch, or something else is going on.
		cur := keychain.New(v.keychainPath)
		defer func() { _ = cur.Close() }()
		staged, err := cur.Load(oldMaster, v.vaultID, v.keyEpoch)
		memwipe.Wipe(staged)
		if err != nil {
			return v.explainStagingFailure(newPath, err)
		}
		// oldMaster was read BEFORE this transaction took the write lock. A rotation in
		// another process may have switched the provider since and then died before
		// its commit (its transaction rolled back, keychain.json still wraps under
		// the old master and its .new is the only wrap under the new one). Discarding
		// that .new below would then destroy the only way back in. Read the master
		// again, now that no other rotation can be in flight, and go on only if the
		// provider still holds the one this rotation unwrapped keychain.json with.
		if again, err := v.provider.GetMasterSecret(); err != nil {
			return err
		} else {
			same := bytes.Equal(again, oldMaster)
			memwipe.Wipe(again)
			if !same {
				return v.staleHandleErr(errors.New("the provider's master secret changed after this rotation read it"))
			}
		}
		if err := v.discardLeftoverNew(newPath); err != nil {
			return err
		}
		if twoPhase {
			// Wrap first, switch second: from the moment the provider holds
			// the new master, a .new that unwraps under it is on disk.
			if newMaster, err = tp.NewMasterSecret(); err != nil {
				newMaster = nil
				return err
			}
			if err := cur.RewrapNew(newPath, newMaster, v.vaultID, newEpoch, v.kdfParams); err != nil {
				return err
			}
			created, rewrapped = true, true
			syncDir(filepath.Dir(newPath))
			if v.testAfterNewWritten != nil {
				if err := v.testAfterNewWritten(); err != nil {
					return err
				}
			}
			commitTried = true
			if err := tp.CommitMasterSecret(newMaster); err != nil {
				// The provider is meant to be unchanged, but a backend that
				// applied the write and then failed (or failed to undo it)
				// may hold the new master: keep the .new, it is then the only
				// wrap under it. A leftover is harmless (the next rotation
				// discards it once keychain.json is proven).
				return err
			}
			switched = true
		} else {
			// A provider that cannot split the switch: wrap after it. A kill
			// between the two leaves the vault under the previous master.
			if newMaster, err = rot.RotateMasterSecret(); err != nil {
				newMaster = nil
				return err
			}
			switched = true
			if err := cur.RewrapNew(newPath, newMaster, v.vaultID, newEpoch, v.kdfParams); err != nil {
				return err
			}
			created, rewrapped = true, true
			commitTried = true // nothing to remove once the provider was asked to switch
			syncDir(filepath.Dir(newPath))
		}
		if v.testMasterPreCommit != nil {
			return v.testMasterPreCommit()
		}
		return nil
	}, func() {
		// Runs with the database write lock still held: no other rotation can
		// have staged a .new meanwhile. Removed later, after the lock is
		// released, this would delete the .new of whoever took it (RGT-562).
		if created && !commitTried {
			if v.testBeforeOwnNewRemove != nil {
				v.testBeforeOwnNewRemove()
			}
			_ = os.Remove(newPath)
		}
	})
	if err != nil {
		switch {
		case !switched:
			if errors.Is(err, ErrStaleHandle) {
				v.stale.Store(true) // the next call reloads the keys
			}
			return err
		case rewrapped:
			// The only wrap under the new master is in .new: keep it, and
			// stop using this handle so nothing overwrites it.
			return v.failAfterCommit(fmt.Errorf("master secret rotated in the provider but the key epoch was not "+
				"committed; %s holds the DEK wrapped under the new master, re-open the vault to complete: %w", filepath.Base(newPath), err))
		default:
			return v.failAfterCommit(fmt.Errorf("master secret rotated in the provider but the DEK could not be "+
				"re-wrapped; restore the previous master secret in the provider%s: %w", recoveryHint(v.provider), err))
		}
	}
	if v.testBeforeSwap != nil {
		if err := v.testBeforeSwap(); err != nil {
			return v.failAfterCommit(err)
		}
	}
	km, dek, err := v.installPending(newMaster, newEpoch)
	if errors.Is(err, errInstallEpochMoved) {
		// Another process completed this rotation and rotated again: nothing is
		// wrong, this handle's keys are just stale. Reload them on the next call.
		v.stale.Store(true)
		return v.logAudit(ctx, "ROTATE", store.Name("MASTER_KEY"), "Master key rotated successfully")
	}
	if err != nil {
		return v.failAfterCommit(err)
	}
	memwipe.Wipe(dek) // same DEK as the cached cipher's: nothing to rebuild
	_ = v.km.Close()
	v.km, v.keyEpoch = km, newEpoch
	if r, ok := v.provider.(MasterRecovery); ok { // the new keychain is installed: drop the previous secret
		_ = r.ConfirmMasterSecret(v.vaultID, newMaster) // best effort: the next Open confirms again
	}
	return v.logAudit(ctx, "ROTATE", store.Name("MASTER_KEY"), "Master key rotated successfully")
}

// RotateDEK generates a new DEK and re-encrypts every secret version under
// it (python rotate_dek, with RGT-499 fixed: Python rewrites only ACTIVE
// rows, so older versions stop decrypting; Go rewrites all of them).
//
// Atomicity: the epoch bump, the DEK usage reset and every row rewrite are
// ONE BEGIN IMMEDIATE transaction (synchronous=FULL); the new key is written
// to keychain.json.new inside it. A failure before the commit removes the
// .new file while still holding the write lock and rolls everything back, so
// the old keychain and rows stay in effect. After the commit the .new file
// replaces keychain.json; if the process dies in between, Open completes it.
//
// Rows that do not decrypt under the current DEK and are not ACTIVE (for
// example versions an earlier Python rotate_dek orphaned) are left as they
// are; an ACTIVE row that does not decrypt aborts the rotation.
//
// A vault must be opened by one process at a time while it rotates: another
// process holding the old DEK in memory would keep writing under it.
func (v *Vault) RotateDEK(ctx context.Context) error {
	if err := v.withR(func() error { return nil }); err != nil {
		return err
	}
	v.rotMu.Lock()
	defer v.rotMu.Unlock()
	return v.rotateDEK(ctx, false)
}

// autoRotateDEK rotates when the usage counters are (still) over a threshold.
// Re-checking under the rotation lock means concurrent writers that all
// crossed the threshold trigger one rotation, not many.
func (v *Vault) autoRotateDEK(ctx context.Context) error {
	// A rotation already in progress resets the counters; do not wait for
	// it (a rotate hook that writes a secret would otherwise deadlock).
	if !v.rotMu.TryLock() {
		return nil
	}
	defer v.rotMu.Unlock()
	return v.rotateDEK(ctx, true)
}

func (v *Vault) overThreshold(ctx context.Context) (bool, error) {
	count, nbytes, err := v.store.DEKUsage(ctx)
	if err != nil {
		return false, err
	}
	return count >= v.dekMaxEncryptions || nbytes >= v.dekMaxBytes, nil
}

// rotateDEK runs with v.rotMu held and v.mu not held.
func (v *Vault) rotateDEK(ctx context.Context, onlyIfOver bool) error {
	if onlyIfOver {
		var over bool
		if err := v.withR(func() (err error) { over, err = v.overThreshold(ctx); return err }); err != nil || !over {
			return err
		}
	}
	if err := v.hookConsult(ctx, OpRotate, SystemAgent, "_admin", "rotate_dek", nil); err != nil {
		return err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if err := v.usable(); err != nil {
		return err
	}
	// The master is read INSIDE the transaction (below), with the database
	// write lock held: a master rotation switches the provider only inside its
	// own write transaction, so none can be mid-switch then. Read before the
	// lock, a master that a rotation switched in between would be stale, and
	// the leftover .new of that rotation (the only wrap under the new master)
	// would be discarded and the vault re-keyed under the old master (RGT-562).
	var master []byte
	defer func() { memwipe.Wipe(master) }()
	if v.testBeforeDEKTx != nil {
		v.testBeforeDEKTx()
	}

	newPath := v.keychainPath + ".new"
	pending := keychain.New(newPath)
	defer func() { _ = pending.Close() }()
	var newDEK []byte
	defer func() { memwipe.Wipe(newDEK) }()
	created := false // this call created newPath (RGT-562: only then may it remove it)

	newEpoch, err := v.inRotationTx(ctx, func(tx *sql.Tx, newEpoch int64) error {
		// The database write lock is held and the epoch equals this
		// handle's: a pending .new of a committed rotation cannot be here
		// (that would have been a stale handle); a leftover of a rotation
		// that never committed is replaced, anything else is refused.
		var merr error
		if master, merr = v.provider.GetMasterSecret(); merr != nil {
			return merr
		}
		if err := v.requireKeychainOpens(newPath, master); err != nil {
			return err
		}
		if err := v.discardLeftoverNew(newPath); err != nil {
			return err
		}
		var err error
		// Create is exclusive: it never replaces a .new it did not make.
		if newDEK, err = pending.Create(master, v.vaultID, newEpoch, v.kdfParams); err != nil {
			return err
		}
		created = true
		syncDir(filepath.Dir(newPath))
		if err := v.rewriteAll(ctx, tx, newDEK); err != nil {
			return err
		}
		// RGT-219: the new DEK starts its own encryption/byte budget at
		// zero (the statements of store.ResetDEKUsage, in this transaction).
		for _, k := range []string{"dek_encrypt_count", "dek_encrypt_bytes"} {
			if _, err := tx.ExecContext(ctx, "INSERT INTO metadata (key, value) VALUES (?, '0') "+
				"ON CONFLICT(key) DO UPDATE SET value = excluded.value", k); err != nil {
				return fmt.Errorf("vault: rotation: reset DEK usage: %w", err)
			}
		}
		return nil
	}, func() {
		if created {
			_ = os.Remove(newPath)
		}
	})
	if err != nil {
		var cu *commitUnknownError
		if errors.As(err, &cu) {
			return v.failAfterCommit(err) // keep .new; Open decides from the epochs
		}
		if errors.Is(err, ErrStaleHandle) {
			v.stale.Store(true) // its DEK may be retired: the next call reloads the keys
		}
		return err
	}
	if v.testAfterCommit != nil {
		v.testAfterCommit()
	}
	if v.testBeforeSwap != nil {
		if err := v.testBeforeSwap(); err != nil {
			return v.failAfterCommit(err)
		}
	}
	km, dek, err := v.installPending(master, newEpoch)
	if errors.Is(err, errInstallEpochMoved) {
		v.stale.Store(true) // see RotateMaster
		return v.logAudit(ctx, "ROTATE", store.Name("DEK"), "Data Encryption Key rotated successfully")
	}
	if err != nil {
		return v.failAfterCommit(err)
	}
	// Replace the cached cipher with one for the new DEK and wipe the old key:
	// km.Close wipes the old Manager's copy, newDEKCipher the freshly loaded one.
	c, err := newDEKCipher(dek) // wipes dek
	if err != nil {
		_ = km.Close()
		return v.failAfterCommit(err)
	}
	_ = v.km.Close()
	v.km, v.dekCipher, v.keyEpoch = km, c, newEpoch
	return v.logAudit(ctx, "ROTATE", store.Name("DEK"), "Data Encryption Key rotated successfully")
}

// staleHandleError is the refusal of a rotation by a handle whose key epoch
// is not the database's: another process rotated since this handle was opened.
// That is not a rollback attack (a rollback is keychain.json older than the
// database, reported by Open as such); it is this handle that is out of date,
// and it must not touch anything. If keychain.json.new exists it holds a
// rotation that was committed but not yet installed, which a re-open
// completes.
func (v *Vault) staleHandleError(dbEpoch int64) error {
	newName := filepath.Base(v.keychainPath) + ".new"
	if _, err := os.Lstat(v.keychainPath + ".new"); err == nil {
		return newErr([]error{ErrRotationPending, ErrStaleHandle, ErrInconsistent}, nil,
			"vault: another rotation is pending: the database is at key epoch %d but this handle was opened at epoch %d, "+
				"and %s holds the committed rotation. Nothing was changed: re-open the vault to complete it",
			dbEpoch, v.keyEpoch, newName)
	}
	return newErr([]error{ErrStaleHandle, ErrInconsistent}, nil,
		"vault: this handle is stale: another process rotated keys (the database is at key epoch %d, this handle was "+
			"opened at epoch %d). Nothing was changed: re-open the vault", dbEpoch, v.keyEpoch)
}

// staleHandleErr is the error of a call that met keys another process retired:
// the handle reloads its keys on the next call.
func (v *Vault) staleHandleErr(cause error) error {
	return newErr([]error{ErrStaleHandle, ErrInconsistent}, cause,
		"vault: this handle's keys are stale: another process rotated them since it loaded them. Nothing was "+
			"written; retry (the keys are reloaded on the next call)")
}

// explainStagingFailure turns the failure to load keychain.json under the
// current master (inside a rotation, with the epoch already matching) into an
// accurate error. When keychain.json.new exists the cause is most likely a
// rotation that switched the master but did not commit, whose only copy is
// that .new: say so and say how to complete it. A failure that is not an
// unwrap failure (a real rollback, a damaged file) keeps its own message.
// Either way nothing is changed and the .new is untouched.
func (v *Vault) explainStagingFailure(newPath string, err error) error {
	if !errors.Is(err, keychain.ErrUnwrapFailed) {
		return err // including a real rollback: keep its message
	}
	if _, serr := os.Lstat(newPath); serr == nil {
		return newErr([]error{ErrRotationPending, ErrInconsistent}, err,
			"vault: another rotation is pending: keychain.json does not open with the current master secret and %s "+
				"exists. Nothing was changed: re-open the vault to complete it (%v)", filepath.Base(newPath), err)
	}
	return fmt.Errorf("vault: keychain.json does not open with the current master secret (another process may be "+
		"rotating the master key, or a rotation was interrupted). Nothing was changed: re-open the vault, which says "+
		"whether the previous master secret opens it: %w", err)
}

// requireKeychainOpens loads keychain.json under master at this handle's epoch
// (inside a rotation, with the key lock and the database write lock held) and
// explains a failure. RotateMaster and RotateDEK both prove it before they
// stage anything: a RotateDEK that skipped it would re-key a vault whose
// provider has already switched to a new master (RGT-562).
func (v *Vault) requireKeychainOpens(newPath string, master []byte) error {
	cur := keychain.New(v.keychainPath)
	defer func() { _ = cur.Close() }()
	dek, err := cur.Load(master, v.vaultID, v.keyEpoch)
	memwipe.Wipe(dek)
	if err != nil {
		return v.explainStagingFailure(newPath, err)
	}
	return nil
}

// discardLeftoverNew removes a keychain.json.new that stands where a rotation
// is about to stage its own. It runs with the key lock (when the provider has
// one), the database write lock and v.mu held, with the database epoch equal
// to this handle's, and AFTER keychain.json was proven to still unwrap under
// the current master at this epoch (requireKeychainOpens, or the caller's own
// load). Then the .new cannot be the only copy of anything (the committed
// state is keychain.json itself; a rotation that switched the master would have
// made keychain.json fail to unwrap, a rotation that committed would have moved
// the epoch), so it is a leftover of a rotation killed before its commit, and
// removing it lets the rotation stage its own, exclusively.
func (v *Vault) discardLeftoverNew(newPath string) error {
	if err := os.Remove(newPath); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("vault: remove the leftover %s of a rotation that never committed: %w", filepath.Base(newPath), err)
	}
	if v.testAfterDiscard != nil {
		v.testAfterDiscard()
	}
	return nil
}

// readEpoch reads metadata.key_epoch.
func readEpoch(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}) (int64, error) {
	var cur string
	if err := q.QueryRowContext(ctx, "SELECT value FROM metadata WHERE key = 'key_epoch'").Scan(&cur); err != nil {
		return 0, fmt.Errorf("vault: read key_epoch: %w", err)
	}
	epoch, err := strconv.ParseInt(strings.TrimSpace(cur), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("vault: invalid key_epoch %q: %w", cur, err)
	}
	return epoch, nil
}

// inRotationTx starts a BEGIN IMMEDIATE transaction on the vault's own
// connection, bumps key_epoch exactly as store.IncrementKeyEpoch does, runs
// fn with the new epoch and commits. On failure onAbort (if any) runs while
// the write lock is still held, then the transaction rolls back. The caller
// holds v.mu exclusively, so no store write of this vault runs concurrently.
//
// Cancellation of ctx is honoured only before the commit: once the commit
// has been issued, its outcome is read back from the database rather than
// guessed, so a committed rotation is never undone by a late cancellation.
func (v *Vault) inRotationTx(ctx context.Context, fn func(tx *sql.Tx, newEpoch int64) error, onAbort func()) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	bg := context.WithoutCancel(ctx)
	tx, err := v.aux.BeginTx(bg, nil)
	if err != nil {
		return 0, fmt.Errorf("vault: rotation: begin: %w", err)
	}
	abort := func(err error) (int64, error) {
		if onAbort != nil {
			onAbort()
		}
		_ = tx.Rollback()
		return 0, err
	}
	if _, err := tx.ExecContext(bg, "INSERT OR IGNORE INTO metadata (key, value) VALUES ('key_epoch', '1')"); err != nil {
		return abort(fmt.Errorf("vault: rotation: %w", err))
	}
	epoch, err := readEpoch(bg, tx)
	if err != nil {
		return abort(err)
	}
	if epoch != v.keyEpoch {
		return abort(v.staleHandleError(epoch))
	}
	newEpoch := epoch + 1
	if _, err := tx.ExecContext(bg, "UPDATE metadata SET value = ? WHERE key = 'key_epoch'",
		strconv.FormatInt(newEpoch, 10)); err != nil {
		return abort(fmt.Errorf("vault: rotation: %w", err))
	}
	// fn checks ctx itself: past this point a commit is not cancelled.
	if err := fn(tx, newEpoch); err != nil {
		return abort(err)
	}
	if cerr := tx.Commit(); cerr != nil {
		// Did it commit anyway? Ask the database (the transaction is over
		// either way, so this read cannot see uncommitted state).
		got, err := readEpoch(bg, v.aux)
		switch {
		case err == nil && got == newEpoch:
			return newEpoch, nil
		case err == nil && got == epoch:
			// Rolled back. Nothing is cleaned up here: the transaction's write
			// lock is gone, and an unchanged epoch does not mean the .new on
			// disk is still this call's (another rotation may have discarded it,
			// staged its own and switched the provider since). A leftover .new is
			// harmless: Open ignores one whose key decrypts nothing, and the next
			// rotation discards it once keychain.json is proven (RGT-562).
			return 0, fmt.Errorf("vault: rotation: commit: %w", cerr)
		default:
			return 0, &commitUnknownError{fmt.Errorf("vault: rotation: commit outcome unknown: %w", cerr)}
		}
	}
	return newEpoch, nil
}

// commitUnknownError: the rotation commit failed and its outcome could not
// be read back. keychain.json.new is kept; Open decides from the epochs.
type commitUnknownError struct{ err error }

func (e *commitUnknownError) Error() string { return e.err.Error() }
func (e *commitUnknownError) Unwrap() error { return e.err }

type rewriteRow struct {
	id         int64
	namespace  string
	name       string
	ciphertext []byte
	dekVersion int64
	status     string
}

// rewriteAll re-encrypts every secret row under newDEK inside tx, paging by
// id so memory stays bounded and no cursor is open across the UPDATEs.
func (v *Vault) rewriteAll(ctx context.Context, tx *sql.Tx, newDEK []byte) error {
	newCipher, err := crypto.NewCipher(newDEK) // one key schedule for the whole pass
	if err != nil {
		return err
	}
	bg := context.WithoutCancel(ctx)
	var last int64 = -1 << 63
	n := 0
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		rows, err := rewritePageRows(bg, tx, last)
		if err != nil {
			return err
		}
		if len(rows) == 0 {
			return nil
		}
		for _, r := range rows {
			if v.testRewriteRow != nil {
				if err := v.testRewriteRow(n); err != nil {
					return err
				}
			}
			n++
			ct, ok, err := v.reencrypt(r, newCipher)
			if err != nil {
				return err
			}
			if !ok {
				continue
			}
			sum := sha256.Sum256(ct)
			if _, err := tx.ExecContext(bg,
				"UPDATE secrets SET ciphertext = ?, checksum = ?, dek_version = ? WHERE id = ?",
				ct, hex.EncodeToString(sum[:]), 1, r.id); err != nil {
				return fmt.Errorf("vault: rotation: update row %d: %w", r.id, err)
			}
		}
		last = rows[len(rows)-1].id
	}
}

func rewritePageRows(ctx context.Context, tx *sql.Tx, after int64) ([]rewriteRow, error) {
	q, err := tx.QueryContext(ctx,
		"SELECT id, namespace, name, ciphertext, dek_version, status FROM secrets WHERE id > ? ORDER BY id LIMIT ?",
		after, rewritePage)
	if err != nil {
		return nil, fmt.Errorf("vault: rotation: read secrets: %w", err)
	}
	defer func() { _ = q.Close() }()
	var out []rewriteRow
	for q.Next() {
		var r rewriteRow
		if err := q.Scan(&r.id, &r.namespace, &r.name, &r.ciphertext, &r.dekVersion, &r.status); err != nil {
			return nil, fmt.Errorf("vault: rotation: read secrets: %w", err)
		}
		out = append(out, r)
	}
	if err := q.Err(); err != nil {
		return nil, fmt.Errorf("vault: rotation: read secrets: %w", err)
	}
	return out, nil
}

// reencrypt returns the row's ciphertext under newDEK, or ok=false for a
// non-ACTIVE row that cannot be decrypted (left unchanged).
func (v *Vault) reencrypt(r rewriteRow, newCipher *crypto.Cipher) (ct []byte, ok bool, err error) {
	active := r.status == store.StatusActive
	if r.dekVersion != 1 {
		if active {
			return nil, false, fmt.Errorf("vault: rotation: active secret %s/%s (row %d) has unsupported dek_version %d",
				r.namespace, r.name, r.id, r.dekVersion)
		}
		return nil, false, nil
	}
	aad := v.aad(r.namespace, r.name)
	pt, err := v.dekCipher.Open(r.ciphertext, aad)
	if err != nil {
		if active {
			return nil, false, fmt.Errorf("vault: rotation: decrypt %s/%s (row %d): %w", r.namespace, r.name, r.id, err)
		}
		return nil, false, nil
	}
	defer memwipe.Wipe(pt)
	ct, err = newCipher.Seal(pt, aad)
	if err != nil {
		return nil, false, err
	}
	return ct, true, nil
}

// recoveryHint is ": <hint>" for a provider that keeps the previous master
// secret (MasterRecovery), else "".
func recoveryHint(p MasterProvider) string {
	if r, ok := p.(MasterRecovery); ok {
		return " (" + r.RecoveryHint() + ")"
	}
	return ""
}
