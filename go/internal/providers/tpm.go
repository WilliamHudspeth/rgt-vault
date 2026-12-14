package providers

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/memwipe"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/secfile"
)

// Defaults of python/providers/__init__.py and linux_tpm.py.
const (
	DefaultTPMPrivatePath = "/etc/vault/sealed/master_secret.priv"
	DefaultTPMPublicPath  = "/etc/vault/sealed/master_secret.pub"
	DefaultPCRBank        = "sha256"
)

// defaultPCRList is the policy used when no <priv>.pcrs file is readable.
var defaultPCRList = []int{0, 7}

// TPMProvider unseals the master secret from a TPM 2.0 using the tpm2-tools
// command line, with a PCR policy session. It is a port of
// python/providers/linux_tpm.py LinuxTPMProvider.
//
// Every tool is started with an argv through [Runner]; errors carry the tool
// name and exit status only, never its stdout/stderr (RGT-371).
type TPMProvider struct {
	PrivatePath string
	PublicPath  string
	PCRBank     string
	PCRList     []int
	run         Runner

	// AfterInstallStep, when set, runs in CommitMasterSecret with n = 0 after
	// the install was recorded and before any blob is renamed, after the n-th
	// blob was renamed into place (n = 1 .. number of blobs installed), and
	// once more, with n = -1, after the install was recorded as complete and
	// before the backups are removed. A test seam (kill -9 at that point); nil
	// in production.
	AfterInstallStep func(n int)
}

// TPMOption customises a TPMProvider.
type TPMOption func(*TPMProvider)

// WithPCRBank selects the PCR bank (default "sha256").
func WithPCRBank(bank string) TPMOption { return func(p *TPMProvider) { p.PCRBank = bank } }

// WithRunner replaces the external-command runner (for tests).
func WithRunner(r Runner) TPMOption { return func(p *TPMProvider) { p.run = r } }

// NewTPMProvider returns a provider for the sealed blobs. Like Python it
// requires both files to exist, and it reads the PCR list from
// "<priv basename without extension>.pcrs" (one line of space-separated
// integers), falling back to [0 7] if that file is missing or malformed.
func NewTPMProvider(privatePath, publicPath string, opts ...TPMOption) (*TPMProvider, error) {
	p := &TPMProvider{
		PrivatePath: privatePath,
		PublicPath:  publicPath,
		PCRBank:     DefaultPCRBank,
		PCRList:     append([]int(nil), defaultPCRList...),
		run:         execRunner,
	}
	for _, o := range opts {
		o(p)
	}
	if err := validPCRBank(p.PCRBank); err != nil {
		return nil, err
	}
	if err := statRegular(privatePath, "sealed private blob"); err != nil {
		return nil, err
	}
	if err := statRegular(publicPath, "sealed public blob"); err != nil {
		return nil, err
	}
	if text, err := os.ReadFile(pcrsPath(privatePath)); err == nil {
		if list, ok := parsePCRList(string(text)); ok {
			p.PCRList = list
		}
	}
	return p, nil
}

// pcrsPath is Path(priv).with_suffix(".pcrs"): the last extension is replaced.
func pcrsPath(privatePath string) string {
	base := filepath.Base(privatePath)
	ext := filepath.Ext(base)
	if ext == base { // a dotfile such as ".priv" has no suffix in pathlib
		ext = ""
	}
	return privatePath[:len(privatePath)-len(ext)] + ".pcrs"
}

func parsePCRList(text string) ([]int, bool) {
	fields := strings.Fields(text)
	if len(fields) == 0 {
		return nil, false
	}
	list := make([]int, 0, len(fields))
	for _, f := range fields {
		n, err := strconv.Atoi(f)
		if err != nil || n < 0 || n > 31 {
			return nil, false
		}
		list = append(list, n)
	}
	return list, true
}

func validPCRBank(bank string) error {
	if bank == "" {
		return errors.New("PCR bank must not be empty")
	}
	for _, c := range bank {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9') {
			return fmt.Errorf("invalid PCR bank %q", bank)
		}
	}
	return nil
}

// pcrSpec renders "sha256:0+sha256:7".
func pcrSpec(bank string, pcrs []int) string {
	parts := make([]string, len(pcrs))
	for i, n := range pcrs {
		parts[i] = bank + ":" + strconv.Itoa(n)
	}
	return strings.Join(parts, "+")
}

// tpmRun runs one tpm2-tools command and converts failures into output-free
// errors.
func tpmRun(ctx context.Context, run Runner, args ...string) error {
	_, err := run(ctx, args[0], args[1:], nil)
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(err, exec.ErrNotFound):
		return fmt.Errorf("%w: tpm2-tools not found. Please install: sudo apt install tpm2-tools", ErrTPM)
	case errors.Is(err, fs.ErrPermission):
		return fmt.Errorf("%w: permission denied. Ensure you have access to the TPM device (/dev/tpmrm0) "+
			"or run with appropriate privileges (e.g., the tss group)", ErrTPM)
	}
	return fmt.Errorf("%w: %s failed (%s)", ErrTPM, args[0], describeRunError(err))
}

// GetMasterSecret performs, in order: tpm2_createprimary, tpm2_load,
// tpm2_startauthsession, tpm2_policypcr, tpm2_unseal.
func (p *TPMProvider) GetMasterSecret() ([]byte, error) {
	ctx := context.Background()
	// Say the real reason first: an install is recorded and this account cannot
	// take the lock that would recover it (checked before a scratch directory is
	// made, which can fail for unrelated reasons, e.g. a read-only blob directory
	// on a system without a tmpfs).
	if err := p.refuseUnrecoverableInstall(); err != nil {
		return nil, err
	}

	// P0-1 / RGT-518: everything the tools write (contexts and the plaintext
	// unseal target) lives in a private 0700 scratch directory on a tmpfs
	// ($XDG_RUNTIME_DIR or /dev/shm), so the plaintext never reaches a disk and
	// other users can neither read it nor plant symlinks at the predictable
	// names; only without a tmpfs does it fall back, loudly, to a directory
	// beside the sealed blobs (see newTPMScratch). The unseal target is also
	// created 0600 up front and refused otherwise. Unique names let concurrent
	// unseals (even in one process) coexist.
	scratch, err := newTPMScratch(filepath.Dir(p.PrivatePath))
	if err != nil {
		if errors.Is(err, ErrTPM) {
			return nil, err
		}
		return nil, fmt.Errorf("%w: cannot create unseal scratch directory: %w", ErrTPM, err)
	}
	outPath := filepath.Join(scratch.Dir, "unseal.out")
	ctxPath := filepath.Join(scratch.Dir, "child.ctx")
	primaryCtx := filepath.Join(scratch.Dir, "primary.ctx")
	sessionPath := filepath.Join(scratch.Dir, "session.ctx")

	// Deferred, so that an error, a panic in a Runner or a caller that recovers
	// all wipe and remove the directory; a SIGKILL cannot run it, and the sweep
	// in newTPMScratch removes what that leaves.
	defer func() {
		// Drop the plaintext first: nothing below needs it, and a stalled
		// flush must not extend its lifetime.
		zeroAndRemove(outPath)
		// Flush before removing the context files (the tools read them).
		// Python removed the files first, which made its flush calls fail.
		for _, h := range []string{ctxPath, primaryCtx, sessionPath} {
			if _, err := os.Stat(h); err == nil {
				// tpm2-tools >= 4 takes the saved context as a positional argument.
				_ = tpmRun(ctx, p.run, "tpm2_flushcontext", h)
			}
		}
		scratch.Remove()
	}()

	out, err := os.OpenFile(outPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, fmt.Errorf("%w: cannot create unseal target: %w", ErrTPM, err)
	}
	chmodErr := out.Chmod(0o600)
	_ = out.Close()
	if chmodErr != nil {
		return nil, fmt.Errorf("%w: could not set 0600 permissions on the unseal target; refusing to unseal "+
			"master secret to a file with permissive mode", ErrTPM)
	}

	// Modern tpm2-tools needs an explicit primary; -T is deliberately not
	// passed so TCTI auto-discovery is used.
	steps := [][]string{
		{"tpm2_createprimary", "-C", "o", "-G", "rsa", "-c", primaryCtx},
		{"tpm2_load", "-C", primaryCtx, "-u", p.PublicPath, "-r", p.PrivatePath, "-c", ctxPath},
		// An explicit policy session: `-p pcr:...` is unreliable with several PCRs.
		{"tpm2_startauthsession", "--policy-session", "-S", sessionPath},
		{"tpm2_policypcr", "-S", sessionPath, "-l", pcrSpec(p.PCRBank, p.PCRList)},
		{"tpm2_unseal", "-c", ctxPath, "-o", outPath, "-p", "session:" + sessionPath},
	}
	for _, args := range steps {
		if args[0] == "tpm2_load" {
			// tpm2_load reads the private and the public blob, one after the
			// other. An install renames them one after the other too, so without
			// the install lock a load can see the new private blob with the old
			// public one, which a TPM refuses ("tpm2_load failed"): a vault that
			// would not open for as long as the install takes, or for good if the
			// installer was killed. Hold the lock, finish or undo an install a
			// killed process left half done (RGT-562), then load (RGT-518 review).
			if err := p.loadLocked(ctx, args); err != nil {
				return nil, err
			}
			continue
		}
		if err := tpmRun(ctx, p.run, args...); err != nil {
			return nil, err
		}
	}

	secret, err := os.ReadFile(outPath)
	if err != nil {
		return nil, fmt.Errorf("%w: cannot read unsealed secret: %w", ErrTPM, err)
	}
	if len(secret) == 0 {
		return nil, fmt.Errorf("%w: unsealed empty secret \u2013 PCR policy may have rejected release", ErrTPM)
	}
	// Defence in depth (RGT-518 review): a file that was wiped under us reads as
	// zeros, and a vault must never be wrapped under an all-zero master secret.
	// A real sealed secret is random bytes or ASCII, never all zeros.
	if allZero(secret) {
		memwipe.Wipe(secret)
		return nil, fmt.Errorf("%w: unsealed secret is all zero bytes; refusing it", ErrTPM)
	}
	return secret, nil
}

// tpmReadLockWait bounds how long an unseal waits for an install of the blobs
// (a rotation seals first, which a real TPM does in seconds).
var tpmReadLockWait = 30 * time.Second

// loadLocked runs the tpm2_load step (args) while holding <priv>.lock, the lock
// every install holds, after completing or rolling back an interrupted install.
//
// LOCK ORDER (the vault's, which this must not invert): the database write lock
// first (a rotation's transaction), and <priv>.lock only inside this function and
// inside CommitMasterSecret, never held across a call into the vault. A master
// rotation therefore does not hold <priv>.lock for its whole length (an earlier
// attempt to, through vault.RotationLocker, inverted the order against RotateDEK,
// which reads the master inside its own transaction: the master rotation then
// waited for the database lock held by a DEK rotation that waited for this lock).
// An open that meets an uncommitted rotation is completed by Open's recovery
// instead (vault.recoverRotation).
//
// If the lock file cannot be created because the blob directory is read-only
// nothing can be installed there by this user either, and the load runs without
// the lock, with a warning on stderr (once). Any other failure to lock, a lock
// file that is a symlink or not a regular file included, fails the unseal.
func (p *TPMProvider) loadLocked(ctx context.Context, args []string) error {
	unlock, err := secfile.TryLock(p.lockPath(), tpmReadLockWait)
	switch {
	case err == nil:
		defer unlock()
		alignLockOwner(p.lockPath(), p.PrivatePath) // root never leaves the service account a lock it cannot use
		if err := p.recoverInstallLocked(); err != nil {
			return err
		}
	case errors.Is(err, secfile.ErrLockTimeout):
		return fmt.Errorf("%w: another process is installing the sealed blobs: %w", ErrTPM, err)
	case lockUnusable(err):
		// The lock cannot be taken here (a read-only blob directory or mount, or a
		// lock file this account may not open). Nothing can complete or roll back an
		// install without it, and reading while one is recorded could return the
		// secret of an install that the locked path (another account's unseal) rolls
		// back later: refuse then, and also when the record cannot be examined.
		if recorded, why := p.installRecorded(); recorded {
			return p.unrecoverableInstallError(why, err)
		}
		if warnedUnlockedLoad.CompareAndSwap(false, true) {
			tpmWarn("WARNING: " + p.lockPath() + " cannot be used by this account (" + err.Error() + "): the sealed blobs " +
				"are loaded without the install lock; do not rotate them from another account while this runs.")
		}
		if err := tpmRun(ctx, p.run, args...); err != nil {
			return err
		}
		// An installer of the owning account may have recorded an install while the
		// load ran: what was loaded may then be half of a pair. Discard it.
		if recorded, why := p.installRecorded(); recorded {
			return fmt.Errorf("%w: an install of the sealed blobs began while they were being loaded (%s); try again", ErrTPM, why)
		}
		return nil
	default:
		return fmt.Errorf("%w: cannot take the install lock %s: %w", ErrTPM, p.lockPath(), err)
	}
	return tpmRun(ctx, p.run, args...)
}

// warnedUnlockedLoad limits the read-only-directory warning to once per process.
var warnedUnlockedLoad atomic.Bool

func (p *TPMProvider) unrecoverableInstallError(why string, lockErr error) error {
	return fmt.Errorf("%w: an interrupted install of the sealed blobs is recorded or cannot be ruled out (%s) and %s "+
		"cannot be locked from this account (%v): run the command as the account that owns the blobs, or fix the "+
		"permissions of %s and its directory (an immutable lock file needs `chattr -i`), so that the install can be "+
		"recovered under the lock; or recover by hand (docs/guides/providers.md, \"TPM: recovering an interrupted install by hand\")",
		ErrTPM, why, filepath.Base(p.lockPath()), lockErr, filepath.Base(p.lockPath()))
}

// refuseUnrecoverableInstall is the early form of loadLocked's refusal: when an
// install is recorded (or the record cannot be examined) and the lock is unusable
// from this account, fail now. A usable lock, or one held by an installer, is left
// to loadLocked.
func (p *TPMProvider) refuseUnrecoverableInstall() error {
	recorded, why := p.installRecorded()
	if !recorded {
		return nil
	}
	unlock, err := secfile.TryLock(p.lockPath(), 0)
	if err == nil {
		unlock()
		return nil
	}
	if lockUnusable(err) {
		return p.unrecoverableInstallError(why, err)
	}
	return nil
}

// installRecorded reports whether an install record exists, treating a record that
// cannot be examined (any stat error but "does not exist") as recorded.
func (p *TPMProvider) installRecorded() (bool, string) {
	_, err := os.Lstat(p.installingPath())
	switch {
	case err == nil:
		return true, filepath.Base(p.installingPath())
	case errors.Is(err, fs.ErrNotExist):
		return false, ""
	}
	return true, "cannot examine " + filepath.Base(p.installingPath()) + ": " + err.Error()
}

// lockUnusable: the lock file cannot be opened or created by this account
// (permission, read-only file system), as opposed to being insecure (a symlink,
// a FIFO), which fails the unseal.
func lockUnusable(err error) bool {
	return errors.Is(err, syscall.EROFS) || errors.Is(err, fs.ErrPermission)
}

func allZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return len(b) > 0
}

// zeroAndRemove overwrites a (plaintext) file with zeros before unlinking it,
// best effort, so the secret does not linger in the file's blocks.
func zeroAndRemove(path string) {
	if fi, err := os.Lstat(path); err == nil && fi.Mode().IsRegular() {
		if f, err := os.OpenFile(path, os.O_WRONLY, 0); err == nil {
			_, _ = f.Write(make([]byte, fi.Size()))
			_ = f.Sync()
			_ = f.Close()
		}
	}
	_ = os.Remove(path)
}

// RotateMasterSecret seals a fresh 32-byte secret with the same PCR policy
// into a scratch directory and installs the new blobs over the existing ones:
// NewMasterSecret, then CommitMasterSecret.
func (p *TPMProvider) RotateMasterSecret() ([]byte, error) {
	secret, err := p.NewMasterSecret()
	if err != nil {
		return nil, err
	}
	if err := p.CommitMasterSecret(secret); err != nil {
		memwipe.Wipe(secret)
		return nil, err
	}
	return secret, nil
}

// NewMasterSecret returns a fresh random secret without sealing it
// (vault.TwoPhaseRotator).
func (p *TPMProvider) NewMasterSecret() ([]byte, error) { return newMasterSecret() }

// CommitMasterSecret seals secret with the same PCR policy into a scratch
// directory and installs the new blobs over the existing ones. Unlike Python,
// the previous blobs are backed up until every file is installed, and restored
// if any step fails, so a failure part-way (for example a public blob on
// another filesystem) cannot leave a private blob that no longer matches its
// public blob. The TPM provider keeps no previous secret, so the vault calls
// this only after the keychain wrapped under secret is on disk as
// keychain.json.new (RGT-562): a kill after the blobs are installed then leaves
// a vault that Open completes.
func (p *TPMProvider) CommitMasterSecret(secret []byte) error {
	// <key>.lock: serialises installs and the recovery of an interrupted one (a
	// live installer's marker must not be rolled back by a reader).
	unlock, err := secfile.TryLock(p.lockPath(), tpmLockWait)
	if err != nil {
		return fmt.Errorf("%w: another process is installing the sealed blobs: %w", ErrTPM, err)
	}
	defer unlock()
	alignLockOwner(p.lockPath(), p.PrivatePath)
	if err := p.recoverInstallLocked(); err != nil {
		return err
	}
	tmpDir, err := os.MkdirTemp(filepath.Dir(p.PrivatePath), ".rgt-rotate-")
	if err != nil {
		return fmt.Errorf("%w: cannot create rotation scratch dir: %w", ErrTPM, err)
	}
	defer os.RemoveAll(tmpDir)

	newPriv, newPub, err := sealTPM(context.Background(), p.run, secret, tmpDir, p.PCRList, p.PCRBank)
	if err != nil {
		return err
	}
	installs := []installFile{
		{newPriv, p.PrivatePath, false},
		{newPub, p.PublicPath, false},
		{pcrsPath(newPriv), pcrsPath(p.PrivatePath), true},
	}
	if err := installAllMarked(p.installingPath(), p.installedPath(), installs, p.AfterInstallStep); err != nil {
		return fmt.Errorf("%w: install rotated blobs: %w", ErrTPM, err)
	}
	return nil
}

// tpmLockWait bounds the wait for <priv>.lock in a rotation: as long as an unseal
// may wait for an install (tpmReadLockWait), and longer than the load an unseal
// holds it for.
var tpmLockWait = 30 * time.Second

func (p *TPMProvider) lockPath() string       { return p.PrivatePath + ".lock" }
func (p *TPMProvider) installingPath() string { return p.PrivatePath + ".rgt-installing" }
func (p *TPMProvider) installedPath() string  { return p.PrivatePath + ".rgt-installed" }

// recoverInstallLocked finishes or undoes an install of the blob set that a
// process died in the middle of (RGT-562), with <priv>.lock held. The blobs are
// three files and a TPM refuses a private blob that does not belong to its
// public blob, so a kill between two of the renames leaves a vault no unseal can
// open. Every unseal calls it (under the lock, just before tpm2_load) and every
// install does:
//   - a ".rgt-installed" marker means every blob had been renamed: only the
//     backups were left to delete, so they are deleted (roll forward);
//   - a ".rgt-installing" marker means some blobs may be new and some old:
//     each backed-up blob is put back and each blob that did not exist before
//     is removed (roll back). The vault then holds the OLD secret and a
//     keychain.json.new under the new one that nothing committed, which the
//     next rotation discards. The database commit comes only after the install
//     is complete, so it cannot have happened.
func (p *TPMProvider) recoverInstallLocked() error {
	dir := filepath.Dir(p.PrivatePath)
	scratch := func() {
		if ents, err := os.ReadDir(dir); err == nil {
			for _, e := range ents {
				if e.IsDir() && strings.HasPrefix(e.Name(), ".rgt-rotate-") {
					_ = os.RemoveAll(filepath.Join(dir, e.Name()))
				}
			}
		}
	}
	dsts := []string{p.PrivatePath, p.PublicPath, pcrsPath(p.PrivatePath)}
	backups := func(dst string) []string {
		ents, err := os.ReadDir(filepath.Dir(dst))
		if err != nil {
			return nil
		}
		var out []string
		for _, e := range ents {
			if !strings.HasPrefix(e.Name(), filepath.Base(dst)+".rgt-old-") {
				continue
			}
			full := filepath.Join(filepath.Dir(dst), e.Name())
			if strings.HasSuffix(e.Name(), ".part") { // an unfinished copy (backupFile): never a backup
				_ = os.Remove(full)
				continue
			}
			out = append(out, full)
		}
		return out
	}
	// The record and the "installed" marker are files in a directory that may be
	// writable by others: they are acted on only when they are owned by an account
	// that could legitimately have written them (this one, root, the blob directory's
	// owner, the owner of the private blob in place), and their lines are only ever
	// mapped onto THIS provider's own destinations by file name (never by the path
	// the line spells, which may be another spelling of the same directory, another
	// directory entirely, or an attack).
	recPath := p.installingPath()
	switch _, err := os.Lstat(p.installedPath()); {
	case err == nil:
		recPath = p.installedPath()
	case !errors.Is(err, fs.ErrNotExist):
		// The marker rolls the install forward by existing: one that cannot be
		// examined may exist, so nothing is done.
		return fmt.Errorf("%w: cannot examine %s: %w", ErrTPM, filepath.Base(p.installedPath()), err)
	}
	if err := p.checkRecordOwner(recPath); err != nil {
		return err
	}
	if recPath == p.installedPath() {
		for _, d := range dsts {
			for _, b := range backups(d) {
				_ = os.Remove(b)
			}
		}
		scratch()
		_ = os.Remove(p.installedPath())
		return nil
	}
	plan, err := os.ReadFile(p.installingPath())
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("%w: read the interrupted install record: %w", ErrTPM, err)
	}
	entries, err := p.parseRecord(plan)
	if err != nil {
		return err
	}
	owners := p.backupOwnerSet()
	for _, ent := range entries {
		dst := ent.dst
		switch ent.kind {
		case "keep": // existed before: put a backup back
			var good []string
			rejected := 0
			for _, b := range backups(dst) {
				fi, err := os.Lstat(b)
				if err != nil {
					continue
				}
				// A zero-length "backup" is never a backup: an earlier build
				// created the name empty before it linked the blob to it, and a
				// kill in between left it. Restoring it would destroy the blob.
				if fi.Mode().IsRegular() && fi.Size() == 0 {
					_ = os.Remove(b)
					continue
				}
				// Only a regular file that is not world-writable and is owned by this
				// user, root, the blob directory's owner or the owner of the blob in
				// place is restored. The backup IS the blob's old inode (a hard link),
				// so its owner and mode are the blob's.
				if !fi.Mode().IsRegular() || !trustedBackupOwner(fi, owners.with(dst)) {
					rejected++
					continue
				}
				good = append(good, b)
			}
			switch {
			case len(good) > 0:
				if err := os.Rename(good[0], dst); err != nil {
					return fmt.Errorf("%w: restore %s: %w", ErrTPM, filepath.Base(dst), err)
				}
				for _, extra := range good { // a rename onto a hard link of itself leaves the source
					_ = os.Remove(extra)
				}
			case rejected > 0:
				// Backups exist and none may be trusted: the blob in place is the NEW
				// one. Declaring success would drop the record and strand the vault.
				return fmt.Errorf("%w: the interrupted install replaced %s, and its backup (%d candidate(s)) is not a regular, "+
					"non-world-writable file owned by this account, root, the blob directory's owner or the owner of the blob "+
					"in place; nothing was changed and the record %s is kept. Recover by hand (docs/guides/providers.md, "+
					"\"TPM: recovering an interrupted install by hand\") or run the command as root or the account that "+
					"started the install", ErrTPM, filepath.Base(dst), rejected, filepath.Base(p.installingPath()))
			default:
				if fi, err := os.Stat(dst); err != nil || fi.Size() == 0 {
					// Nothing to restore from and nothing in place: say so, and keep
					// the install record (the evidence) instead of declaring success.
					return fmt.Errorf("%w: the interrupted install replaced %s and left no usable backup of it; "+
						"restore the sealed blobs from your backup (the record %s is kept)",
						ErrTPM, filepath.Base(dst), filepath.Base(p.installingPath()))
				}
			}
		case "new": // did not exist before
			_ = os.Remove(dst)
		}
	}
	scratch()
	if err := os.Remove(p.installingPath()); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%w: %w", ErrTPM, err)
	}
	return nil
}

type recEntry struct{ kind, dst string }

// ownDestinations maps a file name to the provider's own blob destination. Two
// destinations with the same file name (a private and a public blob of one name in
// different directories) cannot be told apart by name: an error then.
func (p *TPMProvider) ownDestinations() (map[string]string, error) {
	m := map[string]string{}
	for _, d := range []string{p.PrivatePath, p.PublicPath, pcrsPath(p.PrivatePath)} {
		if prev, dup := m[filepath.Base(d)]; dup && prev != d {
			return nil, fmt.Errorf("%w: %s and %s have the same file name, so an install record cannot say which is meant; "+
				"it was not acted on and is kept (give the blobs different names)", ErrTPM, prev, d)
		}
		m[filepath.Base(d)] = d
	}
	return m, nil
}

// parseRecord turns the install record into entries on the provider's OWN
// destinations, found by file name. A line that names anything else (a path
// outside the three blobs, another kind) refuses the whole record: nothing is
// changed and the record is kept.
func (p *TPMProvider) parseRecord(plan []byte) ([]recEntry, error) {
	own, err := p.ownDestinations()
	if err != nil {
		return nil, err
	}
	var out []recEntry
	seen := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSpace(string(plan)), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		kind, path, ok := strings.Cut(line, " ")
		dst, known := own[filepath.Base(path)]
		if !ok || (kind != "keep" && kind != "new") || !known {
			return nil, fmt.Errorf("%w: the install record %s has a line that does not describe one of this provider's three "+
				"sealed blobs (%q); it was not acted on and is kept. If it is not yours, delete it; otherwise recover by hand "+
				"(docs/guides/providers.md, \"TPM: recovering an interrupted install by hand\")",
				ErrTPM, filepath.Base(p.installingPath()), line)
		}
		if seen[dst] {
			// "keep priv" then "new priv" would restore the blob and then delete it.
			return nil, fmt.Errorf("%w: the install record %s names %s more than once; it was not acted on and is kept "+
				"(docs/guides/providers.md, \"TPM: recovering an interrupted install by hand\")",
				ErrTPM, filepath.Base(p.installingPath()), filepath.Base(dst))
		}
		seen[dst] = true
		out = append(out, recEntry{kind, dst})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: the install record %s is empty; it was not acted on and is kept as evidence "+
			"(delete it if it is not an interrupted install of yours)", ErrTPM, filepath.Base(p.installingPath()))
	}
	return out, nil
}

// checkRecordOwner refuses (fails closed on every doubt: only "does not exist" passes) a record (or marker) that is not a regular file owned by
// this account, root, the blob directory's owner or the owner of the private blob in
// place: anyone who can create files in a shared blob directory can plant one, so its
// own owner is never what makes it trustworthy. Where ownership is unknown it passes.
func (p *TPMProvider) checkRecordOwner(path string) error {
	fi, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil // gone: nothing to act on
	}
	if err != nil {
		return fmt.Errorf("%w: cannot examine %s: %w; it was not acted on", ErrTPM, filepath.Base(path), err)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%w: %s is not a regular file; it was not acted on", ErrTPM, filepath.Base(path))
	}
	if !ownersKnowable {
		return nil // no file ownership on this OS
	}
	uid, ok := tpmFileOwner(fi)
	if !ok {
		return fmt.Errorf("%w: the owner of %s cannot be determined; it was not acted on and is kept", ErrTPM, filepath.Base(path))
	}
	o := p.backupOwnerSet().with(p.PrivatePath)
	if !o.allowed(uid) {
		return fmt.Errorf("%w: %s is owned by uid %d, which is neither this account, root, the blob directory's owner nor the "+
			"owner of the private blob: it may have been planted. It was not acted on and is kept; if it is not an interrupted "+
			"install of yours, delete it", ErrTPM, filepath.Base(path), uid)
	}
	return nil
}

type installFile struct {
	src, dst string
	optional bool // skipped when src does not exist (the .pcrs file)
}

// installAll renames each src over dst, without a marker (see installAllMarked).
func installAll(files []installFile) error {
	return installAllMarked("", "", files, nil)
}

// installAllMarked renames each src over dst. Before replacing an existing dst
// it takes a backup under a unique name (a hard link, so dst never disappears;
// a copy where links are unsupported) and restores it if any later step fails.
// Sources are fsynced first so a power loss cannot leave empty blobs after the
// backups are deleted.
//
// With a marker path, the install is recorded so that a process killed in the
// middle can be recovered (TPMProvider.recoverInstall): before the first
// rename the plan (which destinations existed) is written to marker, atomically;
// after the last rename marker is renamed to done (the one atomic step that
// turns "roll back" into "roll forward"), the backups are removed and done is
// removed. hook, when not nil, is called with 0 before the first rename, after
// each rename with the 1-based count, and with -1 after marker became done.
func installAllMarked(marker, done string, files []installFile, hook func(int)) error {
	type undo struct{ dst, bak string }
	var undos []undo
	rollback := func() {
		for i := len(undos) - 1; i >= 0; i-- {
			if u := undos[i]; u.bak != "" {
				_ = os.Rename(u.bak, u.dst)
			} else {
				_ = os.Remove(u.dst)
			}
		}
		if marker != "" {
			_ = os.Remove(marker)
		}
	}
	cleanup := func(bak string) {
		if bak != "" {
			_ = os.Remove(bak)
		}
	}
	var active []installFile
	for _, f := range files {
		if err := syncFile(f.src); err != nil {
			if errors.Is(err, fs.ErrNotExist) && f.optional {
				continue
			}
			return err
		}
		active = append(active, f)
	}
	if marker != "" {
		var plan strings.Builder
		for _, f := range active {
			kind := "keep"
			if _, err := os.Lstat(f.dst); err != nil {
				kind = "new"
			}
			plan.WriteString(kind + " " + f.dst + "\n")
		}
		if err := writeFileAtomic(marker, []byte(plan.String()), 0o600); err != nil {
			return err
		}
	}
	if hook != nil {
		hook(0)
	}
	for n, f := range active {
		var mid func()
		if hook != nil {
			mid = func() { hook(100 + n) } // inside backupFile, before the blob is linked to its backup
		}
		bak, err := backupFile(f.dst, mid)
		if err != nil {
			rollback()
			return err
		}
		if hook != nil {
			hook(200 + n) // backed up, not yet renamed
		}
		if err := os.Rename(f.src, f.dst); err != nil {
			cleanup(bak) // dst was not touched
			rollback()
			return err
		}
		undos = append(undos, undo{f.dst, bak})
		if hook != nil {
			hook(n + 1)
		}
	}
	if marker != "" {
		if err := os.Rename(marker, done); err != nil {
			rollback()
			return err
		}
		if hook != nil {
			hook(-1)
		}
	}
	for _, u := range undos {
		cleanup(u.bak)
	}
	if marker != "" {
		_ = os.Remove(done)
	}
	return nil
}

// backupFile preserves path under a unique ".rgt-old-*" name and returns that
// name, or "" when path does not exist. The name is never created as a file of
// its own: a hard link is made straight to a fresh random name (a copy, through
// ".part", where links are unsupported), so a process killed at any point leaves
// either no backup or a complete one. (It used to create the name empty with
// os.CreateTemp, remove it and link: a kill in between left an EMPTY backup
// that the next recovery renamed over the real blob.) mid, when not nil, is
// called once, just before the blob is linked (a kill point for the tests).
func backupFile(path string, mid func()) (string, error) {
	if _, err := os.Lstat(path); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return "", nil
		}
		return "", err
	}
	if mid != nil {
		mid()
	}
	for attempt := 0; attempt < 50; attempt++ {
		var tok [6]byte
		if _, err := rand.Read(tok[:]); err != nil {
			return "", err
		}
		bak := path + ".rgt-old-" + hex.EncodeToString(tok[:])
		err := os.Link(path, bak)
		if err == nil {
			return bak, nil
		}
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		return copyBackup(path, bak)
	}
	return "", fmt.Errorf("cannot find a free backup name for %s", filepath.Base(path))
}

// copyBackup is backupFile where hard links are unsupported.
func copyBackup(path, bak string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	// Written complete under another name first: a recovery puts every
	// ".rgt-old-*" file back over the blob, so one may never be partial.
	part := bak + ".part"
	if err := os.WriteFile(part, data, 0o600); err != nil {
		_ = os.Remove(part)
		return "", err
	}
	if err := os.Rename(part, bak); err != nil {
		_ = os.Remove(part)
		return "", err
	}
	return bak, nil
}

// syncFile fsyncs path. The handle is opened writable: on Windows
// FlushFileBuffers needs write access ("Access is denied" on a read-only
// handle). Directories are never synced here (not supported on Windows).
func syncFile(path string) error {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

// SealTPM seals masterSecret to the PCR policy (default [0 7] in bank sha256
// when pcrList is empty / bank is ""), writing master_secret.priv,
// master_secret.pub and master_secret.pcrs into outputDir. It returns the blob
// paths. Python: linux_tpm.seal_master_secret.
func SealTPM(masterSecret []byte, outputDir string, pcrList []int, pcrBank string) (privatePath, publicPath string, err error) {
	return sealTPM(context.Background(), execRunner, masterSecret, outputDir, pcrList, pcrBank)
}

func sealTPM(ctx context.Context, run Runner, masterSecret []byte, outDir string, pcrList []int, bank string) (string, string, error) {
	if len(masterSecret) == 0 {
		return "", "", errors.New("refusing to seal an empty master secret")
	}
	if len(pcrList) == 0 {
		pcrList = defaultPCRList
	}
	if bank == "" {
		bank = DefaultPCRBank
	}
	if err := validPCRBank(bank); err != nil {
		return "", "", err
	}
	for _, n := range pcrList {
		if n < 0 || n > 31 {
			return "", "", fmt.Errorf("invalid PCR index %d", n)
		}
	}
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		return "", "", fmt.Errorf("%w: create output dir: %w", ErrTPM, err)
	}
	privatePath := filepath.Join(outDir, "master_secret.priv")
	publicPath := filepath.Join(outDir, "master_secret.pub")

	// P0-1 / RGT-518 (seal side): the plaintext secret, the primary context and
	// the policy digest live in a private 0700 scratch directory on a tmpfs
	// (see newTPMScratch); the secret file itself is 0600 and zeroed before
	// removal. Only the encrypted blobs are written to outDir.
	scratch, err := newTPMScratch(outDir)
	if err != nil {
		if errors.Is(err, ErrTPM) {
			return "", "", err
		}
		return "", "", fmt.Errorf("%w: cannot create seal scratch directory: %w", ErrTPM, err)
	}
	secretFile := filepath.Join(scratch.Dir, "secret.in")
	primaryCtx := filepath.Join(scratch.Dir, "primary.ctx")
	policyDigest := filepath.Join(scratch.Dir, "policy.digest")
	defer func() {
		zeroAndRemove(secretFile)
		scratch.Remove()
		// Flush the transient primary from TPM memory; failures are ignored.
		_, _ = run(ctx, "tpm2_flushcontext", []string{"-t"}, nil)
	}()
	sf, err := os.OpenFile(secretFile, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", "", fmt.Errorf("%w: cannot create seal scratch file: %w", ErrTPM, err)
	}
	if err := sf.Chmod(0o600); err != nil {
		_ = sf.Close()
		return "", "", fmt.Errorf("%w: could not set 0600 on seal scratch file", ErrTPM)
	}
	if _, err := sf.Write(masterSecret); err != nil {
		_ = sf.Close()
		return "", "", fmt.Errorf("%w: write seal scratch file: %w", ErrTPM, err)
	}
	if err := sf.Close(); err != nil {
		return "", "", fmt.Errorf("%w: write seal scratch file: %w", ErrTPM, err)
	}

	// tpm2_createpolicy wants '+'-separated PCR items.
	spec := pcrSpec(bank, pcrList)
	steps := [][]string{
		{"tpm2_createpolicy", "--policy-pcr", "-l", spec, "-L", policyDigest},
		{"tpm2_createprimary", "-C", "o", "-G", "rsa", "-c", primaryCtx},
		{"tpm2_create", "-C", primaryCtx, "-i", secretFile, "-u", publicPath, "-r", privatePath, "-L", policyDigest, "-g", "sha256"},
	}
	for _, args := range steps {
		if err := tpmRun(ctx, run, args...); err != nil {
			return "", "", err
		}
	}

	// tpm2_create writes the blobs with the process umask; tighten them.
	_ = os.Chmod(privatePath, 0o600)
	_ = os.Chmod(publicPath, 0o600)

	// Persist the PCR list so unseal rebuilds exactly the same policy.
	nums := make([]string, len(pcrList))
	for i, n := range pcrList {
		nums[i] = strconv.Itoa(n)
	}
	if err := os.WriteFile(pcrsPath(privatePath), []byte(strings.Join(nums, " ")+"\n"), 0o600); err != nil {
		return "", "", fmt.Errorf("%w: write PCR list: %w", ErrTPM, err)
	}
	return privatePath, publicPath, nil
}
