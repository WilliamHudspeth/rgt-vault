package providers

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"
)

// RGT-518: the plaintext master secret (the tpm2_unseal -o target, and the
// plaintext handed to tpm2_create when sealing) is not written to a journaling,
// copy-on-write or flash-backed file system, where overwrite-then-unlink does
// not guarantee the blocks are gone. It goes to a 0700 directory on a tmpfs:
// $XDG_RUNTIME_DIR (0700 per user, tmpfs) or /dev/shm. (A tmpfs can still be
// swapped out, and the process keeps its own copy in memory: see the swap note
// in docs/guides/providers.md.)
//
// When no such directory is usable the old location (beside the sealed blobs)
// is used ONLY with a loud warning on stderr, or not at all when
// VAULT_TPM_REQUIRE_TMPFS=1 (fail closed). The blobs themselves are encrypted
// and stay where they are: RotateMasterSecret's own scratch directory
// (".rgt-rotate-*") holds only the new blobs and must stay beside the old ones
// for the atomic rename.
//
// Liveness of a scratch directory is its LOCK, never a process id: the owner
// creates "<dir>/.lock" and holds flock(LOCK_EX) on it until the directory is
// removed. A sweeper (the next unseal or seal) removes a directory only when it
// can take that lock itself, which proves the owner is gone, and works across
// PID namespaces on a shared tmpfs (containers sharing /dev/shm), where
// kill(pid, 0) would call a live owner dead.

// EnvTPMRequireTmpfs makes unseal and seal refuse to run when no tmpfs scratch
// directory is available, instead of falling back to the blob directory.
const EnvTPMRequireTmpfs = "VAULT_TPM_REQUIRE_TMPFS"

const (
	// scratchPrefix names a scratch directory on a tmpfs: "rgt-tpm-<random>".
	scratchPrefix = "rgt-tpm-"
	// diskScratchPrefix is the same beside the blobs (hidden): ".rgt-tpm-<random>".
	diskScratchPrefix = ".rgt-tpm-"
	// scratchLockName is the lock file inside every scratch directory.
	scratchLockName = ".lock"
)

var (
	// scratchStaleAge applies only to a directory WITHOUT a lock file (one a
	// build before the lock left behind, or one whose owner died between
	// creating it and locking it): such a directory is removed when it is older
	// than this. A modification time in the future (the clock was stepped back)
	// never counts as old.
	scratchStaleAge = 24 * time.Hour
	// scratchLockGrace spares a directory whose lock file was created that
	// recently, even when the lock is free: its owner may be between creating
	// the file and locking it.
	scratchLockGrace = 10 * time.Second
	// scratchOwnedByUs reports whether a directory entry belongs to this user;
	// a variable so a test can say "no".
	scratchOwnedByUs = ownedByUs
)

// scratchBases returns the candidate tmpfs parents in order of preference. A
// variable so tests can point it at a directory they own.
var scratchBases = func() []string {
	var bases []string
	if d := os.Getenv("XDG_RUNTIME_DIR"); d != "" && filepath.IsAbs(d) {
		bases = append(bases, d)
	}
	return append(bases, "/dev/shm")
}

// scratchBaseOK reports why dir cannot hold a plaintext scratch directory (nil
// when it can: a tmpfs, ours or sticky). Platform specific; a variable so tests
// can substitute it.
var scratchBaseOK = platformScratchBaseOK

// tpmWarn writes a warning to stderr; a variable for tests.
var tpmWarn = func(s string) { fmt.Fprintln(os.Stderr, s) }

// warnedDiskScratch limits the disk-fallback warning to once per process.
var warnedDiskScratch atomic.Bool

// tpmScratch is a private scratch directory and the lock that says its owner
// is alive.
type tpmScratch struct {
	Dir  string
	lock *os.File
}

// newTPMScratch creates a private (0700) locked directory for plaintext. blobDir
// is the fallback parent. The caller removes it with Remove (deferred, so a
// panic cleans up too); one a killed process leaves behind is removed by the
// sweep at the start of the next call, once its lock is free.
func newTPMScratch(blobDir string) (*tpmScratch, error) {
	var why []string
	for _, base := range scratchBases() {
		if err := scratchBaseOK(base); err != nil {
			why = append(why, fmt.Sprintf("%s: %v", base, err))
			continue
		}
		sweepScratch(base, scratchPrefix)
		s, err := createScratchIn(base, scratchPrefix)
		if err != nil {
			why = append(why, fmt.Sprintf("%s: %v", base, err))
			continue
		}
		return s, nil
	}
	reason := strings.Join(why, "; ")
	if os.Getenv(EnvTPMRequireTmpfs) == "1" {
		return nil, fmt.Errorf("%w: no tmpfs scratch directory for the unsealed secret (%s) and %s=1 forbids the on-disk fallback",
			ErrTPM, reason, EnvTPMRequireTmpfs)
	}
	if warnedDiskScratch.CompareAndSwap(false, true) {
		tpmWarn("WARNING: no tmpfs scratch directory (" + reason + "): the TPM master secret is written to a file " +
			"beside the sealed blobs in " + blobDir + ", on a file system that may keep its blocks after the file is " +
			"deleted. Provide $XDG_RUNTIME_DIR or /dev/shm, or set " + EnvTPMRequireTmpfs + "=1 to refuse.")
	}
	sweepScratch(blobDir, diskScratchPrefix)
	s, err := createScratchIn(blobDir, diskScratchPrefix)
	if err != nil {
		return nil, fmt.Errorf("%w: cannot create unseal scratch directory: %w", ErrTPM, err)
	}
	return s, nil
}

// createScratchIn makes "<parent>/<prefix>*" (0700) holding a lock file this
// process has locked. A sweeper that wins the lock first (it found the new
// directory with its lock file free) removes the directory; the owner notices
// that the lock file it holds is no longer the one at its path, and starts over.
func createScratchIn(parent, prefix string) (*tpmScratch, error) {
	var last error
	for attempt := 0; attempt < 20; attempt++ {
		dir, err := os.MkdirTemp(parent, prefix)
		if err != nil {
			return nil, err
		}
		if err := verifyPrivateDir(dir); err != nil {
			_ = os.RemoveAll(dir)
			return nil, err
		}
		lockPath := filepath.Join(dir, scratchLockName)
		lock, err := os.OpenFile(lockPath, os.O_RDWR|os.O_CREATE|os.O_EXCL|openNoFollow, 0o600)
		if err != nil {
			_ = os.RemoveAll(dir)
			return nil, err
		}
		got, err := flockTry(lock)
		if err == nil && got {
			a, e1 := lock.Stat()
			b, e2 := os.Stat(lockPath)
			if e1 == nil && e2 == nil && os.SameFile(a, b) {
				if !scratchLocksSupported {
					// Nothing to hold, and Windows cannot delete an open file.
					_ = lock.Close()
					lock = nil
				}
				return &tpmScratch{Dir: dir, lock: lock}, nil
			}
		}
		last = errors.New("a sweeper removed the new scratch directory")
		_ = lock.Close()
		_ = os.RemoveAll(dir)
	}
	return nil, last
}

// Remove overwrites every file in the directory with zeros, removes the
// directory, then releases the lock. Best effort; safe on a directory that is
// already gone and on a nil receiver.
func (s *tpmScratch) Remove() {
	if s == nil {
		return
	}
	if ents, err := os.ReadDir(s.Dir); err == nil {
		for _, e := range ents {
			if e.Name() != scratchLockName {
				zeroAndRemove(filepath.Join(s.Dir, e.Name()))
			}
		}
	}
	_ = os.RemoveAll(s.Dir)
	if s.lock != nil {
		_ = s.lock.Close() // releases the flock
	}
}

// sweepScratch removes the stale scratch directories (prefix, parent) a killed
// process left behind. A directory is stale when
//   - it has a lock file that this process can lock (so no owner holds it) and
//     the file is older than scratchLockGrace; or
//   - it has no lock file (or locks are not available on this OS) and its
//     modification time is more than scratchStaleAge in the past.
//
// Only directories owned by this user are considered, symlinks are never
// followed, and a stale directory is only UNLINKED: its files are not
// overwritten (they hold nothing live, and zeroing would corrupt the secret of
// an owner wrongly judged dead).
func sweepScratch(parent, prefix string) {
	ents, err := os.ReadDir(parent)
	if err != nil {
		return
	}
	for _, e := range ents {
		if !e.IsDir() || !strings.HasPrefix(e.Name(), prefix) { // IsDir is false for a symlink
			continue
		}
		path := filepath.Join(parent, e.Name())
		fi, err := os.Lstat(path)
		if err != nil || !fi.IsDir() || !scratchOwnedByUs(fi) {
			continue
		}
		lock, err := os.OpenFile(filepath.Join(path, scratchLockName), os.O_RDWR|openNoFollow, 0)
		switch {
		case err == nil:
			sweepLocked(path, lock)
			_ = lock.Close()
		case errors.Is(err, fs.ErrNotExist):
			if staleByAge(fi.ModTime()) {
				_ = os.RemoveAll(path)
			}
		}
		// any other error (not ours to open, a symlink): leave it alone
	}
}

func sweepLocked(dir string, lock *os.File) {
	if !scratchLocksSupported {
		if fi, err := lock.Stat(); err == nil && staleByAge(fi.ModTime()) {
			_ = os.RemoveAll(dir)
		}
		return
	}
	got, err := flockTry(lock)
	if err != nil || !got {
		return // held: the owner is alive
	}
	if fi, err := lock.Stat(); err != nil || time.Since(fi.ModTime()) < scratchLockGrace {
		return // just created: its owner may be about to lock it
	}
	_ = os.RemoveAll(dir) // flock is released when lock is closed
}

// staleByAge reports whether mt is more than scratchStaleAge in the past.
func staleByAge(mt time.Time) bool { return time.Since(mt) > scratchStaleAge }

// verifyPrivateDir checks that a directory MkdirTemp just made is ours and
// 0700 (the umask can only clear bits, but be explicit).
func verifyPrivateDir(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return errors.New("scratch path is not a directory")
	}
	if !ownedByUs(fi) {
		return errors.New("scratch directory is owned by another user")
	}
	return checkPrivateMode(fi)
}
