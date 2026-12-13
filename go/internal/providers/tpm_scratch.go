package providers

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// RGT-518: the plaintext master secret (the tpm2_unseal -o target, and the
// plaintext handed to tpm2_create when sealing) must not be written to a
// journaling, copy-on-write or flash-backed file system, where overwrite-then-
// unlink does not guarantee the blocks are gone. It goes to a 0700 directory on
// a tmpfs: $XDG_RUNTIME_DIR (0700 per user, tmpfs) or /dev/shm.
//
// When no such directory is usable the old location (beside the sealed blobs)
// is used ONLY with a loud warning on stderr, or not at all when
// VAULT_TPM_REQUIRE_TMPFS=1 (fail closed). The blobs themselves are encrypted
// and stay where they are: RotateMasterSecret's own scratch directory
// (".rgt-rotate-*") holds only the new blobs and must stay beside the old ones
// for the atomic rename.

// EnvTPMRequireTmpfs makes unseal and seal refuse to run when no tmpfs scratch
// directory is available, instead of falling back to the blob directory.
const EnvTPMRequireTmpfs = "VAULT_TPM_REQUIRE_TMPFS"

const (
	// scratchPrefix names a scratch directory on a tmpfs: "rgt-tpm-<pid>-<random>".
	scratchPrefix = "rgt-tpm-"
	// diskScratchPrefix is the same beside the blobs (hidden): ".rgt-tpm-<pid>-<random>".
	diskScratchPrefix = ".rgt-tpm-"
	// A scratch directory of a process that is gone, or older than this (a
	// tpm2 call is bounded by commandTimeout, five of them by 5 minutes), is
	// stale: a killed process never ran its deferred clean-up.
	scratchStaleAge = 15 * time.Minute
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

// newTPMScratch creates a private (0700) directory for plaintext and returns
// its path. blobDir is the fallback parent. The caller removes it with
// removeScratch (deferred, so a panic cleans up too); one a killed process
// leaves behind is removed by the sweep at the start of the next call.
func newTPMScratch(blobDir string) (string, error) {
	var why []string
	for _, base := range scratchBases() {
		if err := scratchBaseOK(base); err != nil {
			why = append(why, fmt.Sprintf("%s: %v", base, err))
			continue
		}
		sweepScratch(base, scratchPrefix)
		dir, err := os.MkdirTemp(base, scratchPrefix+strconv.Itoa(os.Getpid())+"-")
		if err != nil {
			why = append(why, fmt.Sprintf("%s: %v", base, err))
			continue
		}
		if err := verifyPrivateDir(dir); err != nil {
			_ = os.RemoveAll(dir)
			why = append(why, fmt.Sprintf("%s: %v", base, err))
			continue
		}
		return dir, nil
	}
	reason := strings.Join(why, "; ")
	if os.Getenv(EnvTPMRequireTmpfs) == "1" {
		return "", fmt.Errorf("%w: no tmpfs scratch directory for the unsealed secret (%s) and %s=1 forbids the on-disk fallback",
			ErrTPM, reason, EnvTPMRequireTmpfs)
	}
	if warnedDiskScratch.CompareAndSwap(false, true) {
		tpmWarn("WARNING: no tmpfs scratch directory (" + reason + "): the TPM master secret is written to a file " +
			"beside the sealed blobs in " + blobDir + ", on a file system that may keep its blocks after the file is " +
			"deleted. Provide $XDG_RUNTIME_DIR or /dev/shm, or set " + EnvTPMRequireTmpfs + "=1 to refuse.")
	}
	sweepScratch(blobDir, diskScratchPrefix)
	dir, err := os.MkdirTemp(blobDir, diskScratchPrefix+strconv.Itoa(os.Getpid())+"-")
	if err != nil {
		return "", fmt.Errorf("%w: cannot create unseal scratch directory: %w", ErrTPM, err)
	}
	return dir, nil
}

// removeScratch overwrites every file in a scratch directory with zeros, then
// removes the directory. Best effort; safe on a directory that is already gone.
func removeScratch(dir string) {
	if dir == "" {
		return
	}
	if ents, err := os.ReadDir(dir); err == nil {
		for _, e := range ents {
			zeroAndRemove(filepath.Join(dir, e.Name()))
		}
	}
	_ = os.RemoveAll(dir)
}

// sweepScratch removes the stale scratch directories (prefix, parent) a killed
// process left behind: directories we own whose process is gone, or that are
// older than scratchStaleAge. A live process's directory is never touched.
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
		if err != nil || !fi.IsDir() || !ownedByUs(fi) {
			continue
		}
		pid := 0
		if p, _, ok := strings.Cut(strings.TrimPrefix(e.Name(), prefix), "-"); ok {
			pid, _ = strconv.Atoi(p)
		}
		if pid == os.Getpid() {
			continue
		}
		dead := pid > 0 && !processAlive(pid)
		if dead || time.Since(fi.ModTime()) > scratchStaleAge {
			removeScratch(path)
		}
	}
}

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
