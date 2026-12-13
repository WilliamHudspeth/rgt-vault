package providers

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/secfile"
)

// orphanSuffix is what secfile.ReplaceSecret appends: "tmp-" and 8 random
// bytes in hex. Anything else with the same prefix (the temp file of a sibling
// key named "<key>.tmp-...") is not ours.
var orphanSuffix = regexp.MustCompile(`^[0-9a-f]{16}$`)

// CleanOrphans removes the temp files a process killed in the middle of
// [secfile.ReplaceSecret] leaves beside the key file (RGT-562):
// ".<key>.tmp-<hex>" (the new key) and ".<key>.prev.vault-id.tmp-<hex>" (the
// owner record of <key>.prev). They are secrets-at-rest litter: the first is a
// complete copy of a master key.
//
// It runs once per open, under <key>.lock, and removes a file only if
//   - it is a regular file (never a symlink) owned by the current user,
//   - its modification time is before the moment the lock was acquired: a
//     temp file a live process is writing was created while it held the lock
//     or, for the owner record, just before taking it, and is newer than this
//     call's lock, and
//   - nothing holds the lock: a rotation in progress (its temp files are live)
//     makes this a no-op, as does a key directory that does not exist yet.
//
// It never fails an open: any problem skips the cleanup. It returns the number
// of files removed.
func (p *FileProvider) CleanOrphans() int {
	if p.path == "" {
		return 0
	}
	dir := filepath.Dir(p.path)
	if fi, err := os.Lstat(dir); err != nil || !fi.IsDir() {
		return 0
	}
	if _, err := os.Lstat(p.path); err != nil {
		return 0 // no key file (yet): nothing of ours can be orphaned
	}
	if p.held != nil {
		return 0 // this process is rotating: its temp files are live
	}
	unlock, err := secfile.TryLock(LockPath(p.path), 0)
	if err != nil {
		return 0 // locked elsewhere (a rotation in progress), or unusable
	}
	defer unlock()
	cutoff := time.Now() // the lock is ours from here on
	base := filepath.Base(p.path)
	prefixes := []string{"." + base + ".tmp-", "." + base + ".prev.vault-id.tmp-"}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	removed := 0
	for _, e := range ents {
		name := e.Name()
		match := false
		for _, pre := range prefixes {
			if rest, ok := strings.CutPrefix(name, pre); ok && orphanSuffix.MatchString(rest) {
				match = true
			}
		}
		if !match {
			continue
		}
		path := filepath.Join(dir, name)
		fi, err := os.Lstat(path)
		if err != nil || !fi.Mode().IsRegular() || !ownedByUs(fi) || !fi.ModTime().Before(cutoff) {
			continue
		}
		if err := os.Remove(path); err == nil || errors.Is(err, os.ErrNotExist) {
			removed++
		}
	}
	return removed
}
