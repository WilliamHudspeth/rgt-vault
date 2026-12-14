package providers

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// checkThrowawayKeychain is the guard of the live macOS tests (RGT-507): they
// may only ever run against a keychain file they created themselves, inside
// their own test directory, never one of the real keychains of the machine
// (the login or System keychain, or any keychain in the default search list).
// tmp is the test's own directory; real lists the real keychains' paths.
// Symlinks are resolved on both sides, so a link to the login keychain does not
// pass for a throw-away file.
func checkThrowawayKeychain(path, tmp string, real []string) error {
	if path == "" || !filepath.IsAbs(path) {
		return errors.New("keychain path must be absolute")
	}
	if !strings.HasSuffix(path, ".keychain-db") || !strings.HasPrefix(filepath.Base(path), "rgt-test-") {
		return fmt.Errorf("%q does not look like a test keychain (rgt-test-*.keychain-db)", filepath.Base(path))
	}
	resolve := func(p string) string {
		// The file may not exist yet: resolve its directory.
		dir, err := filepath.EvalSymlinks(filepath.Dir(p))
		if err != nil {
			return filepath.Clean(p)
		}
		out := filepath.Join(dir, filepath.Base(p))
		if r, err := filepath.EvalSymlinks(out); err == nil {
			return r
		}
		return out
	}
	rp, rt := resolve(path), resolve(filepath.Join(tmp, "x"))
	if filepath.Dir(rp) != filepath.Dir(rt) {
		return fmt.Errorf("%s is not inside the test directory %s", path, tmp)
	}
	for _, r := range real {
		if r == "" {
			continue
		}
		if rr := resolve(r); rr == rp || strings.TrimSuffix(rr, "-db") == strings.TrimSuffix(rp, "-db") {
			return fmt.Errorf("%s is a real keychain of this machine", path)
		}
	}
	if _, err := os.Lstat(path); err == nil {
		return fmt.Errorf("%s already exists", path)
	}
	return nil
}
