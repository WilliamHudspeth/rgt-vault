//go:build unix

package secfile

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// RGT-546 (review): every link on the way is checked, not only the folder
// named in the path and the folder of the final target.
func TestResolveLinksChecksEveryHop(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses the ownership rules under test")
	}
	root := keyDir(t)
	mk := func(parent, name string, mode os.FileMode) string {
		t.Helper()
		d := filepath.Join(parent, name)
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(d, mode); err != nil {
			t.Fatal(err)
		}
		return d
	}
	safe := mk(root, "safe", 0o700)
	key := filepath.Join(safe, "k")
	writeKey(t, key, 0o600)
	ww := mk(root, "ww", 0o777)
	safe2 := mk(root, "safe2", 0o700)

	// A plain path and a chain whose links all live in safe folders resolve.
	okLink := filepath.Join(safe2, "ok")
	if err := os.Symlink(key, okLink); err != nil {
		t.Fatal(err)
	}
	if got, err := ResolveLinks(okLink); err != nil || got != resolveReal(t, key) {
		t.Fatalf("link in a safe folder: %q, %v", got, err)
	}
	if _, err := ResolveLinks(filepath.Join(safe, "missing")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing: %v", err)
	}

	// A directory symlink living in a world-writable folder (ww/keysdir ->
	// safe), used in the middle of the path.
	if err := os.Symlink(safe, filepath.Join(ww, "keysdir")); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveLinks(filepath.Join(ww, "keysdir", "k")); !errors.Is(err, ErrInsecure) || !strings.Contains(err.Error(), "world-writable") {
		t.Errorf("directory link in a 0777 folder: %v", err)
	}
	// A chain safe2/a -> ww/b -> safe/k whose MIDDLE hop sits in a 0777 folder.
	if err := os.Symlink(key, filepath.Join(ww, "b")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(ww, "b"), filepath.Join(safe2, "a")); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveLinks(filepath.Join(safe2, "a")); !errors.Is(err, ErrInsecure) || !strings.Contains(err.Error(), "re-point") {
		t.Errorf("chain with a hop in a 0777 folder: %v", err)
	}
	// A relative link and a ".." in the target are resolved against the
	// link's folder.
	rel := filepath.Join(safe2, "rel")
	if err := os.Symlink(filepath.Join("..", "safe", "k"), rel); err != nil {
		t.Fatal(err)
	}
	if got, err := ResolveLinks(rel); err != nil || got != resolveReal(t, key) {
		t.Errorf("relative link: %q, %v", got, err)
	}
	// A loop is bounded.
	a, b := filepath.Join(safe2, "la"), filepath.Join(safe2, "lb")
	_ = os.Symlink(b, a)
	_ = os.Symlink(a, b)
	if _, err := ResolveLinks(a); err == nil || !strings.Contains(err.Error(), "symbolic links") {
		t.Errorf("link loop: %v", err)
	}

	// OpenSecret goes through the same walk: a private key reached through
	// a link in a 0777 folder is refused, and the safe chain works.
	if _, err := OpenSecret(filepath.Join(safe2, "a"), Options{}); !errors.Is(err, ErrInsecure) {
		t.Errorf("OpenSecret through a link in a 0777 folder: %v", err)
	}
	if _, err := OpenSecret(filepath.Join(ww, "keysdir", "k"), Options{}); !errors.Is(err, ErrInsecure) {
		t.Errorf("OpenSecret through a directory link in a 0777 folder: %v", err)
	}
	if b, err := OpenSecret(okLink, Options{}); err != nil || string(b) != "k\n" {
		t.Errorf("OpenSecret through a safe link: %q, %v", b, err)
	}
}

func resolveReal(t *testing.T, p string) string {
	t.Helper()
	r, err := filepath.EvalSymlinks(p)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// A root-owned sticky folder (/tmp here, the root of a Kubernetes secret
// mount in a pod) holds a link its owner made: nobody else can remove or
// re-point it, so the folder is accepted for it. A sticky folder that merely
// belongs to the user is not.
func TestResolveLinksStickyRootFolder(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses the ownership rules under test")
	}
	if !stickyRootFolder("/tmp") {
		t.Skip("/tmp is not a root-owned sticky folder here")
	}
	if err := checkDirChain("/"); err != nil {
		t.Skipf("/ does not pass the folder checks here: %v", err)
	}
	safe := keyDir(t)
	key := filepath.Join(safe, "k")
	writeKey(t, key, 0o600)

	link, err := os.MkdirTemp("/tmp", "rgt-links-")
	if err != nil {
		t.Skip(err)
	}
	defer os.RemoveAll(link)
	l := filepath.Join(link, "k")
	// link is a user-owned dir under /tmp, mode 0700 by MkdirTemp: widen it
	// to a user-owned sticky 1777 folder, which must NOT be accepted.
	if err := os.Chmod(link, 0o777|os.ModeSticky); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(key, l); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveLinks(l); !errors.Is(err, ErrInsecure) {
		t.Errorf("link in a user-owned sticky 1777 folder: %v", err)
	}
	// Directly in /tmp (root-owned, sticky), owned by us: accepted.
	direct := filepath.Join("/tmp", filepath.Base(link)+"-link")
	if err := os.Symlink(key, direct); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(direct)
	if got, err := ResolveLinks(direct); err != nil || got != resolveReal(t, key) {
		t.Errorf("link in /tmp: %q, %v", got, err)
	}
	// CheckEntryDir: a public-key-like file directly in /tmp owned by us.
	f := filepath.Join("/tmp", filepath.Base(link)+"-pub")
	if err := os.WriteFile(f, []byte("p"), 0o644); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(f)
	if err := CheckEntryDir(f); err != nil {
		t.Errorf("file in /tmp: %v", err)
	}
	// ...but OpenSecret keeps refusing a SECRET in a sticky own folder.
	s := filepath.Join("/tmp", filepath.Base(link)+"-secret")
	if err := os.WriteFile(s, []byte("p"), 0o600); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(s)
	if _, err := OpenSecret(s, Options{}); !errors.Is(err, ErrInsecure) {
		t.Errorf("secret directly in /tmp: %v", err)
	}
}
