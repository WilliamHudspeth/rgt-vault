//go:build unix

package captoken

import (
	"crypto/x509"
	"errors"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/secfile"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// RGT-546 (PR #72 review): a public key file is trusted only through a
// folder chain nobody else can write to (world-READABLE stays allowed), and
// a symlink to it does not get around that.
func TestPublicKeyFolderChecks(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root: ownership rules differ")
	}
	priv := testSeed("folders")
	pubDER, _ := x509.MarshalPKIXPublicKey(priv.Public())
	data := pemOf(t, "PUBLIC KEY", pubDER)

	mkdir := func(parent, name string, mode os.FileMode) string {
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
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	put := func(dir string) string {
		t.Helper()
		p := filepath.Join(dir, "harness.pub")
		if err := os.WriteFile(p, data, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}

	// World-readable folder and file: allowed.
	okDir := mkdir(root, "ok", 0o755)
	okKey := put(okDir)
	if _, err := LoadEd25519PublicKeyFile(okKey); err != nil {
		t.Fatalf("a public key in a world-readable folder: %v", err)
	}

	// Folder others can write to: refused, whatever the file's own mode.
	for _, m := range []os.FileMode{0o775, 0o777, 0o757} {
		d := mkdir(root, "bad"+m.String(), m)
		_, err := LoadEd25519PublicKeyFile(put(d))
		if !errors.Is(err, ErrValidation) || !strings.Contains(err.Error(), "writable") {
			t.Errorf("folder mode %v: %v", m, err)
		}
	}

	// An unsafe ANCESTOR is refused too.
	parent := mkdir(root, "wparent", 0o777)
	child := mkdir(parent, "inner", 0o755)
	if _, err := LoadEd25519PublicKeyFile(put(child)); !errors.Is(err, ErrValidation) || !strings.Contains(err.Error(), "ancestor") {
		t.Errorf("ancestor folder: %v", err)
	}

	// A symlink in a writable folder (re-pointable by anyone who can write
	// there) is refused even though its target is in a safe one.
	linkDir := mkdir(root, "links-bad", 0o777)
	link := filepath.Join(linkDir, "harness.pub")
	if err := os.Symlink(okKey, link); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadEd25519PublicKeyFile(link); !errors.Is(err, ErrValidation) || !strings.Contains(err.Error(), "writable") {
		t.Errorf("symlink in a writable folder: %v", err)
	}
	// A symlink in a safe folder to a key in a writable one: refused.
	badTarget := put(mkdir(root, "target-bad", 0o777))
	safeLinkDir := mkdir(root, "links-ok", 0o755)
	link2 := filepath.Join(safeLinkDir, "harness.pub")
	if err := os.Symlink(badTarget, link2); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadEd25519PublicKeyFile(link2); !errors.Is(err, ErrValidation) || !strings.Contains(err.Error(), "writable") {
		t.Errorf("symlink to a key in a writable folder: %v", err)
	}
	// A symlink in a safe folder to a key in a safe folder (a deployment
	// that points /etc/rgt-vault/harness.pub at a versioned file): allowed.
	link3 := filepath.Join(safeLinkDir, "good.pub")
	if err := os.Symlink(okKey, link3); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadEd25519PublicKeyFile(link3); err != nil {
		t.Errorf("symlink between safe folders: %v", err)
	}
}

// RGT-546 / PR #72: the private key is read like every other secret file
// (secfile.OpenSecret), so its folder chain is checked too.
func TestPrivateKeyFolderChecks(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root: ownership rules differ")
	}
	priv := testSeed("private-folders")
	path := writeKey(t, "priv", priv.Seed(), 0o600)
	if _, err := LoadEd25519PrivateKeyFile(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Dir(path), 0o770); err != nil {
		t.Fatal(err)
	}
	_, err := LoadEd25519PrivateKeyFile(path)
	if !errors.Is(err, ErrValidation) || !strings.Contains(err.Error(), "writable") {
		t.Fatalf("private key in a group-writable folder: %v", err)
	}
	// A second hard link means someone else may hold the key.
	if err := os.Chmod(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(path, path+".copy"); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadEd25519PrivateKeyFile(path); !errors.Is(err, ErrValidation) || !strings.Contains(err.Error(), "hard link") {
		t.Fatalf("hard-linked private key: %v", err)
	}
}

// RGT-546 review MED-2: a link is checked wherever it lives, not only in the
// folder named in the path or at the final target.
func TestPublicKeyEveryHopChecked(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root: ownership rules differ")
	}
	priv := testSeed("hops")
	pubDER, _ := x509.MarshalPKIXPublicKey(priv.Public())
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	mk := func(name string, mode os.FileMode) string {
		d := filepath.Join(root, name)
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(d, mode); err != nil {
			t.Fatal(err)
		}
		return d
	}
	safe, ww, safe2 := mk("safe", 0o755), mk("ww", 0o777), mk("safe2", 0o755)
	key := filepath.Join(safe, "k.pub")
	if err := os.WriteFile(key, pemOf(t, "PUBLIC KEY", pubDER), 0o644); err != nil {
		t.Fatal(err)
	}
	// ww/keysdir -> safe: a directory link in a 0777 folder, in the middle.
	if err := os.Symlink(safe, filepath.Join(ww, "keysdir")); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadEd25519PublicKeyFile(filepath.Join(ww, "keysdir", "k.pub")); !errors.Is(err, ErrValidation) || !strings.Contains(err.Error(), "writable") {
		t.Errorf("directory link in a 0777 folder: %v", err)
	}
	// safe2/a.pub -> ww/b -> safe/k.pub: the middle hop sits in a 0777 folder.
	if err := os.Symlink(key, filepath.Join(ww, "b")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(ww, "b"), filepath.Join(safe2, "a.pub")); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadEd25519PublicKeyFile(filepath.Join(safe2, "a.pub")); !errors.Is(err, ErrValidation) || !strings.Contains(err.Error(), "re-point") {
		t.Errorf("chain with a hop in a 0777 folder: %v", err)
	}
	// The same chain with every hop in a safe folder loads.
	if err := os.Symlink(key, filepath.Join(safe2, "c.pub")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(safe2, "c.pub"), filepath.Join(safe2, "d.pub")); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadEd25519PublicKeyFile(filepath.Join(safe2, "d.pub")); err != nil {
		t.Errorf("chain in safe folders: %v", err)
	}
}

// RGT-546 review MED-1: the root of a Kubernetes/Docker secret mount is a
// root-owned sticky (1777) folder holding links and files owned by root (or,
// here, by us). The public key there loads: nobody else can replace it. /tmp
// is such a folder. A sticky folder that is only the user's own does not
// qualify, and neither does a plain 0777 one.
func TestPublicKeyInRootOwnedStickyFolder(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root: ownership rules differ")
	}
	fi, err := os.Lstat("/tmp")
	if err != nil || fi.Mode()&os.ModeSticky == 0 || fi.Mode().Perm()&0o002 == 0 {
		t.Skip("/tmp is not a world-writable sticky folder here")
	}
	if err := secfile.CheckDir("/"); err != nil {
		t.Skipf("/ does not pass the folder checks: %v", err)
	}
	priv := testSeed("sticky")
	pubDER, _ := x509.MarshalPKIXPublicKey(priv.Public())
	data := pemOf(t, "PUBLIC KEY", pubDER)

	// ..data-style layout: /tmp/<mount>/ is the real data dir, /tmp/<name>
	// the link a pod would see, both made by us.
	real := t.TempDir()
	if err := os.Chmod(real, 0o755); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(real, "k.pub")
	if err := os.WriteFile(key, data, 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join("/tmp", filepath.Base(real)+".pub")
	if err := os.Symlink(key, link); err != nil {
		t.Skip(err)
	}
	defer os.Remove(link)
	if _, err := LoadEd25519PublicKeyFile(link); err != nil {
		t.Errorf("link in a root-owned sticky folder: %v", err)
	}
	direct := filepath.Join("/tmp", filepath.Base(real)+".direct.pub")
	if err := os.WriteFile(direct, data, 0o644); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(direct)
	if _, err := LoadEd25519PublicKeyFile(direct); err != nil {
		t.Errorf("file in a root-owned sticky folder: %v", err)
	}
	// A user-owned 1777 folder is not a mount root.
	mine := t.TempDir()
	if err := os.Chmod(mine, 0o777|os.ModeSticky); err != nil {
		t.Fatal(err)
	}
	mineKey := filepath.Join(mine, "k.pub")
	if err := os.WriteFile(mineKey, data, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadEd25519PublicKeyFile(mineKey); !errors.Is(err, ErrValidation) {
		t.Errorf("file in a user-owned sticky folder: %v", err)
	}
}

// RGT-546 review: the (already resolved) public key file is opened without
// following a symlink that appears at the last component.
func TestReadKeyFileDoesNotFollowSymlink(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "t")
	if err := os.WriteFile(target, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "l")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := readKeyFile(link, 0o022); !errors.Is(err, ErrValidation) {
		t.Fatalf("readKeyFile through a symlink: %v", err)
	}
	if _, err := readKeyFile(target, 0o022); err != nil {
		t.Fatalf("readKeyFile of a regular file: %v", err)
	}
}
