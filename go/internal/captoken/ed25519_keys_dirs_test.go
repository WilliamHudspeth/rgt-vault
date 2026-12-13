//go:build unix

package captoken

import (
	"crypto/x509"
	"errors"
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
