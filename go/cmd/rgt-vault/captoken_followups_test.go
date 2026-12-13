package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/captoken"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/secfile"
)

// RGT-546 (PR #72 review): when the public key cannot be written, keygen
// removes the private key it had just created, so a rerun is not refused
// over a lone private key.
func TestCapTokenKeygenCleansUpAfterPublicWriteFailure(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs a directory the user cannot write to (POSIX modes, non-root)")
	}
	isolateEnv(t)
	dir := privateDir(t)
	roDir := filepath.Join(dir, "ro")
	if err := os.Mkdir(roDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(roDir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(roDir, 0o755) })
	priv, pub := filepath.Join(dir, "a.key"), filepath.Join(roDir, "a.pub")
	code, out, stderr := runCLI(t, "", "captoken", "keygen", "--out-private", priv, "--out-public", pub)
	if code == 0 || !strings.Contains(stderr, "writing public key") {
		t.Fatalf("keygen into a read-only directory: %d %q %q", code, out, stderr)
	}
	if _, err := os.Lstat(priv); !os.IsNotExist(err) {
		t.Fatalf("the private key was left behind after the public key could not be written: %v", err)
	}
	// With the directory writable again the same command works (no lone key).
	if err := os.Chmod(roDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := runCLI(t, "", "captoken", "keygen", "--out-private", priv, "--out-public", pub); code != 0 {
		t.Fatalf("rerun: %d %q", code, stderr)
	}
}

// RGT-546: keygen killed between its two writes leaves only the private key.
// A rerun says how to recover, and --resume writes the public key from it
// without touching the private key or overwriting anything.
func TestCapTokenKeygenResume(t *testing.T) {
	isolateEnv(t)
	dir := privateDir(t)
	priv, pub := keygen(t, dir, "a")
	want := mustRead(t, pub)
	before := mustRead(t, priv)
	if err := os.Remove(pub); err != nil { // the kill
		t.Fatal(err)
	}

	code, _, stderr := runCLI(t, "", "captoken", "keygen", "--out-private", priv, "--out-public", pub)
	if code == 0 || !strings.Contains(stderr, "--resume") || !strings.Contains(stderr, "interrupted keygen") {
		t.Fatalf("rerun after an interrupted keygen: %d %q", code, stderr)
	}
	if _, err := os.Lstat(pub); !os.IsNotExist(err) {
		t.Fatal("a refused keygen wrote the public key")
	}

	code, out, stderr := runCLI(t, "", "captoken", "keygen", "--resume", "--out-private", priv, "--out-public", pub)
	if code != 0 || !strings.Contains(out, "key id") {
		t.Fatalf("--resume: %d %q %q", code, out, stderr)
	}
	if got := mustRead(t, pub); string(got) != string(want) {
		t.Fatalf("the resumed public key differs from the original:\n%s\n%s", got, want)
	}
	if string(mustRead(t, priv)) != string(before) {
		t.Fatal("--resume changed the private key")
	}

	// Nothing to resume / nothing to overwrite.
	if code, _, stderr := runCLI(t, "", "captoken", "keygen", "--resume", "--out-private", priv, "--out-public", pub); code == 0 || !strings.Contains(stderr, "already exists") {
		t.Errorf("--resume over an existing public key: %d %q", code, stderr)
	}
	if code, _, stderr := runCLI(t, "", "captoken", "keygen", "--resume", "--out-private", filepath.Join(dir, "none.key"), "--out-public", filepath.Join(dir, "none.pub")); code == 0 || !strings.Contains(stderr, "nothing to resume") {
		t.Errorf("--resume without a private key: %d %q", code, stderr)
	}
	// A private key that does not pass the checks is not turned into a public key.
	if runtime.GOOS != "windows" {
		p2, pub2 := keygen(t, privateDir(t), "b")
		_ = os.Remove(pub2)
		if err := os.Chmod(p2, 0o644); err != nil {
			t.Fatal(err)
		}
		if code, _, _ := runCLI(t, "", "captoken", "keygen", "--resume", "--out-private", p2, "--out-public", pub2); code == 0 {
			t.Error("--resume read a world-readable private key")
		}
		if _, err := os.Lstat(pub2); !os.IsNotExist(err) {
			t.Error("--resume wrote a public key from a refused private key")
		}
	}
}

// RGT-546 review LOW-2: a folder that serve/mint would refuse for the public
// key (group-writable under umask 002) is reported BEFORE anything is
// written, so no private key is left behind and a rerun is not refused
// because "both files exist".
func TestCapTokenKeygenChecksPublicFolderFirst(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("POSIX modes, non-root")
	}
	isolateEnv(t)
	dir := privateDir(t)
	gw := filepath.Join(dir, "gw")
	if err := os.Mkdir(gw, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(gw, 0o775); err != nil {
		t.Fatal(err)
	}
	priv, pub := filepath.Join(dir, "a.key"), filepath.Join(gw, "a.pub")
	code, _, stderr := runCLI(t, "", "captoken", "keygen", "--out-private", priv, "--out-public", pub)
	if code == 0 || !strings.Contains(stderr, "nothing was created") || !strings.Contains(stderr, "group-writable") {
		t.Fatalf("keygen into a group-writable folder: %d %q", code, stderr)
	}
	for _, p := range []string{priv, pub} {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Fatalf("%s was written before the folder check: %v", p, err)
		}
	}
	// A not-yet-existing subfolder of a safe folder is fine.
	if err := os.Chmod(gw, 0o700); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := runCLI(t, "", "captoken", "keygen", "--out-private", priv, "--out-public", filepath.Join(gw, "new", "a.pub")); code != 0 {
		t.Fatalf("keygen into a safe folder: %d %q", code, stderr)
	}
}

// RGT-546 review LOW-2: `init --harness-key-file` in such a folder says so up
// front and creates nothing (it used to write the key and let serve refuse it).
func TestInitHarnessKeyFolderCheckedFirst(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("POSIX modes, non-root")
	}
	e := newVaultEnv(t)
	gw := filepath.Join(e.dir, "gw")
	if err := os.Mkdir(gw, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(gw, 0o775); err != nil {
		t.Fatal(err)
	}
	hk := filepath.Join(gw, "harness.key")
	code, _, stderr := runCLI(t, "", e.args(e.initArgs("--harness-key-file", hk)...)...)
	if code == 0 || !strings.Contains(stderr, "serve would refuse") || !strings.Contains(stderr, "nothing was created") {
		t.Fatalf("init into a group-writable folder: %d %q", code, stderr)
	}
	if _, err := os.Lstat(hk); !os.IsNotExist(err) {
		t.Fatalf("harness key written: %v", err)
	}
	if _, err := os.Stat(e.db); !os.IsNotExist(err) {
		t.Fatalf("the vault was created before the harness key folder was checked: %v", err)
	}
}

// stickyTmp skips unless /tmp is a world-writable sticky folder owned by root
// and returns a unique, not yet existing folder name inside it.
func stickyTmpSubdir(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("POSIX modes, non-root")
	}
	fi, err := os.Lstat("/tmp")
	if err != nil || fi.Mode()&os.ModeSticky == 0 || fi.Mode().Perm()&0o002 == 0 {
		t.Skip("/tmp is not a world-writable sticky folder here")
	}
	d := filepath.Join("/tmp", "rgt-new-"+filepath.Base(t.TempDir()))
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	return d
}

// RGT-546 review LOW-2: a NEW folder under a shared root-owned sticky parent
// such as /tmp is fine (serve accepts a key in a new 0700 folder there); the
// check must not refuse it with advice to chmod /tmp.
func TestKeyFoldersNewUnderStickyTmp(t *testing.T) {
	d := stickyTmpSubdir(t)
	e := newVaultEnv(t)
	hk := filepath.Join(d, "harness.key")
	if code, _, stderr := runCLI(t, "", e.args(e.initArgs("--harness-key-file", hk)...)...); code != 0 {
		t.Fatalf("init --harness-key-file in a new folder under /tmp: %d %q", code, stderr)
	}
	if _, err := os.Stat(hk); err != nil {
		t.Fatal(err)
	}
	// serve's loader accepts it.
	if _, err := secfile.OpenSecret(hk, secfile.Options{}); err != nil {
		t.Fatalf("serve would refuse the key: %v", err)
	}
	isolateEnv(t)
	d2 := d + "-pub"
	t.Cleanup(func() { _ = os.RemoveAll(d2) })
	priv, pub := filepath.Join(privateDir(t), "a.key"), filepath.Join(d2, "a.pub")
	if code, _, stderr := runCLI(t, "", "captoken", "keygen", "--out-private", priv, "--out-public", pub); code != 0 {
		t.Fatalf("keygen --out-public in a new folder under /tmp: %d %q", code, stderr)
	}
}

// RGT-546 review LOW-3: a link in a group-writable folder is a hop whoever is
// in the group can re-point, even if it points at a 0700 folder. The checks
// before writing look at it, so nothing is created on refusal.
func TestKeyFoldersThroughUnsafeLinkRefusedFirst(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("POSIX modes, non-root")
	}
	e := newVaultEnv(t)
	gw := filepath.Join(e.dir, "gw2")
	safe := filepath.Join(e.dir, "safe")
	for _, d := range []string{gw, safe} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(gw, 0o775); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(gw, "link")
	if err := os.Symlink(safe, link); err != nil {
		t.Fatal(err)
	}

	hk := filepath.Join(link, "harness.key")
	code, _, stderr := runCLI(t, "", e.args(e.initArgs("--harness-key-file", hk)...)...)
	if code == 0 || !strings.Contains(stderr, "nothing was created") {
		t.Fatalf("init through a link in a group-writable folder: %d %q", code, stderr)
	}
	if _, err := os.Lstat(filepath.Join(safe, "harness.key")); !os.IsNotExist(err) {
		t.Fatalf("the harness key was written: %v", err)
	}

	priv, pub := filepath.Join(e.dir, "a.key"), filepath.Join(link, "pub.pem")
	code, _, stderr = runCLI(t, "", "captoken", "keygen", "--out-private", priv, "--out-public", pub)
	if code == 0 || !strings.Contains(stderr, "nothing was created") {
		t.Fatalf("keygen through a link in a group-writable folder: %d %q", code, stderr)
	}
	for _, p := range []string{priv, filepath.Join(safe, "pub.pem")} {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Fatalf("%s was written before the check: %v", p, err)
		}
	}
}

// Kilo: a bare file name checks the working directory, and the refusal names
// it (absolute), not ".".
func TestInitHarnessKeyBareFileNameNamesTheFolder(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("POSIX modes, non-root")
	}
	e := newVaultEnv(t)
	gw := filepath.Join(e.dir, "cwd")
	if err := os.Mkdir(gw, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(gw, 0o775); err != nil {
		t.Fatal(err)
	}
	old, _ := os.Getwd()
	if err := os.Chdir(gw); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(old) })
	code, _, stderr := runCLI(t, "", e.args(e.initArgs("--harness-key-file", "keyfile")...)...)
	real, _ := filepath.EvalSymlinks(gw)
	if code == 0 || !strings.Contains(stderr, "the folder "+real) || !strings.Contains(stderr, "nothing was created") {
		t.Fatalf("init with a bare key file name in a group-writable cwd: %d %q", code, stderr)
	}
	if _, err := os.Lstat(filepath.Join(gw, "keyfile")); !os.IsNotExist(err) {
		t.Fatalf("the key was written: %v", err)
	}
}

// Kilo: keygen's check before writing uses the SAME rule as the loader that
// reads the public key back: a public key directly in a root-owned sticky
// folder (/tmp) that you own is accepted by serve, so keygen must not refuse it.
func TestKeygenPublicKeyInStickyTmpMatchesLoader(t *testing.T) {
	d := stickyTmpSubdir(t) // only used for the unique name and cleanup
	isolateEnv(t)
	pub := d + ".pub"
	t.Cleanup(func() { _ = os.Remove(pub) })
	priv := filepath.Join(privateDir(t), "a.key")
	if code, _, stderr := runCLI(t, "", "captoken", "keygen", "--out-private", priv, "--out-public", pub); code != 0 {
		t.Fatalf("keygen --out-public directly in /tmp: %d %q", code, stderr)
	}
	if _, err := captoken.LoadEd25519PublicKeyFile(pub); err != nil {
		t.Fatalf("the loader refuses what keygen wrote: %v", err)
	}
}

// Kilo: mint reads the HMAC key with the same bound as serve
// (captoken.MaxHMACKeyFile): exactly that size is read, one byte more refused.
func TestMintHMACKeyFileBound(t *testing.T) {
	isolateEnv(t)
	dir := privateDir(t)
	for _, c := range []struct {
		n  int
		ok bool
	}{{captoken.MaxHMACKeyFile, true}, {captoken.MaxHMACKeyFile + 1, false}} {
		p := filepath.Join(dir, "hk")
		_ = os.Remove(p)
		if err := secfile.CreateSecret(p, []byte(strings.Repeat("a", c.n))); err != nil {
			t.Fatal(err)
		}
		code, out, stderr := runCLI(t, "", "captoken", "mint", "--hmac-key-file", p, "--agent", "a", "--capability", "c")
		if (code == 0) != c.ok || (!c.ok && (out != "" || !strings.Contains(stderr, "too large"))) {
			t.Errorf("mint with a %d-byte key: exit %d out %q err %q", c.n, code, out, stderr)
		}
	}
}
