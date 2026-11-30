//go:build unix

package server

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/hooks"
)

// Every kind of thing at the freeze path freezes, and every lstat error
// other than "does not exist" freezes too (fail closed). Adopted from the
// RGT-540 review.
func TestReview540_FreezeFileKinds(t *testing.T) {
	d := t.TempDir()
	file := filepath.Join(d, "regular")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(d, "dir")
	_ = os.Mkdir(dir, 0o700)
	fifo := filepath.Join(d, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	dangling := filepath.Join(d, "dangling")
	_ = os.Symlink(filepath.Join(d, "nowhere"), dangling)
	loopA, loopB := filepath.Join(d, "la"), filepath.Join(d, "lb")
	_ = os.Symlink(loopB, loopA)
	_ = os.Symlink(loopA, loopB)
	for name, p := range map[string]string{
		"regular": file, "dir": dir, "fifo": fifo, "dangling symlink": dangling, "symlink loop": loopA,
		"ELOOP in parent": filepath.Join(loopA, "freeze"),
		"ENOTDIR parent":  filepath.Join(file, "freeze"),
		"ENAMETOOLONG":    filepath.Join(d, strings.Repeat("a", 300)),
	} {
		if !hooks.FreezeFileAsserted(p) {
			t.Errorf("%s: not frozen (fail open)", name)
		}
	}
	if hooks.FreezeFileAsserted(filepath.Join(d, "absent")) {
		t.Error("an absent file freezes")
	}
}

// L-2 (Unix): a directory other users can write to is refused, and
// accepted with a warning under --allow-writable-freeze-dir. The error text
// speaks of the freeze file, not a key.
func TestFreezeDirMustBePrivate(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root: ownership checks do not apply")
	}
	shared := privateDir(t)
	if err := os.Chmod(shared, 0o777); err != nil {
		t.Fatal(err)
	}
	_, err := openFreezeStack(t, filepath.Join(shared, "freeze"), false)
	if err == nil || !strings.Contains(err.Error(), "--allow-writable-freeze-dir") ||
		strings.Contains(err.Error(), "key") || strings.Contains(err.Error(), "insecure secret file") {
		t.Fatalf("world-writable directory: %v", err)
	}
	s, err := openFreezeStack(t, filepath.Join(shared, "freeze"), true)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, w := range s.PolicyWarnings {
		found = found || strings.Contains(w, "--allow-writable-freeze-dir")
	}
	if !found {
		t.Fatalf("no warning with the override: %v", s.PolicyWarnings)
	}
}

// MED-2: a symlinked directory in a directory others can write to is
// refused; when accepted (private link location), the server watches the
// RESOLVED path, so retargeting the link cannot lift the freeze.
func TestFreezeDirSymlinks(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root: ownership checks do not apply")
	}
	root := privateDir(t)
	target := filepath.Join(root, "target")
	other := filepath.Join(root, "other")
	for _, d := range []string{target, other} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	// 1. The link sits in a world-writable directory: refused.
	gw := filepath.Join(root, "gw")
	if err := os.Mkdir(gw, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(gw, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(gw, "link")); err != nil {
		t.Fatal(err)
	}
	if _, err := openFreezeStack(t, filepath.Join(gw, "link", "freeze"), false); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("symlink in a world-writable directory: %v", err)
	}

	// 1b. Two hops: a link in a private directory that points at a link in
	// the world-writable one (round-3 MED-1). Refused too.
	if err := os.Symlink(filepath.Join(gw, "link"), filepath.Join(root, "plink")); err != nil {
		t.Fatal(err)
	}
	if _, err := openFreezeStack(t, filepath.Join(root, "plink", "freeze"), false); err == nil ||
		!strings.Contains(err.Error(), filepath.Join(gw, "link")) {
		t.Fatalf("two-hop symlink through a world-writable directory: %v", err)
	}
	// A relative two-hop chain too.
	if err := os.Symlink(filepath.Join("gw", "link"), filepath.Join(root, "rlink")); err != nil {
		t.Fatal(err)
	}
	if _, err := openFreezeStack(t, filepath.Join(root, "rlink", "freeze"), false); err == nil {
		t.Fatal("relative two-hop symlink through a world-writable directory accepted")
	}
	// A symlink loop is an error, not a hang.
	if err := os.Symlink(filepath.Join(root, "loopb"), filepath.Join(root, "loopa")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "loopa"), filepath.Join(root, "loopb")); err != nil {
		t.Fatal(err)
	}
	if _, err := openFreezeStack(t, filepath.Join(root, "loopa", "freeze"), true); err == nil {
		t.Fatal("a symlink loop was accepted")
	}

	// 2. A link in a private directory is accepted and resolved once.
	link := filepath.Join(root, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	s, err := openFreezeStack(t, filepath.Join(link, "freeze"), false)
	if err != nil {
		t.Fatal(err)
	}
	rt, _ := filepath.EvalSymlinks(target)
	if got := s.Freeze.FreezeFile(); got != filepath.Join(rt, "freeze") {
		t.Fatalf("watched %q, want %q", got, filepath.Join(rt, "freeze"))
	}
	if err := os.WriteFile(filepath.Join(link, "freeze"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if !s.Freeze.Frozen() {
		t.Fatal("not frozen")
	}
	// Retarget the link to an empty directory: still frozen (the server
	// watches the resolved path, where the file still is).
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, link); err != nil {
		t.Fatal(err)
	}
	if !s.Freeze.Frozen() {
		t.Fatal("retargeting the directory symlink lifted the freeze")
	}

	// 3. The freeze file itself may be any entry: a symlink to an existing
	// file freezes too.
	s2, err := openFreezeStack(t, filepath.Join(other, "freeze"), false)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(target, "freeze"), filepath.Join(other, "freeze")); err != nil {
		t.Fatal(err)
	}
	if !s2.Freeze.Frozen() {
		t.Fatal("a symlink as the freeze file did not freeze")
	}
}
