package providers

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// The on-disk state a SIGKILL used to leave inside backupFile between
// os.CreateTemp (an EMPTY "<blob>.rgt-old-*" exists) and the link, while the
// install record says "keep": nothing was renamed yet. The roll back must leave
// the blobs as they were (HIGH-1 of the PR 109 review: it renamed the empty
// "backup" over the real blob, which then never loaded again).
func TestTPMRecoveryIgnoresAnEmptyBackup(t *testing.T) {
	useScratchBase(t)
	for _, which := range []string{"priv", "pub"} {
		secret := bytes.Repeat([]byte{0x22}, 32)
		priv, pub := pairFixture(t, secret)
		run := &pairRunner{}
		p, _ := NewTPMProvider(priv, pub, WithRunner(run.Run))
		plan := "keep " + priv + "\nkeep " + pub + "\n"
		if err := os.WriteFile(p.installingPath(), []byte(plan), 0o600); err != nil {
			t.Fatal(err)
		}
		dst := priv
		if which == "pub" {
			// priv already renamed to a new blob, with a real backup (hard link)
			if err := os.Link(priv, priv+".rgt-old-111"); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(priv+".tmp", []byte("ffff:00"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(priv+".tmp", priv); err != nil {
				t.Fatal(err)
			}
			dst = pub
		}
		if err := os.WriteFile(dst+".rgt-old-222", nil, 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := p.GetMasterSecret()
		if err != nil || !bytes.Equal(got, secret) {
			pb, _ := os.ReadFile(priv)
			ub, _ := os.ReadFile(pub)
			t.Errorf("empty backup of %s: unseal after recovery: %v (priv %d bytes, pub %d bytes)", which, err, len(pb), len(ub))
		}
		for _, n := range dirNamesNoLock(t, filepath.Dir(priv)) {
			if strings.Contains(n, ".rgt-old-") || strings.Contains(n, ".rgt-install") {
				t.Errorf("%s: leftover %s", which, n)
			}
		}
	}
}

// With a blob replaced and no usable backup (an empty one, as an earlier build
// could leave) the recovery refuses, reports it, and keeps the install record.
func TestTPMRecoveryRefusesWhenNothingCanBeRestored(t *testing.T) {
	useScratchBase(t)
	priv, pub := pairFixture(t, bytes.Repeat([]byte{0x22}, 32))
	p, _ := NewTPMProvider(priv, pub, WithRunner((&pairRunner{}).Run))
	if err := os.WriteFile(p.installingPath(), []byte("keep "+priv+"\nkeep "+pub+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(priv, nil, 0o600); err != nil { // the blob is gone (empty), the backup empty
		t.Fatal(err)
	}
	if err := os.WriteFile(priv+".rgt-old-222", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := p.GetMasterSecret()
	if err == nil || !strings.Contains(err.Error(), "no usable backup") {
		t.Fatalf("got %v", err)
	}
	if _, err := os.Lstat(p.installingPath()); err != nil {
		t.Errorf("the install record was removed: %v", err)
	}
}

// backupFile never makes the backup name exist before it holds the whole blob,
// and a kill at its kill point leaves no backup at all.
func TestBackupFileNeverLeavesAnEmptyName(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "blob")
	if err := os.WriteFile(path, []byte("blob-content"), 0o600); err != nil {
		t.Fatal(err)
	}
	var atMid []string
	bak, err := backupFile(path, func() { atMid = dirNames(t, dir) }) // the kill point
	if err != nil {
		t.Fatal(err)
	}
	if len(atMid) != 1 || atMid[0] != "blob" {
		t.Fatalf("at the kill point the directory holds %v, want just the blob", atMid)
	}
	if b, _ := os.ReadFile(bak); string(b) != "blob-content" {
		t.Fatalf("backup %q", b)
	}
}

// A symlink (or a directory) named like a backup is not a backup: recovery never
// renames it over a blob.
func TestTPMRecoveryNeverRestoresANonRegularBackup(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges on Windows")
	}
	useScratchBase(t)
	dir := t.TempDir()
	priv, pub := pairFixture(t, bytes.Repeat([]byte{0x22}, 32))
	p, _ := NewTPMProvider(priv, pub, WithRunner((&pairRunner{}).Run))
	if err := os.WriteFile(p.installingPath(), []byte("keep "+priv+"\nkeep "+pub+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	evil := filepath.Join(dir, "evil")
	if err := os.WriteFile(evil, []byte("evil:00"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(evil, priv+".rgt-old-aaaa"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(pub+".rgt-old-bbbb", 0o700); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(priv)
	_, _ = p.GetMasterSecret()
	if fi, err := os.Lstat(priv); err != nil || !fi.Mode().IsRegular() {
		t.Fatalf("the private blob is now %v (%v)", fi, err)
	}
	if after, _ := os.ReadFile(priv); !bytes.Equal(after, before) {
		t.Fatalf("a non-regular backup was restored over the blob: %q", after)
	}
	if fi, err := os.Lstat(pub); err != nil || !fi.Mode().IsRegular() {
		t.Fatalf("the public blob is now %v (%v)", fi, err)
	}
}
