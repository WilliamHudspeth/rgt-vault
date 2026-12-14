//go:build unix

package providers

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The install record and the backups live in a directory that other accounts may be
// able to write to: nothing in them is trusted by its own say-so (PR 109 post-merge
// review).

// interrupted makes a real interrupted install (killed after the first rename) in
// a fresh blob directory and returns the provider, the old secret and the paths.
func interrupted(t *testing.T) (p *TPMProvider, oldSecret []byte, priv, pub string) {
	t.Helper()
	oldSecret = bytes.Repeat([]byte{0x22}, 32)
	priv, pub = pairFixture(t, oldSecret)
	p, _ = NewTPMProvider(priv, pub, WithRunner((&pairRunner{}).Run))
	p.AfterInstallStep = func(n int) {
		if n == 1 {
			panic("killed after the private blob was renamed")
		}
	}
	func() {
		defer func() { _ = recover() }()
		_ = p.CommitMasterSecret(bytes.Repeat([]byte{0x33}, 32))
	}()
	p.AfterInstallStep = nil
	return p, oldSecret, priv, pub
}

// A record planted by another account (here simulated by its owner; the real thing
// through sudo below) is not acted on: the blobs stay, the backups stay, the record
// stays, and the error says it may have been planted.
func TestTPMPlantedRecordIsNotActedOn(t *testing.T) {
	useScratchBase(t)
	p, _, priv, pub := interrupted(t)
	before := map[string]string{}
	for _, f := range []string{priv, pub} {
		b, _ := os.ReadFile(f)
		before[f] = string(b)
	}
	oldOwner := tpmFileOwner
	t.Cleanup(func() { tpmFileOwner = oldOwner })
	tpmFileOwner = func(fi os.FileInfo) (uint32, bool) {
		if strings.Contains(fi.Name(), ".rgt-install") || strings.Contains(fi.Name(), ".rgt-old-") {
			return 54321, true // a stranger wrote the record and the backups
		}
		return oldOwner(fi)
	}
	_, err := p.GetMasterSecret()
	if err == nil || !strings.Contains(err.Error(), "planted") {
		t.Fatalf("got %v", err)
	}
	for f, want := range before {
		if b, _ := os.ReadFile(f); string(b) != want {
			t.Errorf("%s changed: %q", filepath.Base(f), b)
		}
	}
	if _, serr := os.Lstat(p.installingPath()); serr != nil {
		t.Errorf("the record was removed: %v", serr)
	}
	// The same for an "installed" marker.
	_ = os.Rename(p.installingPath(), p.installedPath())
	if _, err := p.GetMasterSecret(); err == nil || !strings.Contains(err.Error(), "planted") {
		t.Fatalf("installed marker: %v", err)
	}
}

// The real thing: `nobody` plants a record and a backup pair for a secret it knows in
// a sticky world-writable blob directory owned by this account (sudo -n -u nobody).
func TestTPMPlantedRecordByAnotherAccount(t *testing.T) {
	if os.Geteuid() == 0 || exec.Command("sudo", "-n", "-u", "nobody", "true").Run() != nil {
		t.Skip("needs sudo -n -u nobody and a non-root user")
	}
	useScratchBase(t)
	root, err := os.MkdirTemp("/tmp", "rgt-planted-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(root)
	if err := os.Chmod(root, 0o755); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "sealed")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o1777); err != nil { // sticky, world-writable, ours
		t.Fatal(err)
	}
	priv, pub := filepath.Join(dir, "master_secret.priv"), filepath.Join(dir, "master_secret.pub")
	if err := pairWrite(priv, pub, bytes.Repeat([]byte{0x22}, 32)); err != nil {
		t.Fatal(err)
	}
	// Written as nobody, without a shell: tee with the content on stdin.
	plant := func(name, content string) {
		t.Helper()
		cmd := exec.Command("sudo", "-n", "-u", "nobody", "tee", filepath.Join(dir, name))
		cmd.Stdin = strings.NewReader(content)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Skipf("nobody cannot write the directory: %v %s", err, out)
		}
	}
	plant("master_secret.priv.rgt-installing", "keep "+priv+"\nkeep "+pub+"\n")
	plant("master_secret.priv.rgt-old-000", "ATTACK:00")
	plant("master_secret.pub.rgt-old-000", "ATTACK")
	defer exec.Command("sudo", "-n", "rm", "-f", filepath.Join(dir, "master_secret.priv.rgt-installing"),
		filepath.Join(dir, "master_secret.priv.rgt-old-000"), filepath.Join(dir, "master_secret.pub.rgt-old-000")).Run()
	p, _ := NewTPMProvider(priv, pub, WithRunner((&pairRunner{}).Run))
	got, err := p.GetMasterSecret()
	if err == nil {
		t.Fatalf("a record planted by another account was acted on: secret %q", got)
	}
	if b, _ := os.ReadFile(priv); !strings.Contains(string(b), ":") || strings.HasPrefix(string(b), "ATTACK") {
		t.Fatalf("the real private blob was replaced: %q", b)
	}
}

// Record lines are mapped onto the provider's OWN three blobs by file name: a line
// naming anything else (a victim elsewhere, another file in the directory) refuses the
// whole record, deletes nothing, and keeps it.
func TestTPMRecordPathEscapeIsRefused(t *testing.T) {
	useScratchBase(t)
	for _, line := range []string{
		"new %s/victim",                 // another file, outside the blob directory
		"new %[2]s/master_secret.other", // another file in the blob directory
		"keep /etc/passwd",
		"drop %[2]s/master_secret.priv", // an unknown kind
		"new",                           // malformed
	} {
		priv, pub := pairFixture(t, bytes.Repeat([]byte{0x22}, 32))
		outside := t.TempDir()
		victim := filepath.Join(outside, "victim")
		if err := os.WriteFile(victim, []byte("keep me"), 0o600); err != nil {
			t.Fatal(err)
		}
		other := filepath.Join(filepath.Dir(priv), "master_secret.other")
		_ = os.WriteFile(other, []byte("other"), 0o600)
		p, _ := NewTPMProvider(priv, pub, WithRunner((&pairRunner{}).Run))
		rec := strings.NewReplacer("%s", outside, "%[2]s", filepath.Dir(priv)).Replace(line)
		// a valid line first: nothing may be done for it either (the record is refused whole)
		if err := os.WriteFile(p.installingPath(), []byte("new "+pub+"\n"+rec+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := p.GetMasterSecret(); err == nil || !strings.Contains(err.Error(), "does not describe") {
			t.Errorf("%q: got %v", line, err)
		}
		for _, f := range []string{victim, other, pub, priv} {
			if _, err := os.Lstat(f); err != nil {
				t.Errorf("%q: %s was removed", line, filepath.Base(f))
			}
		}
		if _, err := os.Lstat(p.installingPath()); err != nil {
			t.Errorf("%q: the record was removed", line)
		}
	}
}

// The record spells absolute paths; another spelling of the same directory (a bind
// mount, a moved directory) must still recover the provider's own blobs, never the
// ones the spelled path names.
func TestTPMRecordPathSpellingDoesNotMatter(t *testing.T) {
	useScratchBase(t)
	p, oldSecret, priv, pub := interrupted(t)
	rec, _ := os.ReadFile(p.installingPath())
	dir := filepath.Dir(priv)
	// Another vault elsewhere that the spelled path would point at.
	other := t.TempDir()
	opriv, opub := filepath.Join(other, "master_secret.priv"), filepath.Join(other, "master_secret.pub")
	if err := pairWrite(opriv, opub, bytes.Repeat([]byte{0x77}, 32)); err != nil {
		t.Fatal(err)
	}
	respelled := strings.ReplaceAll(string(rec), dir, other)
	if respelled == string(rec) {
		t.Fatal("the record did not contain the blob directory")
	}
	if err := os.WriteFile(p.installingPath(), []byte(respelled), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := p.GetMasterSecret()
	if err != nil || !bytes.Equal(got, oldSecret) {
		t.Fatalf("recovery with a respelled record: %x %v", got, err)
	}
	if b, serr := os.ReadFile(opriv); serr != nil || len(b) == 0 {
		t.Fatalf("the other vault's private blob was touched: %q %v", b, serr)
	}
	if _, serr := os.Lstat(pub); serr != nil {
		t.Errorf("the provider's own public blob is gone")
	}
}

// A moved blob directory recovers from the backups that sit next to the blob.
func TestTPMRecordInAMovedDirectory(t *testing.T) {
	useScratchBase(t)
	p, oldSecret, priv, pub := interrupted(t)
	dir := filepath.Dir(priv)
	moved := dir + "-moved"
	if err := os.Rename(dir, moved); err != nil {
		t.Fatal(err)
	}
	p2, err := NewTPMProvider(filepath.Join(moved, filepath.Base(priv)), filepath.Join(moved, filepath.Base(pub)), WithRunner((&pairRunner{}).Run))
	if err != nil {
		t.Fatal(err)
	}
	_ = p
	got, err := p2.GetMasterSecret()
	if err != nil || !bytes.Equal(got, oldSecret) {
		t.Fatalf("recovery after moving the directory: %x %v", got, err)
	}
}

// The account that started an install owns the new blob but the backup may belong to
// root (blobs sealed by sudo): root-owned backups are restored, as are those of the
// blob's owner.
func TestTPMRecoveryTrustsRootOwnedBackups(t *testing.T) {
	useScratchBase(t)
	p, oldSecret, priv, _ := interrupted(t)
	oldOwner, oldEUID := tpmFileOwner, tpmEUID
	t.Cleanup(func() { tpmFileOwner, tpmEUID = oldOwner, oldEUID })
	tpmFileOwner = func(fi os.FileInfo) (uint32, bool) {
		if strings.Contains(fi.Name(), ".rgt-old-") {
			return 0, true // the blob was sealed by root: so is its hard-linked backup
		}
		return oldOwner(fi)
	}
	// the directory and the blobs in place are owned by the real user, who plays "the blob owner"
	tpmEUID = func() int { return int(mustOwner(t, filepath.Dir(priv))) }
	got, err := p.GetMasterSecret()
	if err != nil || !bytes.Equal(got, oldSecret) {
		t.Fatalf("a root-owned backup was not restored: %x %v", got, err)
	}
}

func mustOwner(t *testing.T, path string) uint32 {
	t.Helper()
	uid, ok := fileOwnerOfPath(path)
	if !ok {
		t.Fatal("no owner")
	}
	return uid
}

// alignLockOwner (root) never follows a symlink swapped into the lock path between
// looking and changing: the descriptor it opened is the file it changes.
func TestAlignLockOwnerIgnoresAPathSwap(t *testing.T) {
	dir := t.TempDir()
	priv := filepath.Join(dir, "master_secret.priv")
	if err := os.WriteFile(priv, []byte("blob"), 0o660); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(priv, 0o660)
	lock := priv + ".lock"
	if err := os.WriteFile(lock, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("t"), 0o600); err != nil {
		t.Fatal(err)
	}
	oldEUID, oldHook := tpmEUID, alignHook
	t.Cleanup(func() { tpmEUID, alignHook = oldEUID, oldHook })
	tpmEUID = func() int { return 0 } // simulated root: chown to our own ids works unprivileged
	alignHook = func() {
		_ = os.Remove(lock)
		_ = os.Symlink(target, lock) // swapped in after the lock was opened
	}
	alignLockOwner(lock, priv)
	fi, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("the swapped-in symlink's target was chmod'ed to %o", fi.Mode().Perm())
	}
}

// An immutable lock file (chattr +i) cannot be opened for writing (EPERM), and is
// locked read-only instead of failing the unseal. Needs sudo and a file system with
// attributes.
func TestTPMImmutableLockFileIsLockedReadOnly(t *testing.T) {
	if os.Geteuid() == 0 || exec.Command("sudo", "-n", "true").Run() != nil {
		t.Skip("needs sudo -n and a non-root user")
	}
	useScratchBase(t)
	priv, pub := pairFixture(t, bytes.Repeat([]byte{0x11}, 32))
	run := &pairRunner{}
	p, _ := NewTPMProvider(priv, pub, WithRunner(run.Run))
	if err := os.WriteFile(p.lockPath(), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := exec.Command("sudo", "-n", "chattr", "+i", p.lockPath()).Run(); err != nil {
		t.Skipf("chattr +i unavailable here: %v", err)
	}
	defer exec.Command("sudo", "-n", "chattr", "-i", p.lockPath()).Run()
	if _, err := p.GetMasterSecret(); err != nil {
		t.Fatalf("an immutable lock file failed the unseal: %v", err)
	}
	if run.loads != 1 {
		t.Fatalf("loads=%d", run.loads)
	}
}

// A record naming one destination twice ("keep priv" then "new priv" would restore the
// blob and then delete it) is refused whole and kept.
func TestTPMRecordNamingADestinationTwiceIsRefused(t *testing.T) {
	useScratchBase(t)
	priv, pub := pairFixture(t, bytes.Repeat([]byte{0x22}, 32))
	p, _ := NewTPMProvider(priv, pub, WithRunner((&pairRunner{}).Run))
	if err := os.WriteFile(p.installingPath(), []byte("keep "+priv+"\nnew "+priv+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := p.GetMasterSecret(); err == nil || !strings.Contains(err.Error(), "more than once") {
		t.Fatalf("got %v", err)
	}
	for _, f := range []string{priv, pub, p.installingPath()} {
		if _, err := os.Lstat(f); err != nil {
			t.Errorf("%s is gone", filepath.Base(f))
		}
	}
}

// An empty (or blank) record is refused and kept as evidence, not "recovered".
func TestTPMEmptyRecordIsRefusedAndKept(t *testing.T) {
	useScratchBase(t)
	for _, content := range []string{"", "\n\n  \n"} {
		priv, pub := pairFixture(t, bytes.Repeat([]byte{0x22}, 32))
		p, _ := NewTPMProvider(priv, pub, WithRunner((&pairRunner{}).Run))
		if err := os.WriteFile(p.installingPath(), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := p.GetMasterSecret(); err == nil || !strings.Contains(err.Error(), "is empty") {
			t.Fatalf("content %q: got %v", content, err)
		}
		if _, err := os.Lstat(p.installingPath()); err != nil {
			t.Errorf("content %q: the record was removed", content)
		}
	}
}

// Recovery fails closed: a record or marker that cannot be examined, or whose owner
// cannot be determined, is refused and kept (the marker rolls forward by existing).
func TestTPMRecordFailsClosedOnDoubt(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory modes")
	}
	useScratchBase(t)

	// owner unknown
	priv, pub := pairFixture(t, bytes.Repeat([]byte{0x22}, 32))
	p, _ := NewTPMProvider(priv, pub, WithRunner((&pairRunner{}).Run))
	if err := os.WriteFile(p.installingPath(), []byte("new "+pub+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	oldOwner := tpmFileOwner
	t.Cleanup(func() { tpmFileOwner = oldOwner })
	tpmFileOwner = func(fi os.FileInfo) (uint32, bool) {
		if strings.Contains(fi.Name(), ".rgt-install") {
			return 0, false
		}
		return oldOwner(fi)
	}
	if err := p.recoverInstallLocked(); err == nil || !strings.Contains(err.Error(), "cannot be determined") {
		t.Fatalf("unknown owner: %v", err)
	}
	if _, err := os.Lstat(pub); err != nil {
		t.Errorf("the blob was deleted on an unowned record: %v", err)
	}
	tpmFileOwner = oldOwner

	// the marker cannot be examined (unsearchable directory)
	priv, pub = pairFixture(t, bytes.Repeat([]byte{0x22}, 32))
	p, _ = NewTPMProvider(priv, pub, WithRunner((&pairRunner{}).Run))
	if err := os.WriteFile(p.installedPath(), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(priv, priv+".rgt-old-abc"); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(priv)
	if err := os.Chmod(dir, 0); err != nil {
		t.Fatal(err)
	}
	err := p.recoverInstallLocked()
	_ = os.Chmod(dir, 0o700)
	if err == nil || !strings.Contains(err.Error(), "cannot examine master_secret.priv.rgt-installed") {
		t.Fatalf("unexaminable marker: %v", err)
	}
	// and the record's own check refuses an entry it cannot examine
	if err := os.Chmod(dir, 0); err != nil {
		t.Fatal(err)
	}
	err = p.checkRecordOwner(p.installingPath())
	_ = os.Chmod(dir, 0o700)
	if err == nil || !strings.Contains(err.Error(), "cannot examine") {
		t.Fatalf("checkRecordOwner on an unexaminable record: %v", err)
	}
	if _, err := os.Lstat(p.installedPath()); err != nil {
		t.Errorf("the marker was acted on: %v", err)
	}
}

// Two destinations with the same file name (priv and pub of one name in different
// directories) cannot be told apart in a record: refused, kept.
func TestTPMRecordWithCollidingBlobNamesIsRefused(t *testing.T) {
	useScratchBase(t)
	a, b := t.TempDir(), t.TempDir()
	priv, pub := filepath.Join(a, "blob"), filepath.Join(b, "blob")
	if err := pairWrite(priv, pub, bytes.Repeat([]byte{0x22}, 32)); err != nil {
		t.Fatal(err)
	}
	p, _ := NewTPMProvider(priv, pub, WithRunner((&pairRunner{}).Run))
	if err := os.WriteFile(p.installingPath(), []byte("new "+pub+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := p.recoverInstallLocked(); err == nil || !strings.Contains(err.Error(), "same file name") {
		t.Fatalf("got %v", err)
	}
	for _, f := range []string{priv, pub, p.installingPath()} {
		if _, err := os.Lstat(f); err != nil {
			t.Errorf("%s is gone", f)
		}
	}
}

// A private blob that is a symlink (the operator's own configuration) is followed as
// before when root aligns the lock; only the lock path is not followed.
func TestAlignLockOwnerFollowsAConfiguredBlobSymlink(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real.priv")
	if err := os.WriteFile(real, []byte("blob"), 0o660); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(real, 0o660)
	priv := filepath.Join(dir, "master_secret.priv")
	if err := os.Symlink(real, priv); err != nil {
		t.Fatal(err)
	}
	lock := priv + ".lock"
	if err := os.WriteFile(lock, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	oldEUID := tpmEUID
	t.Cleanup(func() { tpmEUID = oldEUID })
	tpmEUID = func() int { return 0 }
	alignLockOwner(lock, priv)
	if fi, _ := os.Stat(lock); fi.Mode().Perm() != 0o660 {
		t.Fatalf("lock mode %o, want 660 (aligned to the blob behind the symlink)", fi.Mode().Perm())
	}
}
