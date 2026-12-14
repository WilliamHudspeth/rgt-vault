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
	_, err := p.GetMasterSecret()
	if err == nil || !strings.Contains(err.Error(), "is kept") {
		t.Fatalf("recovery with only untrustworthy backups must refuse and keep the record: %v", err)
	}
	if _, serr := os.Lstat(p.installingPath()); serr != nil {
		t.Fatalf("the install record was dropped: %v", serr)
	}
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

// A rollback whose backups are all REJECTED (here: foreign-owned, simulated) must
// not be declared done: the blob in place is the new one. The record stays, the
// blob is untouched, and the error says what to do (review R1/R2 of PR 109).
func TestTPMRecoveryKeepsTheRecordWhenAllBackupsAreRejected(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no Unix ownership")
	}
	useScratchBase(t)
	priv, pub := pairFixture(t, bytes.Repeat([]byte{0x22}, 32))
	p, _ := NewTPMProvider(priv, pub, WithRunner((&pairRunner{}).Run))
	if err := os.Link(priv, priv+".rgt-old-abc"); err != nil { // the real backup (hard link)
		t.Fatal(err)
	}
	if err := os.WriteFile(priv+".tmp", []byte("ffff:00"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(priv+".tmp", priv); err != nil { // priv is the NEW blob now
		t.Fatal(err)
	}
	if err := os.WriteFile(p.installingPath(), []byte("keep "+priv+"\nkeep "+pub+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	oldOwner, oldEUID := tpmFileOwner, tpmEUID
	t.Cleanup(func() { tpmFileOwner, tpmEUID = oldOwner, oldEUID })
	realOwner := oldOwner
	tpmFileOwner = func(fi os.FileInfo) (uint32, bool) {
		if strings.Contains(fi.Name(), ".rgt-old-") {
			return 54321, true // a stranger's file
		}
		return realOwner(fi)
	}
	_, err := p.GetMasterSecret()
	if err == nil || !strings.Contains(err.Error(), "is kept") {
		t.Fatalf("got %v", err)
	}
	if _, serr := os.Lstat(p.installingPath()); serr != nil {
		t.Fatalf("the record was dropped: %v", serr)
	}
	if _, serr := os.Lstat(priv + ".rgt-old-abc"); serr != nil {
		t.Fatalf("the backup was removed: %v", serr)
	}
	if b, _ := os.ReadFile(priv); string(b) != "ffff:00" {
		t.Fatalf("the blob was changed: %q", b)
	}

	// The same backup owned by the blob directory's owner (root recovering the
	// service account's install, simulated by making the directory the stranger's) is restored.
	oldDirOwner := tpmFileOwner
	tpmFileOwner = func(fi os.FileInfo) (uint32, bool) {
		if strings.Contains(fi.Name(), ".rgt-old-") || fi.IsDir() {
			return 54321, true
		}
		return realOwner(fi)
	}
	t.Cleanup(func() { tpmFileOwner = oldDirOwner })
	if _, err := p.GetMasterSecret(); err != nil {
		t.Fatalf("backup owned by the directory's owner: %v", err)
	}
	if b, _ := os.ReadFile(priv); string(b) == "ffff:00" {
		t.Fatal("the old blob was not restored")
	}
}

// Group-writable blobs (0664, Python's seal under umask 002) are backed up by a
// hard link of the same mode and are restored: the mode is not a reason to refuse.
func TestTPMRecoveryRestoresGroupWritableBackups(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no Unix modes")
	}
	useScratchBase(t)
	secret := bytes.Repeat([]byte{0x22}, 32)
	for _, mode := range []os.FileMode{0o664, 0o640, 0o600} {
		priv, pub := pairFixture(t, secret)
		for _, f := range []string{priv, pub} {
			if err := os.Chmod(f, mode); err != nil {
				t.Fatal(err)
			}
		}
		p, _ := NewTPMProvider(priv, pub, WithRunner((&pairRunner{}).Run))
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
		got, err := p.GetMasterSecret()
		if err != nil || !bytes.Equal(got, secret) {
			t.Errorf("mode %o: recovery after a kill at install1: %x %v", mode, got, err)
		}
	}
}

// An unlocked load (the lock cannot be used by this account) refuses while an
// install is recorded: the locked path of another account would roll it back.
func TestTPMUnlockedLoadRefusesWhileAnInstallIsRecorded(t *testing.T) {
	if os.Geteuid() == 0 || runtime.GOOS == "windows" {
		t.Skip("needs a non-root Unix user")
	}
	useScratchBase(t)
	oldWarn := tpmWarn
	t.Cleanup(func() { tpmWarn = oldWarn; warnedUnlockedLoad.Store(false) })
	tpmWarn = func(string) {}
	priv, pub := pairFixture(t, bytes.Repeat([]byte{0x11}, 32))
	run := &pairRunner{}
	p, _ := NewTPMProvider(priv, pub, WithRunner(run.Run))
	dir := filepath.Dir(priv)
	if err := os.WriteFile(p.installingPath(), []byte("keep "+priv+"\nkeep "+pub+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o500); err != nil { // no lock file can be created
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0o700)
	_, err := p.GetMasterSecret()
	if err == nil || !strings.Contains(err.Error(), "interrupted install") {
		t.Fatalf("got %v", err)
	}
	if run.loads != 0 {
		t.Fatal("tpm2_load ran without the lock while an install was recorded")
	}
	// With no install recorded the unlocked load is allowed (with its warning).
	_ = os.Chmod(dir, 0o700)
	_ = os.Remove(p.installingPath())
	_ = os.Chmod(dir, 0o500)
	if _, err := p.GetMasterSecret(); err != nil {
		t.Fatalf("no install recorded: %v", err)
	}
}

// An owner that cannot be determined is not root: with the directory's and the
// record's owner unknown, a backup owned by uid 0 is not trusted by accident.
func TestTPMRecoveryDoesNotTrustAnUnknownOwner(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no Unix ownership")
	}
	useScratchBase(t)
	priv, pub := pairFixture(t, bytes.Repeat([]byte{0x22}, 32))
	p, _ := NewTPMProvider(priv, pub, WithRunner((&pairRunner{}).Run))
	if err := os.Link(priv, priv+".rgt-old-abc"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(priv+".tmp", []byte("ffff:00"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(priv+".tmp", priv); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.installingPath(), []byte("keep "+priv+"\nkeep "+pub+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	oldOwner, oldEUID := tpmFileOwner, tpmEUID
	t.Cleanup(func() { tpmFileOwner, tpmEUID = oldOwner, oldEUID })
	tpmEUID = func() int { return 4242 } // not the owner of anything
	tpmFileOwner = func(fi os.FileInfo) (uint32, bool) {
		if strings.Contains(fi.Name(), ".rgt-old-") {
			return 0, true // owned by uid 0
		}
		return 0, false // the directory's and the record's owner: unknown
	}
	if _, err := p.GetMasterSecret(); err == nil || !strings.Contains(err.Error(), "is kept") {
		t.Fatalf("an unknown owner was trusted as root: %v", err)
	}
}

// A world-writable backup is refused whoever owns it; a group-writable one is fine.
func TestTPMRecoveryRefusesAWorldWritableBackup(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no Unix modes")
	}
	useScratchBase(t)
	priv, pub := pairFixture(t, bytes.Repeat([]byte{0x22}, 32))
	p, _ := NewTPMProvider(priv, pub, WithRunner((&pairRunner{}).Run))
	bak := priv + ".rgt-old-abc"
	if err := os.Link(priv, bak); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(priv+".tmp", []byte("ffff:00"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(priv+".tmp", priv); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.installingPath(), []byte("keep "+priv+"\nkeep "+pub+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(bak, 0o666); err != nil {
		t.Fatal(err)
	}
	if _, err := p.GetMasterSecret(); err == nil || !strings.Contains(err.Error(), "is kept") {
		t.Fatalf("a world-writable backup was restored: %v", err)
	}
	if err := os.Chmod(bak, 0o664); err != nil {
		t.Fatal(err)
	}
	if _, err := p.GetMasterSecret(); err != nil {
		t.Fatalf("a group-writable backup must be restored: %v", err)
	}
}

// The unlocked load (the lock is unusable) refuses when the install record cannot
// even be examined, and discards a load during which an install began.
func TestTPMUnlockedLoadFailsClosedOnRecordUncertainty(t *testing.T) {
	if os.Geteuid() == 0 || runtime.GOOS == "windows" {
		t.Skip("needs a non-root Unix user")
	}
	useScratchBase(t)
	oldWarn := tpmWarn
	t.Cleanup(func() { tpmWarn = oldWarn; warnedUnlockedLoad.Store(false) })
	tpmWarn = func(string) {}

	// (a) the directory is unsearchable: the lock fails and the record cannot be examined.
	priv, pub := pairFixture(t, bytes.Repeat([]byte{0x11}, 32))
	run := &pairRunner{}
	p, _ := NewTPMProvider(priv, pub, WithRunner(run.Run))
	dir := filepath.Dir(priv)
	if err := os.Chmod(dir, 0); err != nil {
		t.Fatal(err)
	}
	_, err := p.GetMasterSecret()
	_ = os.Chmod(dir, 0o700)
	if err == nil || !strings.Contains(err.Error(), "cannot be ruled out") || run.loads != 0 {
		t.Fatalf("unexaminable record: err=%v loads=%d", err, run.loads)
	}

	// (b) an install begins while the unlocked load runs.
	priv, pub = pairFixture(t, bytes.Repeat([]byte{0x11}, 32))
	run = &pairRunner{}
	p, _ = NewTPMProvider(priv, pub, WithRunner(run.Run))
	if err := os.WriteFile(p.lockPath(), nil, 0); err != nil { // a lock file this account cannot open
		t.Fatal(err)
	}
	run.loadGap = func() {
		_ = os.WriteFile(p.installingPath(), []byte("keep "+priv+"\n"), 0o600)
	}
	got, err := p.GetMasterSecret()
	if err == nil || !strings.Contains(err.Error(), "began while") || got != nil {
		t.Fatalf("an install that began during the unlocked load: %x %v", got, err)
	}
}

// Without a tmpfs (macOS) the scratch directory goes beside the blobs, which may be
// read-only: with an install recorded the refusal that explains the lock comes
// first, not "cannot create unseal scratch directory".
func TestTPMRecordedInstallRefusalComesBeforeScratchCreation(t *testing.T) {
	if os.Geteuid() == 0 || runtime.GOOS == "windows" {
		t.Skip("needs a non-root Unix user")
	}
	useNoTmpfs(t)
	priv, pub := pairFixture(t, bytes.Repeat([]byte{0x11}, 32))
	run := &pairRunner{}
	p, _ := NewTPMProvider(priv, pub, WithRunner(run.Run))
	if err := os.WriteFile(p.installingPath(), []byte("keep "+priv+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(priv)
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0o700)
	_, err := p.GetMasterSecret()
	if err == nil || !strings.Contains(err.Error(), "interrupted install") || strings.Contains(err.Error(), "scratch") {
		t.Fatalf("got %v", err)
	}
}
