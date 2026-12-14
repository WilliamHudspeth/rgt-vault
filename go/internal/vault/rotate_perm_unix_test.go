//go:build unix

package vault

// The TPM install protocol in states the kill harness's single-user, 0600,
// writable-directory setup never reaches (PR 109 confirmation review): blob modes
// 0664/0640 (Python's seal under umask 002), a read-only blob directory, a lock
// file another account created, and a second account (root, through `sudo -n`)
// recovering or unsealing. The blobs live in <dir>/sealed, apart from the vault.

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/providers"
)

const (
	envPermDir  = "RGT_PERM_DIR"
	envPermKill = "RGT_PERM_KILL"
	envPermRole = "RGT_PERM_ROLE"
)

// sealedKind keeps the blobs in <dir>/sealed, killing itself at install step
// kill (0 = never).
func sealedKind(kill int) provKind {
	return provKind{"tpm", func(t testing.TB, dir string) MasterProvider {
		sd := filepath.Join(dir, "sealed")
		_ = os.MkdirAll(sd, 0o700)
		priv, pub := filepath.Join(sd, "master_secret.priv"), filepath.Join(sd, "master_secret.pub")
		if _, err := os.Stat(priv); err != nil {
			s := make([]byte, 32)
			_, _ = rand.Read(s)
			if err := tpmWriteBlobs(priv, pub, s); err != nil {
				panic(err)
			}
			_ = os.WriteFile(filepath.Join(sd, "master_secret.pcrs"), []byte("0 7\n"), 0o600)
		}
		p, err := providers.NewTPMProvider(priv, pub, providers.WithRunner(fakeTPMRunner))
		if err != nil {
			panic(err)
		}
		if kill != 0 {
			p.AfterInstallStep = func(n int) {
				if n == kill {
					selfKill()
				}
			}
		}
		return p
	}}
}

// TestPermChild is the helper process: role "rotate" opens the vault with the
// sealed kind and rotates the master, dying at RGT_PERM_KILL; role "unseal" only
// unseals (what any CLI command run as root does first).
func TestPermChild(t *testing.T) {
	dir, role := os.Getenv(envPermDir), os.Getenv(envPermRole)
	if dir == "" || role == "" {
		t.Skip("helper only")
	}
	switch role {
	case "rotate":
		var kill int
		fmt.Sscan(os.Getenv(envPermKill), &kill)
		v, err := openReal(t, dir, sealedKind(kill))
		if err != nil {
			fmt.Fprintln(os.Stderr, "open:", err)
			os.Exit(3)
		}
		err = v.RotateMaster(context.Background())
		fmt.Fprintln(os.Stderr, "not killed:", err)
		os.Exit(4)
	case "unseal":
		sd := filepath.Join(dir, "sealed")
		p, err := providers.NewTPMProvider(filepath.Join(sd, "master_secret.priv"), filepath.Join(sd, "master_secret.pub"),
			providers.WithRunner(fakeTPMRunner))
		if err != nil {
			fmt.Println("PERM-NEW", err)
			return
		}
		s, err := p.GetMasterSecret()
		fmt.Printf("PERM-UNSEAL euid=%d len=%d secret=%x err=%v\n", os.Geteuid(), len(s), s, err)
	}
}

func permKill(t *testing.T, dir string, at int) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestPermChild$", "-test.count=1")
	cmd.Env = append(os.Environ(), envPermDir+"="+dir, envPermRole+"=rotate", fmt.Sprintf("%s=%d", envPermKill, at))
	var eb bytes.Buffer
	cmd.Stderr = &eb
	err := cmd.Run()
	if ee, ok := err.(*exec.ExitError); ok {
		if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			return
		}
	}
	t.Fatalf("child not killed at %d: %v %s", at, err, eb.String())
}

// blobSecret is the secret the (fake) sealed blobs in <dir>/sealed hold now.
func blobSecret(t *testing.T, dir string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "sealed", "master_secret.priv"))
	if err != nil {
		t.Fatal(err)
	}
	_, hx, _ := strings.Cut(string(b), ":")
	return hx
}

// asRoot runs the unseal helper as root and requires it to succeed and to return
// want (hex), in a line "PERM-UNSEAL euid=0 len=.. secret=.. err=<nil>".
func asRoot(t *testing.T, dir, want string) {
	t.Helper()
	out, err := exec.Command("sudo", "-n", "env", envPermDir+"="+dir, envPermRole+"=unseal", "XDG_RUNTIME_DIR=",
		os.Args[0], "-test.run=^TestPermChild$", "-test.count=1", "-test.v").CombinedOutput()
	if err != nil {
		t.Fatalf("root's unseal helper failed: %v\n%s", err, out)
	}
	want = fmt.Sprintf("PERM-UNSEAL euid=0 len=%d secret=%s err=<nil>", len(want)/2, want)
	for _, l := range strings.Split(string(out), "\n") {
		if strings.HasPrefix(l, "PERM-") {
			if l != want {
				t.Fatalf("root's unseal:\n got %q\nwant %q", l, want)
			}
			return
		}
	}
	t.Fatalf("root's unseal printed no result:\n%s", out)
}

func haveSudo() bool { return exec.Command("sudo", "-n", "true").Run() == nil }

func checkOpens(t *testing.T, dir string, k provKind, want []string, label string) {
	t.Helper()
	v, err := openReal(t, dir, k)
	if err != nil {
		t.Fatalf("%s: the vault no longer opens: %v", label, err)
	}
	defer v.Close()
	for _, n := range want {
		if g, err := get(t, v, "ns", n, 0); err != nil || g != "val-"+n {
			t.Errorf("%s: lost %s", label, n)
		}
	}
}

// Blob modes: a kill after the first or second rename leaves a vault that opens,
// whatever the blobs' mode (the backup is a hard link, so it has the blob's mode).
func TestSealedBlobModesSurviveKills(t *testing.T) {
	if os.Getenv(envPermDir) != "" {
		t.Skip()
	}
	for _, mode := range []os.FileMode{0o664, 0o600, 0o640} {
		for _, at := range []int{1, 2, 3} {
			label := fmt.Sprintf("mode %o kill@install%d", mode, at)
			dir := t.TempDir()
			k := sealedKind(0)
			want := seedVault(t, dir, k, 3)
			for _, n := range []string{"master_secret.priv", "master_secret.pub", "master_secret.pcrs"} {
				if err := os.Chmod(filepath.Join(dir, "sealed", n), mode); err != nil {
					t.Fatal(err)
				}
			}
			permKill(t, dir, at)
			checkOpens(t, dir, k, want, label)
			v := mustOpenReal(t, dir, k)
			if err := v.RotateMaster(context.Background()); err != nil {
				t.Errorf("%s: rotate afterwards: %v", label, err)
			}
			_ = v.Close()
			checkOpens(t, dir, k, want, label+" (after rotating)")
		}
	}
}

// A read-only blob directory with a recorded install: an open from this account
// must not load the new pair and complete the rotation (the owner's locked path
// would roll the install back later and lose the vault); it refuses, and once the
// directory is writable again the install is rolled back and the vault opens.
func TestSealedReadOnlyDirectoryRefusesWhileAnInstallIsRecorded(t *testing.T) {
	if os.Getenv(envPermDir) != "" || os.Geteuid() == 0 {
		t.Skip()
	}
	for _, at := range []int{1, 2} {
		dir := t.TempDir()
		k := sealedKind(0)
		want := seedVault(t, dir, k, 3)
		permKill(t, dir, at)
		sd := filepath.Join(dir, "sealed")
		_ = os.Remove(filepath.Join(sd, "master_secret.priv.lock"))
		if err := os.Chmod(sd, 0o555); err != nil {
			t.Fatal(err)
		}
		_, err := openReal(t, dir, k)
		_ = os.Chmod(sd, 0o700)
		if err == nil {
			t.Fatalf("kill@install%d: an open from a read-only blob directory with a recorded install succeeded", at)
		}
		if !strings.Contains(err.Error(), "interrupted install") {
			t.Errorf("kill@install%d: unhelpful error: %v", at, err)
		}
		checkOpens(t, dir, k, want, fmt.Sprintf("kill@install%d, directory writable again", at))
	}
}

// A lock file this account cannot open (0600, someone else's: simulated by a 0000
// file; root's real case is below) with no install recorded: the unseal loads
// without the lock instead of failing.
func TestSealedUnusableLockFileStillUnseals(t *testing.T) {
	if os.Getenv(envPermDir) != "" || os.Geteuid() == 0 {
		t.Skip()
	}
	dir := t.TempDir()
	k := sealedKind(0)
	want := seedVault(t, dir, k, 2)
	lock := filepath.Join(dir, "sealed", "master_secret.priv.lock")
	if err := os.Chmod(lock, 0); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(lock, 0o600)
	checkOpens(t, dir, k, want, "lock file mode 000")
}

// Root (through sudo -n) recovers the install the service account's rotation left
// (kill after the first rename): the account opens the vault afterwards.
func TestSealedRootRecoversTheAccountsInstall(t *testing.T) {
	if os.Getenv(envPermDir) != "" || !haveSudo() {
		t.Skip("needs sudo -n")
	}
	for _, at := range []int{1, 2} {
		dir, err := os.MkdirTemp("/tmp", "rgt-perm-root-")
		if err != nil {
			t.Fatal(err)
		}
		defer exec.Command("sudo", "-n", "rm", "-rf", dir).Run()
		k := sealedKind(0)
		want := seedVault(t, dir, k, 3)
		oldSecret := blobSecret(t, dir)
		permKill(t, dir, at)
		asRoot(t, dir, oldSecret) // root rolls the install back: the OLD secret
		if _, err := os.Lstat(filepath.Join(dir, "sealed", "master_secret.priv.rgt-installing")); err == nil {
			t.Errorf("kill@install%d: the install record is still there after root's recovery", at)
		}
		checkOpens(t, dir, k, want, fmt.Sprintf("kill@install%d, after root's unseal", at))
	}
}

// Root unseals first (no lock file yet, e.g. right after an upgrade): the lock it
// creates belongs to the blobs' owner, so the owning account can still unseal.
func TestSealedRootDoesNotLeaveALockTheAccountCannotUse(t *testing.T) {
	if os.Getenv(envPermDir) != "" || !haveSudo() {
		t.Skip("needs sudo -n")
	}
	dir, err := os.MkdirTemp("/tmp", "rgt-perm-lock-")
	if err != nil {
		t.Fatal(err)
	}
	defer exec.Command("sudo", "-n", "rm", "-rf", dir).Run()
	k := sealedKind(0)
	want := seedVault(t, dir, k, 2)
	lock := filepath.Join(dir, "sealed", "master_secret.priv.lock")
	_ = os.Remove(lock)
	asRoot(t, dir, blobSecret(t, dir))
	fi, err := os.Lstat(lock)
	if err != nil {
		t.Fatalf("root's unseal left no lock file: %v", err)
	}
	if st := fi.Sys().(*syscall.Stat_t); int(st.Uid) != os.Geteuid() {
		t.Errorf("the lock file root created belongs to uid %d, want the blobs' owner %d", st.Uid, os.Geteuid())
	}
	checkOpens(t, dir, k, want, "after root created the lock")
}
