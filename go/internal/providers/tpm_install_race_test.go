package providers

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/secfile"
)

// pairRunner is a fake tpm2-tools like a real TPM in the one respect that
// matters here: tpm2_load refuses a private blob that does not belong to the
// public blob next to it, and it reads the two files one after the other.
// loadGap, when not nil, runs between the two reads (the window in which an
// installer's rename can land).
type pairRunner struct {
	loadGap func()
	mu      sync.Mutex
	loads   int
}

func pairWrite(priv, pub string, secret []byte) error {
	var tok [8]byte
	_, _ = rand.Read(tok[:])
	h := hex.EncodeToString(tok[:])
	if err := os.WriteFile(pub, []byte(h), 0o600); err != nil {
		return err
	}
	return os.WriteFile(priv, []byte(h+":"+hex.EncodeToString(secret)), 0o600)
}

func (r *pairRunner) Run(_ context.Context, name string, args []string, _ []byte) ([]byte, error) {
	flag := func(f string) string {
		for i, a := range args {
			if a == f && i+1 < len(args) {
				return args[i+1]
			}
		}
		return ""
	}
	switch name {
	case "tpm2_createpolicy":
		return nil, os.WriteFile(flag("-L"), []byte("digest"), 0o600)
	case "tpm2_createprimary":
		return nil, os.WriteFile(flag("-c"), []byte("primary"), 0o600)
	case "tpm2_startauthsession":
		return nil, os.WriteFile(flag("-S"), []byte("sess"), 0o600)
	case "tpm2_create":
		secret, err := os.ReadFile(flag("-i"))
		if err != nil {
			return nil, err
		}
		return nil, pairWrite(flag("-r"), flag("-u"), secret)
	case "tpm2_load":
		r.mu.Lock()
		r.loads++
		r.mu.Unlock()
		pub, _ := os.ReadFile(flag("-u"))
		if r.loadGap != nil {
			r.loadGap()
		}
		priv, _ := os.ReadFile(flag("-r"))
		if !strings.HasPrefix(string(priv), string(pub)+":") {
			return nil, &ExitError{Code: 1}
		}
		return nil, os.WriteFile(flag("-c"), priv, 0o600)
	case "tpm2_unseal":
		c, _ := os.ReadFile(flag("-c"))
		_, hx, _ := strings.Cut(string(c), ":")
		s, err := hex.DecodeString(hx)
		if err != nil {
			return nil, err
		}
		return nil, os.WriteFile(flag("-o"), s, 0o600)
	}
	return nil, nil
}

func pairFixture(t *testing.T, secret []byte) (priv, pub string) {
	t.Helper()
	dir := t.TempDir()
	priv, pub = filepath.Join(dir, "master_secret.priv"), filepath.Join(dir, "master_secret.pub")
	if err := pairWrite(priv, pub, secret); err != nil {
		t.Fatal(err)
	}
	return
}

// The exact interleaving behind the CI failure of TestRotateTortureRandom
// (tpm2_load failed, "THE VAULT NO LONGER OPENS"): an install has renamed the
// private blob and not yet the public one, and another process unseals right
// then. Before the fix the unseal ran tpm2_load on the new private blob and the
// old public blob and failed. Now the unseal waits for the install (it takes the
// same <priv>.lock) and gets the NEW secret from the complete new pair.
func TestTPMUnsealDuringInstallSeesAConsistentPair(t *testing.T) {
	useScratchBase(t)
	oldSecret := bytes.Repeat([]byte{0x11}, 32)
	newSecret := bytes.Repeat([]byte{0x22}, 32)
	priv, pub := pairFixture(t, oldSecret)
	run := &pairRunner{}
	installer, err := NewTPMProvider(priv, pub, WithRunner(run.Run))
	if err != nil {
		t.Fatal(err)
	}
	reader, err := NewTPMProvider(priv, pub, WithRunner(run.Run))
	if err != nil {
		t.Fatal(err)
	}

	type result struct {
		secret []byte
		err    error
	}
	got := make(chan result, 1)
	started := false
	installer.AfterInstallStep = func(n int) {
		if n != 1 || started { // after the private blob was renamed, before the public one
			return
		}
		started = true
		go func() {
			s, err := reader.GetMasterSecret()
			got <- result{s, err}
		}()
		// Let the reader reach tpm2_load (or, fixed, the lock) before the
		// installer goes on: without the lock it fails right here.
		time.Sleep(300 * time.Millisecond)
		select {
		case r := <-got:
			if r.err == nil {
				t.Errorf("the unseal finished while the install was half done: %x", r.secret)
			} else {
				t.Errorf("an unseal during an install failed instead of waiting: %v", r.err)
			}
			got <- r
		default:
		}
	}
	if err := installer.CommitMasterSecret(newSecret); err != nil {
		t.Fatal(err)
	}
	select {
	case r := <-got:
		if r.err != nil {
			t.Fatalf("unseal during the install: %v", r.err)
		}
		if !bytes.Equal(r.secret, newSecret) {
			t.Fatalf("unseal returned %x, want the new secret %x (the install had completed when it loaded)", r.secret, newSecret)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the unseal never returned")
	}
}

// With the install lock held by someone else for longer than the unseal is
// willing to wait, the unseal fails with a clear error and never loads a pair.
func TestTPMUnsealGivesUpWhileInstallHoldsTheLock(t *testing.T) {
	useScratchBase(t)
	priv, pub := pairFixture(t, bytes.Repeat([]byte{0x11}, 32))
	run := &pairRunner{}
	p, _ := NewTPMProvider(priv, pub, WithRunner(run.Run))
	oldWait := tpmReadLockWait
	tpmReadLockWait = 100 * time.Millisecond
	t.Cleanup(func() { tpmReadLockWait = oldWait })
	unlock, err := lockForTest(p)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	_, err = p.GetMasterSecret()
	if !errors.Is(err, ErrTPM) || !strings.Contains(err.Error(), "installing") {
		t.Fatalf("got %v", err)
	}
	if run.loads != 0 {
		t.Fatalf("tpm2_load ran %d times without the lock", run.loads)
	}
}

// An install a killed process left half done (a record, a new private blob, an
// old public blob) is rolled back by the unseal, under the lock, BEFORE tpm2_load.
func TestTPMUnsealRecoversAnInterruptedInstallBeforeLoading(t *testing.T) {
	useScratchBase(t)
	oldSecret := bytes.Repeat([]byte{0x11}, 32)
	priv, pub := pairFixture(t, oldSecret)
	run := &pairRunner{}
	p, _ := NewTPMProvider(priv, pub, WithRunner(run.Run))
	p.AfterInstallStep = func(n int) {
		if n == 1 {
			panic("killed after the private blob was renamed")
		}
	}
	func() {
		defer func() { _ = recover() }()
		_ = p.CommitMasterSecret(bytes.Repeat([]byte{0x22}, 32))
	}()
	// The panic left the record, the new private blob and the old public blob.
	if _, err := os.Lstat(p.installingPath()); err != nil {
		t.Fatalf("no install record left: %v", err)
	}
	p.AfterInstallStep = nil
	fresh, _ := NewTPMProvider(priv, pub, WithRunner(run.Run))
	got, err := fresh.GetMasterSecret()
	if err != nil || !bytes.Equal(got, oldSecret) {
		t.Fatalf("after a rolled-back install: %x %v", got, err)
	}
	if _, err := os.Lstat(p.installingPath()); err == nil {
		t.Error("the install record is still there")
	}
}

// lockForTest takes <priv>.lock the way an install does.
func lockForTest(p *TPMProvider) (func(), error) { return secfile.TryLock(p.lockPath(), time.Second) }

// The other order: an install starts while an unseal is between tpm2_load's two
// blob reads. The install must wait for the lock the unseal holds, so the unseal
// sees one consistent pair (the old one) and the install lands afterwards.
func TestTPMInstallDuringUnsealWaitsForTheLoad(t *testing.T) {
	useScratchBase(t)
	oldSecret := bytes.Repeat([]byte{0x11}, 32)
	newSecret := bytes.Repeat([]byte{0x22}, 32)
	priv, pub := pairFixture(t, oldSecret)
	run := &pairRunner{}
	instRun := &pairRunner{}
	reader, _ := NewTPMProvider(priv, pub, WithRunner(run.Run))
	installer, _ := NewTPMProvider(priv, pub, WithRunner(instRun.Run))

	installDone := make(chan error, 1)
	once := false
	run.loadGap = func() { // between the public and the private blob read
		if once {
			return
		}
		once = true
		go func() { installDone <- installer.CommitMasterSecret(newSecret) }()
		time.Sleep(300 * time.Millisecond) // long enough for an unlocked install to rename both
	}
	got, err := reader.GetMasterSecret()
	if err != nil || !bytes.Equal(got, oldSecret) {
		t.Fatalf("unseal with an install starting mid-load: %x %v", got, err)
	}
	select {
	case err := <-installDone:
		if err != nil {
			t.Fatalf("install: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the install never finished")
	}
	fresh, _ := NewTPMProvider(priv, pub, WithRunner(instRun.Run))
	if got, err := fresh.GetMasterSecret(); err != nil || !bytes.Equal(got, newSecret) {
		t.Fatalf("after the install: %x %v", got, err)
	}
}

// A whole rotation holds <priv>.lock (vault.RotationLocker): another process's
// unseal waits for it, so it never gets the NEW master while the keychain of the
// still-uncommitted rotation is not yet in place (the TPM keeps no previous
// secret to fall back on). The rotating provider itself does not wait for its own lock.
func TestTPMRotationLockCoversTheWholeRotation(t *testing.T) {
	useScratchBase(t)
	oldSecret := bytes.Repeat([]byte{0x11}, 32)
	newSecret := bytes.Repeat([]byte{0x22}, 32)
	priv, pub := pairFixture(t, oldSecret)
	run := &pairRunner{}
	rot, _ := NewTPMProvider(priv, pub, WithRunner(run.Run))
	other, _ := NewTPMProvider(priv, pub, WithRunner(run.Run))

	unlock, err := rot.LockForRotation()
	if err != nil {
		t.Fatal(err)
	}
	if again, err := rot.LockForRotation(); err != nil { // nested: no second lock, no deadlock
		t.Fatal(err)
	} else {
		again()
	}
	// The rotation reads the old secret and installs the new one, without waiting for itself.
	if got, err := rot.GetMasterSecret(); err != nil || !bytes.Equal(got, oldSecret) {
		t.Fatalf("own unseal under the rotation lock: %x %v", got, err)
	}
	if err := rot.CommitMasterSecret(newSecret); err != nil {
		t.Fatal(err)
	}

	type result struct {
		secret []byte
		err    error
	}
	got := make(chan result, 1)
	go func() { s, err := other.GetMasterSecret(); got <- result{s, err} }()
	select {
	case r := <-got:
		t.Fatalf("another process's unseal did not wait for the rotation: %x %v", r.secret, r.err)
	case <-time.After(300 * time.Millisecond):
	}
	unlock()
	unlock() // idempotent
	select {
	case r := <-got:
		if r.err != nil || !bytes.Equal(r.secret, newSecret) {
			t.Fatalf("unseal after the rotation: %x %v", r.secret, r.err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the unseal never returned after the rotation ended")
	}
	// The lock is free again: the rotating provider waits for it like anyone.
	if rot.holdsRotationLock() {
		t.Error("the rotation lock is still marked as held")
	}
	if got, err := rot.GetMasterSecret(); err != nil || !bytes.Equal(got, newSecret) {
		t.Fatalf("%x %v", got, err)
	}
}
