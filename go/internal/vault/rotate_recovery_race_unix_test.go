//go:build unix

package vault

// Races between processes that open a vault whose rotation was interrupted, and
// between a master rotation and a DEK rotation (PR 109 review, HIGH-2, MED-1).

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/providers"
)

func raceKinds() []provKind { return append(realProviders(), tpmKind(nil)) }

// A rotation killed after the provider switched to the new master and before the
// epoch commit (precommit), then six processes open the vault at once: whichever
// completes the recovery, every open succeeds. Before the fix an open that
// loaded the old keychain under the new master found, after another open had
// completed the recovery, no .new left and reported "master secret does not
// match this vault ... unable to unwrap DEK".
func TestConcurrentOpensAfterPrecommitKill(t *testing.T) {
	if os.Getenv(envRTDir) != "" {
		t.Skip()
	}
	for _, k := range raceKinds() {
		for r := 0; r < rtRounds(5); r++ {
			dir := t.TempDir()
			seeded := seedVault(t, dir, k, 6)
			if killed, e := runStepChild(dir, k, "precommit", "master"); !killed {
				t.Fatalf("%s: not killed: %s", k.name, strings.TrimSpace(e))
			}
			for _, err := range concurrentOpens(t, dir, k, 6) {
				t.Errorf("%s round %d: concurrent open: %v", k.name, r, err)
			}
			verifyRT(t, dir, k, seeded, k.name)
		}
	}
}

// The exact interleavings, deterministically. Open B has read the epoch and
// loaded keychain.json, which no longer fits (after "precommit": the OLD keychain
// under the NEW master; after "swap": the old keychain at an epoch the database
// has already left), and just before it looks for keychain.json.new another open
// completes the recovery (commits the epoch if needed, renames the .new). B must
// notice and succeed, not report "does not match this vault" or "Rollback attack".
func TestOpenSurvivesAConcurrentRecovery(t *testing.T) {
	if os.Getenv(envRTDir) != "" {
		t.Skip()
	}
	for _, c := range []struct{ phase, op string }{{"precommit", "master"}, {"swap", "master"}, {"swap", "dek"}} {
		for _, k := range raceKinds() {
			dir := t.TempDir()
			seeded := seedVault(t, dir, k, 4)
			if killed, e := runStepChild(dir, k, c.phase, c.op); !killed {
				t.Fatalf("%s@%s: not killed: %s", k.name, c.phase, strings.TrimSpace(e))
			}
			var fired atomic.Bool
			testRecoverRotationEntry = func() {
				if !fired.CompareAndSwap(false, true) {
					return
				}
				a, err := openReal(t, dir, k) // "process" A completes the recovery
				if err != nil {
					t.Errorf("%s@%s: the interfering open failed: %v", k.name, c.phase, err)
					return
				}
				_ = a.Close()
			}
			b, err := openReal(t, dir, k)
			testRecoverRotationEntry = nil
			if !fired.Load() {
				t.Fatalf("%s@%s/%s: the seam was never reached", k.name, c.phase, c.op)
			}
			if err != nil {
				t.Fatalf("%s@%s/%s: open after a concurrent recovery: %v", k.name, c.phase, c.op, err)
			}
			_ = b.Close()
			verifyRT(t, dir, k, seeded, k.name)
		}
	}
}

// A rotation that completed between an open reading the key epoch and loading
// the keychain is no rollback: the open takes the new epoch and master secret.
func TestOpenSurvivesARotationBetweenEpochAndKeychain(t *testing.T) {
	for _, k := range raceKinds() {
		dir := t.TempDir()
		seeded := seedVault(t, dir, k, 4)
		var fired atomic.Bool
		testBeforeOpenMasterGet = func() {
			if !fired.CompareAndSwap(false, true) {
				return
			}
			r := mustOpenReal(t, dir, k)
			if err := r.RotateMaster(context.Background()); err != nil {
				t.Errorf("%s: interfering rotation: %v", k.name, err)
			}
			_ = r.Close()
		}
		v, err := openReal(t, dir, k)
		testBeforeOpenMasterGet = nil
		if err != nil {
			t.Fatalf("%s: open across a rotation: %v", k.name, err)
		}
		_ = v.Close()
		verifyRT(t, dir, k, seeded, k.name)
	}
}

// A genuine rollback (keychain.json restored from before a rotation, database at
// the newer epoch) must still say "Rollback attack detected".
func TestGenuineRollbackStillDetected(t *testing.T) {
	for _, k := range raceKinds() {
		dir := t.TempDir()
		seedVault(t, dir, k, 3)
		kc := filepath.Join(dir, "keychain.json")
		old, err := os.ReadFile(kc)
		if err != nil {
			t.Fatal(err)
		}
		v := mustOpenReal(t, dir, k)
		if err := v.RotateDEK(context.Background()); err != nil {
			t.Fatal(err)
		}
		_ = v.Close()
		if err := os.WriteFile(kc, old, 0o600); err != nil {
			t.Fatal(err)
		}
		_, err = openReal(t, dir, k)
		if err == nil || !strings.Contains(err.Error(), "Rollback attack detected") {
			t.Errorf("%s: restored old keychain.json: open = %v, want Rollback attack detected", k.name, err)
		}
	}
}

// An older vault.db restored next to a newer keychain.json is a rollback, however
// the open retries: the database epoch only ever counts forward.
func TestRestoredOldDatabaseIsStillARollback(t *testing.T) {
	for _, k := range raceKinds() {
		dir := t.TempDir()
		seedVault(t, dir, k, 3)
		db := filepath.Join(dir, "vault.db")
		old, err := os.ReadFile(db)
		if err != nil {
			t.Fatal(err)
		}
		v := mustOpenReal(t, dir, k)
		if err := v.RotateDEK(context.Background()); err != nil {
			t.Fatal(err)
		}
		_ = v.Close()
		_ = os.Remove(db + "-wal")
		_ = os.Remove(db + "-shm")
		if err := os.WriteFile(db, old, 0o600); err != nil {
			t.Fatal(err)
		}
		_, err = openReal(t, dir, k)
		if err == nil || !strings.Contains(err.Error(), "Rollback attack detected") {
			t.Errorf("%s: old vault.db with a newer keychain.json: open = %v, want Rollback attack detected", k.name, err)
		}
	}
}

// A master rotation and a DEK rotation from two handles (two processes) overlap
// while the first one is unsealing. The database lock is always taken before
// <priv>.lock, so neither fails nor stalls (an earlier version held <priv>.lock
// across the master rotation and inverted the order: the master rotation failed
// after 5 s with SQLITE_BUSY while the DEK rotation held the write lock).
func TestRotateMasterVsRotateDEKDoNotInvertLocks(t *testing.T) {
	dir := t.TempDir()
	k := tpmKind(nil)
	seedVault(t, dir, k, 3)

	var armed atomic.Bool
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	blockingKind := provKind{"tpm", func(t testing.TB, d string) MasterProvider {
		priv, pub := filepath.Join(d, "master_secret.priv"), filepath.Join(d, "master_secret.pub")
		p, err := providers.NewTPMProvider(priv, pub, providers.WithRunner(
			func(ctx context.Context, name string, args []string, stdin []byte) ([]byte, error) {
				if name == "tpm2_load" && armed.CompareAndSwap(true, false) {
					entered <- struct{}{}
					<-release
				}
				return fakeTPMRunner(ctx, name, args, stdin)
			}))
		if err != nil {
			t.Fatal(err)
		}
		return p
	}}

	a := mustOpenReal(t, dir, blockingKind) // "process" A: master rotation
	defer func() { _ = a.Close() }()
	b := mustOpenReal(t, dir, k) // "process" B: DEK rotation
	defer func() { _ = b.Close() }()

	armed.Store(true)
	aErr := make(chan error, 1)
	start := time.Now()
	go func() { aErr <- a.RotateMaster(context.Background()) }()
	select {
	case <-entered: // A is inside tpm2_load
	case <-time.After(10 * time.Second):
		t.Fatal("the master rotation never reached tpm2_load")
	}

	bErr := make(chan error, 1)
	var bDone time.Duration
	go func() { err := b.RotateDEK(context.Background()); bDone = time.Since(start); bErr <- err }()
	// B holds the database write lock for its whole transaction: wait until a write
	// from A's handle cannot get it (no sleep, a bounded poll of that fact).
	deadline := time.Now().Add(10 * time.Second)
	for {
		pctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
		_, werr := a.aux.ExecContext(pctx, "UPDATE metadata SET value = value WHERE key = 'key_epoch'")
		cancel()
		if werr != nil {
			break // blocked by B's transaction
		}
		select {
		case eb := <-bErr: // B finished before we saw it hold the lock: nothing to invert
			bErr <- eb
		default:
		}
		if len(bErr) > 0 || time.Now().After(deadline) {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	close(release)

	var ea, eb error
	for i := 0; i < 2; i++ {
		select {
		case ea = <-aErr:
		case eb = <-bErr:
		case <-time.After(30 * time.Second):
			t.Fatal("a rotation never returned: the locks were taken in opposite orders")
		}
	}
	t.Logf("RotateMaster after %v: %v; RotateDEK after %v: %v", time.Since(start), ea, bDone, eb)
	// One of them may be refused as a stale handle (that is the vault's contract);
	// neither may time out on a lock, and neither may take seconds to be refused.
	for name, err := range map[string]error{"master": ea, "dek": eb} {
		if err != nil && (strings.Contains(err.Error(), "database is locked") || strings.Contains(err.Error(), "SQLITE_BUSY") ||
			errors.Is(err, providers.ErrTPM)) {
			t.Errorf("%s rotation failed on a lock: %v", name, err)
		}
	}
	if d := time.Since(start); d > 4*time.Second {
		t.Errorf("the rotations took %v: they waited on each other's locks", d)
	}
}

// A master rotation reads the old master before its transaction. Another process
// rotates in between: it switches the provider to its new master and dies before
// its commit, leaving keychain.json under the old master and its .new, the only
// wrap under the new one. The first rotation, once it holds the write lock, must
// not discard that .new and carry on (and, killed before its own switch, strand
// the vault with the provider on a master nothing wraps): it notices the master
// changed and stops. Seen in the torture as "THE VAULT NO LONGER OPENS: unable to
// unwrap DEK" with a leftover ".keychain.json.new.tmp-*" and no .new.
func TestRotationDoesNotDiscardTheNewOfAProviderSwitchItMissed(t *testing.T) {
	if os.Getenv(envRTDir) != "" {
		t.Skip()
	}
	// Only providers without a key-file lock: the file and keyring providers hold a
	// lock from before the master is read to the end of the rotation, so no other
	// rotation can interleave there.
	for _, k := range []provKind{tpmKind(nil), dpapiKind(nil)} {
		dir := t.TempDir()
		seeded := seedVault(t, dir, k, 4)
		killed, e := runStepChild(dir, k, "zswitch", "master")
		if killed {
			t.Errorf("%s: the rotation went on after the provider changed under it (it was killed after discarding the other rotation's .new)", k.name)
		} else if !strings.Contains(e, "stale") {
			t.Errorf("%s: the rotation neither stopped as stale nor was killed: %s", k.name, strings.TrimSpace(e))
		}
		verifyRT(t, dir, k, seeded, k.name)
	}
}

// casEpoch finding the epoch already PAST the one it was to commit means another
// open completed this recovery and a rotation moved on: errInstallEpochMoved, so
// the open reads epoch and master again instead of failing (PR 109 review).
func TestCasEpochPastTheTargetIsRetryable(t *testing.T) {
	k := realProviders()[0]
	dir := t.TempDir()
	seedVault(t, dir, k, 1)
	v := mustOpenReal(t, dir, k)
	defer v.Close()
	for i := 0; i < 2; i++ { // epoch 1 -> 3
		if err := v.RotateDEK(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	err := v.casEpoch(context.Background(), 1, 2) // wanted 1 -> 2, the database is at 3
	if !errors.Is(err, errInstallEpochMoved) {
		t.Fatalf("got %v, want errInstallEpochMoved", err)
	}
}
