package vault

// RGT-562 review round 3: inRotationTx's confirmed-rollback cleanup
// (underWriteLockAt) re-takes the write lock and re-checks the epoch, but an
// unchanged epoch does not mean the .new on disk is still this call's: another
// rotation may have taken the lock in between, discarded this call's leftover,
// staged its own .new, switched the provider, and died/rolled back before its
// commit. RotateDEK's onAbort then removes THAT .new: the only wrap under the
// provider's current master.
//
// Fault injection: a SQLite commit hook (driver feature, no production change)
// turns A's COMMIT into a rollback, exactly like SQLITE_FULL / SQLITE_IOERR at
// commit time: tx.Commit fails and the epoch reads back unchanged.

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	sqlite "modernc.org/sqlite"
)

var (
	cfFailNextCommit atomic.Bool
	cfOnFail         atomic.Pointer[func()]
	cfHookOnce       sync.Once
)

func cfInstallHook() {
	cfHookOnce.Do(func() {
		sqlite.RegisterConnectionHook(func(c sqlite.ExecQuerierContext, dsn string) error {
			if h, ok := c.(sqlite.HookRegisterer); ok {
				h.RegisterCommitHook(func() int32 {
					if cfFailNextCommit.CompareAndSwap(true, false) {
						if f := cfOnFail.Load(); f != nil {
							(*f)()
						}
						return 1 // turn this COMMIT into a rollback
					}
					return 0
				})
			}
			return nil
		})
	})
}

func cfOnce(t *testing.T, k provKind) (lost bool, bWon bool, detail string) {
	dir := t.TempDir()
	v0 := mustOpenReal(t, dir, k)
	set(t, v0, "ns", "s1", "value-1")
	set(t, v0, "ns", "s2", "value-2")
	_ = v0.Close()
	a := mustOpenReal(t, dir, k)
	b := mustOpenReal(t, dir, k)
	// A is "descheduled" between its failed commit and underWriteLockAt: its
	// aux pool (2 conns) is parked so the read-back waits; nothing else differs.
	ctx := context.Background()
	c2, err := a.aux.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var c1 *sql.Conn
	c1got := make(chan struct{})
	bSwitched := make(chan struct{})
	release := make(chan struct{})
	b.testMasterPreCommit = func() error { // provider switched, .new staged; then B "dies" before its commit
		close(bSwitched)
		<-release
		return errors.New("B killed before its commit")
	}
	bDone := make(chan error, 1)
	stop := atomic.Bool{}
	f := func() {
		go func() { c1, _ = a.aux.Conn(ctx); close(c1got) }() // takes A's tx conn the moment it is released
		go func() {
			for !stop.Load() {
				err := b.RotateMaster(context.Background())
				if err != nil && strings.Contains(err.Error(), "database is locked") {
					continue
				}
				bDone <- err
				return
			}
			bDone <- errors.New("B never got the lock")
		}()
		time.Sleep(30 * time.Millisecond)
	}
	cfOnFail.Store(&f)
	a.testRewriteRow = func(n int) error {
		if n == 0 {
			cfFailNextCommit.Store(true)
		}
		return nil
	}
	aDone := make(chan error, 1)
	go func() { aDone <- a.RotateDEK(context.Background()) }()
	var aErr, bErr error
	select {
	case <-bSwitched:
		bWon = true
		<-c1got
		_ = c1.Close()
		_ = c2.Close()                     // A resumes: reads the epoch (unchanged), waits for the lock in underWriteLockAt
		time.Sleep(300 * time.Millisecond) // A is now waiting in underWriteLockAt
		close(release)
		bErr = <-bDone
		aErr = <-aDone
	case aErr = <-aDone:
		_ = c2.Close()
		stop.Store(true)
		close(release)
		bErr = <-bDone
	}
	cfOnFail.Store(nil)
	_, newErr := os.Stat(filepath.Join(dir, "keychain.json.new"))
	detail = "A: " + cfErrStr(aErr) + " | B: " + cfErrStr(bErr) + " | .new exists after: " + cfBoolStr(newErr == nil)
	_ = a.Close()
	_ = b.Close()
	v, err := openReal(t, dir, k)
	if err != nil {
		return true, bWon, detail + " | REOPEN FAILS: " + err.Error()
	}
	defer func() { _ = v.Close() }()
	for n, want := range map[string]string{"s1": "value-1", "s2": "value-2"} {
		if got, err := get(t, v, "ns", n, 0); err != nil || got != want {
			return true, bWon, detail + " | LOST " + n
		}
	}
	return false, bWon, detail
}

func cfErrStr(e error) string {
	if e == nil {
		return "<nil>"
	}
	s := e.Error()
	if len(s) > 160 {
		s = s[:160] + "..."
	}
	return s
}

func cfBoolStr(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func TestFailedCommitDoesNotDeleteAForeignNew(t *testing.T) {
	cfInstallHook()
	for _, k := range []provKind{dpapiKind(nil), realProviders()[0]} {
		losses, wins := 0, 0
		for i := 0; i < 20; i++ {
			lost, won, d := cfOnce(t, k)
			if won {
				wins++
			}
			if lost {
				losses++
				t.Logf("%s run %d: VAULT LOST: %s", k.name, i, d)
			} else if i < 2 {
				t.Logf("%s run %d: ok: %s", k.name, i, d)
			}
		}
		t.Logf("%s: B won the lock race in %d/20 runs; vault lost in %d/20", k.name, wins, losses)
		if losses > 0 {
			t.Errorf("%s: total loss in %d runs", k.name, losses)
		}
	}
}
