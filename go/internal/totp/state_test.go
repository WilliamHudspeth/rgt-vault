package totp

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/secfile"
)

// RGT-510: the replay state survives a restart, a kill -9 and a second
// process, and fails closed when it cannot be trusted. Every test here fails
// without the code it covers (see the mutation notes on each test).

const stateTestNow = 1_700_000_000

// stateOpts is WithStateFile with a clock ten minutes before the tests' "now",
// so the cold-start guard of a missing state file does not refuse their codes.
func stateOpts(path string) []Option {
	return []Option{WithStateFile(path), WithClock(func() time.Time { return time.Unix(stateTestNow-600, 0) })}
}

func stateSecret() string { return b32Secret("12345678901234567890") }

// A code is refused after kill -9 of the process that accepted it. The child
// accepts one code per 30 s step as fast as it can and prints "ACK n" after
// each acceptance; the parent kills it with SIGKILL at an arbitrary point and
// every acknowledged code must be a replay for a fresh verifier ("restart").
// Mutation check: replacing persist() with a no-op makes this fail.
func TestStateSurvivesKill9(t *testing.T) {
	if os.Getenv("TOTP_KILL9_CHILD") == "1" {
		kill9Child()
		return
	}
	if runtime.GOOS == "windows" {
		t.Skip("the kill -9 harness is Unix-only")
	}
	for _, killAfter := range []int{1, 7, 40} {
		t.Run(fmt.Sprintf("after-%d-acks", killAfter), func(t *testing.T) {
			state := filepath.Join(t.TempDir(), "totp.state")
			cmd := exec.Command(os.Args[0], "-test.run=^TestStateSurvivesKill9$", "-test.v")
			cmd.Env = append(os.Environ(), "TOTP_KILL9_CHILD=1", "TOTP_KILL9_STATE="+state)
			out, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			acked := -1
			sc := bufio.NewScanner(out)
			for sc.Scan() {
				if n, ok := strings.CutPrefix(sc.Text(), "ACK "); ok {
					acked, _ = strconv.Atoi(n)
					if acked+1 >= killAfter {
						break
					}
				}
			}
			if acked < 0 {
				t.Fatal("the child accepted no code")
			}
			_ = cmd.Process.Kill() // SIGKILL: no deferred cleanup runs
			_ = cmd.Wait()

			// "Restart": a new verifier over the state the dead process left.
			v, err := NewReplayGuardedVerifier(stateSecret(), stateOpts(state)...)
			if err != nil {
				t.Fatalf("restart after kill -9: %v", err)
			}
			for i := 0; i <= acked; i++ {
				at := time.Unix(stateTestNow+int64(i)*30, 0)
				code, _ := Generate(stateSecret(), at)
				if r := v.VerifyResultAt(code, at); r != ResultReplay {
					t.Fatalf("step %d acknowledged before the kill is %v after the restart, want replay", i, r)
				}
			}
			// The state is not poisoned: a later step still works.
			at := time.Unix(stateTestNow+int64(acked+1000)*30, 0)
			code, _ := Generate(stateSecret(), at)
			if r := v.VerifyResultAt(code, at); r != ResultOK {
				t.Fatalf("fresh step after the restart = %v", r)
			}
			// A dead writer's temp file is cleaned up on the next load.
			dir := filepath.Dir(state)
			leftover := filepath.Join(dir, ".totp.state.tmp-dead")
			if err := os.WriteFile(leftover, []byte("v1 junk"), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := NewReplayGuardedVerifier(stateSecret(), stateOpts(state)...); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(leftover); !os.IsNotExist(err) {
				t.Fatalf("stale temp file survived the load: %v", err)
			}
		})
	}
}

func kill9Child() {
	v, err := NewReplayGuardedVerifier(stateSecret(), stateOpts(os.Getenv("TOTP_KILL9_STATE"))...)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	for i := 0; ; i++ {
		at := time.Unix(stateTestNow+int64(i)*30, 0)
		code, _ := Generate(stateSecret(), at)
		if r := v.VerifyResultAt(code, at); r != ResultOK {
			fmt.Fprintln(os.Stderr, "child: step", i, "=", r)
			os.Exit(3)
		}
		fmt.Printf("ACK %d\n", i) // after the acceptance
	}
}

// A second verifier on the same state file (a second process, or an old one
// that has not restarted yet) cannot accept a code the first one accepted,
// although it loaded the state before the first acceptance.
// Mutation check: dropping the re-read under the lock in VerifyResultAt makes
// this fail.
func TestStateIsSharedBetweenVerifiers(t *testing.T) {
	state := filepath.Join(t.TempDir(), "totp.state")
	a, err := NewReplayGuardedVerifier(stateSecret(), stateOpts(state)...)
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewReplayGuardedVerifier(stateSecret(), stateOpts(state)...)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Unix(stateTestNow, 0)
	code, _ := Generate(stateSecret(), at)
	if r := a.VerifyResultAt(code, at); r != ResultOK {
		t.Fatalf("first = %v", r)
	}
	if r := b.VerifyResultAt(code, at); r != ResultReplay {
		t.Fatalf("second verifier accepted a used code: %v", r)
	}
	// ... and the same for the next step in the other direction.
	next := at.Add(30 * time.Second)
	code2, _ := Generate(stateSecret(), next)
	if r := b.VerifyResultAt(code2, next); r != ResultOK {
		t.Fatalf("b next = %v", r)
	}
	if r := a.VerifyResultAt(code2, next); r != ResultReplay {
		t.Fatalf("a accepted a code b used: %v", r)
	}
}

// Many verifiers race on one code: exactly one acceptance.
func TestStateRaceOneAcceptance(t *testing.T) {
	state := filepath.Join(t.TempDir(), "totp.state")
	const n = 8
	vs := make([]*ReplayGuardedVerifier, n)
	for i := range vs {
		v, err := NewReplayGuardedVerifier(stateSecret(), stateOpts(state)...)
		if err != nil {
			t.Fatal(err)
		}
		vs[i] = v
	}
	at := time.Unix(stateTestNow, 0)
	code, _ := Generate(stateSecret(), at)
	var wg sync.WaitGroup
	results := make([]Result, n)
	for i := range vs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i] = vs[i].VerifyResultAt(code, at)
		}()
	}
	wg.Wait()
	ok := 0
	for _, r := range results {
		if r == ResultOK {
			ok++
		}
	}
	if ok != 1 {
		t.Fatalf("%d acceptances of one code: %v", ok, results)
	}
}

// An untrusted state file fails closed, at start and while running.
// Mutation check: removing the mode / type / size checks in readState makes
// the matching sub-case fail.
func TestStateFileUntrustedFailsClosed(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX modes and symlinks")
	}
	secret := stateSecret()
	at := time.Unix(stateTestNow, 0)
	code, _ := Generate(secret, at)
	for name, plant := range map[string]func(path string){
		"group-readable": func(p string) {
			if err := os.Chmod(p, 0o640); err != nil {
				t.Fatal(err)
			}
		},
		"symlink": func(p string) {
			real := p + ".real"
			if err := os.Rename(p, real); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(real, p); err != nil {
				t.Fatal(err)
			}
		},
		"oversized": func(p string) {
			if err := os.WriteFile(p, []byte("v1 00000000 5"+strings.Repeat(" ", 1000)), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"corrupt": func(p string) {
			if err := os.WriteFile(p, []byte("garbage"), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"deleted-dir-entry-is-a-directory": func(p string) {
			if err := os.Remove(p); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(p, 0o700); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			state := filepath.Join(t.TempDir(), "totp.state")
			v, err := NewReplayGuardedVerifier(secret, stateOpts(state)...)
			if err != nil {
				t.Fatal(err)
			}
			plant(state)
			// While running: the genuine code is refused (not accepted, not a replay).
			if r := v.VerifyResultAt(code, at); r != ResultUnavailable {
				t.Fatalf("code with an untrusted state file = %v, want unavailable (fail closed, not a bad code)", r)
			}
			// At start: the server refuses to come up.
			if _, err := NewReplayGuardedVerifier(secret, stateOpts(state)...); err == nil {
				t.Fatal("a verifier was built on an untrusted state file")
			}
		})
	}
}

// A lock that stays held refuses codes instead of hanging or accepting.
func TestStateLockTimeoutFailsClosed(t *testing.T) {
	state := filepath.Join(t.TempDir(), "totp.state")
	v, err := NewReplayGuardedVerifier(stateSecret(), append(stateOpts(state), WithStateLockTimeout(150*time.Millisecond))...)
	if err != nil {
		t.Fatal(err)
	}
	unlock, err := secfile.Lock(state + ".lock")
	if err != nil {
		t.Fatal(err)
	}
	at := time.Unix(stateTestNow, 0)
	code, _ := Generate(stateSecret(), at)
	start := time.Now()
	if r := v.VerifyResultAt(code, at); r != ResultUnavailable {
		t.Fatalf("code while the state lock is held elsewhere = %v", r)
	}
	if time.Since(start) > 3*time.Second {
		t.Fatal("the wait for the lock was not bounded")
	}
	// A wrong code never needs the lock.
	if r := v.VerifyResultAt("000000", at); r != ResultInvalid {
		t.Fatal(r)
	}
	unlock()
	if r := v.VerifyResultAt(code, at); r != ResultOK {
		t.Fatalf("after the lock is released = %v", r)
	}
}

// A counter ahead of the clock (clock set back, or tampering) refuses codes
// until time catches up; it never accepts a replay.
func TestStateAheadOfClockRefuses(t *testing.T) {
	state := filepath.Join(t.TempDir(), "totp.state")
	v, err := NewReplayGuardedVerifier(stateSecret(), stateOpts(state)...)
	if err != nil {
		t.Fatal(err)
	}
	future := time.Unix(stateTestNow+3600, 0)
	fc, _ := Generate(stateSecret(), future)
	if r := v.VerifyResultAt(fc, future); r != ResultOK {
		t.Fatal(r)
	}
	v2, err := NewReplayGuardedVerifier(stateSecret(), stateOpts(state)...)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(stateTestNow, 0)
	nc, _ := Generate(stateSecret(), now)
	if r := v2.VerifyResultAt(nc, now); r != ResultReplay {
		t.Fatalf("code from before the persisted step = %v, want replay", r)
	}
}

// The state is one fixed-size counter, however many codes were accepted.
func TestStateSizeIsBounded(t *testing.T) {
	state := filepath.Join(t.TempDir(), "totp.state")
	v, err := NewReplayGuardedVerifier(stateSecret(), stateOpts(state)...)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 200; i++ {
		at := time.Unix(stateTestNow+int64(i)*30, 0)
		code, _ := Generate(stateSecret(), at)
		if r := v.VerifyResultAt(code, at); r != ResultOK {
			t.Fatal(i, r)
		}
	}
	fi, err := os.Stat(state)
	if err != nil || fi.Size() > 64 {
		t.Fatalf("state file %v %v", fi, err)
	}
	ents, _ := os.ReadDir(filepath.Dir(state))
	for _, e := range ents {
		if strings.Contains(e.Name(), ".tmp-") {
			t.Errorf("temp file left behind: %s", e.Name())
		}
	}
}

// A write failure while recording the step refuses the code as UNAVAILABLE
// (not accepted, and not counted as a wrong code); once writing works again
// the same code is accepted. Mutation check: ignoring persist's error in
// VerifyResultAt accepts the code and fails this test.
func TestStatePersistFailureRefusesTheCode(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs a directory that refuses new files (not root, not Windows)")
	}
	dir := t.TempDir()
	state := filepath.Join(dir, "totp.state")
	v, err := NewReplayGuardedVerifier(stateSecret(), stateOpts(state)...)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Unix(stateTestNow, 0)
	code, _ := Generate(stateSecret(), at)
	if err := os.Chmod(dir, 0o500); err != nil { // no new files: the temp file cannot be made
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(dir, 0o700) }()
	if r := v.VerifyResultAt(code, at); r != ResultUnavailable {
		t.Fatalf("code with an unwritable state = %v, want unavailable", r)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if r := v.VerifyResultAt(code, at); r != ResultOK {
		t.Fatalf("the refused code must be usable once the state works: %v", r)
	}
}

// A deleted state file is a cold start: the codes used before are unknown, so
// the current step and its window are refused (about 90 s), and a restart
// after that is unaffected. Mutation check: loading a missing file as "no
// step used" (-1) fails the replay assertion.
func TestStateDeletedFileRefusesTheWindowAfterColdStart(t *testing.T) {
	state := filepath.Join(t.TempDir(), "totp.state")
	at := time.Unix(stateTestNow, 0)
	clock := WithClock(func() time.Time { return at })
	v, err := NewReplayGuardedVerifier(stateSecret(), WithStateFile(state), clock)
	if err != nil {
		t.Fatal(err)
	}
	// The window is refused on a first start too: nothing says it was unused.
	used, _ := Generate(stateSecret(), at)
	if r := v.VerifyResultAt(used, at); r != ResultReplay {
		t.Fatalf("code at a cold start = %v, want replay", r)
	}
	later := at.Add(120 * time.Second)
	lc, _ := Generate(stateSecret(), later)
	if r := v.VerifyResultAt(lc, later); r != ResultOK {
		t.Fatalf("code after the window = %v", r)
	}
	// Delete the file after a code was used: the restart must not accept it again.
	if err := os.Remove(state); err != nil {
		t.Fatal(err)
	}
	v2, err := NewReplayGuardedVerifier(stateSecret(), WithStateFile(state), WithClock(func() time.Time { return later }))
	if err != nil {
		t.Fatal(err)
	}
	if r := v2.VerifyResultAt(lc, later); r != ResultReplay {
		t.Fatalf("used code after the state file was deleted = %v, want replay", r)
	}
	// The cold-start step was persisted: a normal restart keeps it, no further wait.
	next := later.Add(120 * time.Second)
	nc, _ := Generate(stateSecret(), next)
	if r := v2.VerifyResultAt(nc, next); r != ResultOK {
		t.Fatal(r)
	}
	v3, err := NewReplayGuardedVerifier(stateSecret(), WithStateFile(state), WithClock(func() time.Time { return next }))
	if err != nil {
		t.Fatal(err)
	}
	if r := v3.VerifyResultAt(nc, next); r != ResultReplay {
		t.Fatalf("restart with a state file = %v", r)
	}
}

func TestStateLockTimeoutOptionAndDefault(t *testing.T) {
	p, _ := resolve(nil)
	if p.lockTimeout != DefaultStateLockTimeout || DefaultStateLockTimeout != 5*time.Second {
		t.Fatalf("default lock timeout = %v", p.lockTimeout)
	}
	p, _ = resolve([]Option{WithStateLockTimeout(42 * time.Second)})
	if p.lockTimeout != 42*time.Second {
		t.Fatalf("lock timeout = %v", p.lockTimeout)
	}
	p, _ = resolve([]Option{WithStateLockTimeout(0), WithStateLockTimeout(-1)})
	if p.lockTimeout != DefaultStateLockTimeout {
		t.Fatalf("a non-positive timeout must keep the default: %v", p.lockTimeout)
	}
}

// The corrupt-state message tells the operator to re-enrol, not to delete.
func TestStateCorruptMessageAdvisesReEnrol(t *testing.T) {
	state := filepath.Join(t.TempDir(), "totp.state")
	if err := os.WriteFile(state, []byte("junk"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := NewReplayGuardedVerifier(stateSecret(), stateOpts(state)...)
	if err == nil || !strings.Contains(err.Error(), "enroll-2fa") || strings.HasPrefix(err.Error(), "totp:") ||
		strings.Contains(err.Error(), "delete it only") {
		t.Fatalf("corrupt state error = %v", err)
	}
}

// A secret younger than the window cannot have had a code used, so a missing
// state file does not make it wait; an old secret does. Mutation check:
// ignoring enrolledAt fails the first assertion.
func TestStateYoungSecretStartsWithoutTheColdStartWait(t *testing.T) {
	at := time.Unix(stateTestNow, 0)
	clock := WithClock(func() time.Time { return at })
	code, _ := Generate(stateSecret(), at)
	young, err := NewReplayGuardedVerifier(stateSecret(), WithStateFile(filepath.Join(t.TempDir(), "s")), clock, WithEnrolledAt(at.Add(-20*time.Second)))
	if err != nil {
		t.Fatal(err)
	}
	if r := young.VerifyResultAt(code, at); r != ResultOK {
		t.Fatalf("a 20 s old secret = %v, want ok", r)
	}
	old, err := NewReplayGuardedVerifier(stateSecret(), WithStateFile(filepath.Join(t.TempDir(), "s")), clock, WithEnrolledAt(at.Add(-time.Hour)))
	if err != nil {
		t.Fatal(err)
	}
	if r := old.VerifyResultAt(code, at); r != ResultReplay {
		t.Fatalf("an hour old secret with no state file = %v, want replay", r)
	}
}

// A secret "created" in the future (clock skew, a copied mtime) is treated as
// unknown, so the cold-start guard still applies. Mutation check: dropping the
// age >= 0 test makes the future timestamp count as young and fails this test.
func TestStateFutureEnrolledAtDoesNotDisableTheGuard(t *testing.T) {
	at := time.Unix(stateTestNow, 0)
	code, _ := Generate(stateSecret(), at)
	v, err := NewReplayGuardedVerifier(stateSecret(), WithStateFile(filepath.Join(t.TempDir(), "s")),
		WithClock(func() time.Time { return at }), WithEnrolledAt(at.Add(48*time.Hour)))
	if err != nil {
		t.Fatal(err)
	}
	if r := v.VerifyResultAt(code, at); r != ResultReplay {
		t.Fatalf("a secret dated 48 h in the future = %v, want the cold-start refusal", r)
	}
}
