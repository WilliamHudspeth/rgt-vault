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
			v, err := NewReplayGuardedVerifier(stateSecret(), WithStateFile(state))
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
			if _, err := NewReplayGuardedVerifier(stateSecret(), WithStateFile(state)); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(leftover); !os.IsNotExist(err) {
				t.Fatalf("stale temp file survived the load: %v", err)
			}
		})
	}
}

func kill9Child() {
	v, err := NewReplayGuardedVerifier(stateSecret(), WithStateFile(os.Getenv("TOTP_KILL9_STATE")))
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
	a, err := NewReplayGuardedVerifier(stateSecret(), WithStateFile(state))
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewReplayGuardedVerifier(stateSecret(), WithStateFile(state))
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
		v, err := NewReplayGuardedVerifier(stateSecret(), WithStateFile(state))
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
			v, err := NewReplayGuardedVerifier(secret, WithStateFile(state))
			if err != nil {
				t.Fatal(err)
			}
			plant(state)
			// While running: the genuine code is refused (not accepted, not a replay).
			if r := v.VerifyResultAt(code, at); r != ResultInvalid {
				t.Fatalf("code with an untrusted state file = %v, want invalid (fail closed)", r)
			}
			// At start: the server refuses to come up.
			if _, err := NewReplayGuardedVerifier(secret, WithStateFile(state)); err == nil {
				t.Fatal("a verifier was built on an untrusted state file")
			}
		})
	}
}

// A lock that stays held refuses codes instead of hanging or accepting.
func TestStateLockTimeoutFailsClosed(t *testing.T) {
	defer func(d time.Duration) { stateLockTimeout = d }(stateLockTimeout)
	state := filepath.Join(t.TempDir(), "totp.state")
	v, err := NewReplayGuardedVerifier(stateSecret(), WithStateFile(state))
	if err != nil {
		t.Fatal(err)
	}
	stateLockTimeout = 150 * time.Millisecond
	unlock, err := secfile.Lock(state + ".lock")
	if err != nil {
		t.Fatal(err)
	}
	at := time.Unix(stateTestNow, 0)
	code, _ := Generate(stateSecret(), at)
	start := time.Now()
	if r := v.VerifyResultAt(code, at); r != ResultInvalid {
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
	v, err := NewReplayGuardedVerifier(stateSecret(), WithStateFile(state))
	if err != nil {
		t.Fatal(err)
	}
	future := time.Unix(stateTestNow+3600, 0)
	fc, _ := Generate(stateSecret(), future)
	if r := v.VerifyResultAt(fc, future); r != ResultOK {
		t.Fatal(r)
	}
	v2, err := NewReplayGuardedVerifier(stateSecret(), WithStateFile(state))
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
	v, err := NewReplayGuardedVerifier(stateSecret(), WithStateFile(state))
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
