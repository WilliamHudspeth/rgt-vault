package vault

// RGT-549: two (or more) processes opening the same NEW vault at the same
// moment must end up sharing one keychain.json. Before the fix every opener
// took the fresh path and overwrote keychain.json with its own DEK, so all
// but the last writer's secrets became undecryptable.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/keychain"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/providers/providerstest"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/secfile"
)

const (
	envOpenDir   = "RGT_TEST_CONCURRENT_OPEN_DIR"
	envOpenID    = "RGT_TEST_CONCURRENT_OPEN_ID"
	envOpenStart = "RGT_TEST_CONCURRENT_OPEN_START" // unix nanoseconds
)

func concurrentName(i int) string { return fmt.Sprintf("secret_%02d", i) }

func concurrentValue(i int) string { return fmt.Sprintf("value-%02d", i) }

// assertAllReadable opens the vault once more and reads every secret.
func assertAllReadable(t *testing.T, dir string, key []byte, n int) {
	t.Helper()
	v := openT(t, Config{
		DBPath:     filepath.Join(dir, "vault.db"),
		Provider:   providerstest.NewMemoryFixed(key),
		PolicyYAML: allowAllPolicy,
	})
	defer func() { _ = v.Close() }()
	for i := 0; i < n; i++ {
		got, err := get(t, v, "ns", concurrentName(i), 0)
		if err != nil || got != concurrentValue(i) {
			t.Errorf("secret %d lost: got %q, err %v (keychain.json was overwritten by another opener)", i, got, err)
		}
	}
}

// TestConcurrentFirstOpenInProcess: goroutines, each with its own Vault (own
// database connections and keychain manager), race to create one new vault.
func TestConcurrentFirstOpenInProcess(t *testing.T) {
	const n = 8
	key := bytes.Repeat([]byte{0x5a}, 32)
	for round := 0; round < 3; round++ {
		dir := filepath.Join(t.TempDir(), "v")
		var (
			wg    sync.WaitGroup
			start = make(chan struct{})
			errs  = make([]error, n)
		)
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				<-start
				v, err := Open(context.Background(), Config{
					DBPath:     filepath.Join(dir, "vault.db"),
					Provider:   providerstest.NewMemoryFixed(key),
					PolicyYAML: allowAllPolicy,
					KDFParams:  testParams,
					RateLimit:  1_000_000,
				})
				if err != nil {
					errs[i] = err
					return
				}
				defer func() { _ = v.Close() }()
				errs[i] = v.SetSecret(context.Background(), SetSecretRequest{
					Name: concurrentName(i), Namespace: "ns", Agent: SystemAgent, Value: []byte(concurrentValue(i)),
				})
			}(i)
		}
		close(start)
		wg.Wait()
		for i, err := range errs {
			if err != nil {
				t.Fatalf("round %d opener %d: %v", round, i, err)
			}
		}
		assertAllReadable(t, dir, key, n)
	}
}

// TestConcurrentFirstOpenProcesses: the same race between real processes
// (this test binary re-executed), released together at a wall-clock instant.
func TestConcurrentFirstOpenProcesses(t *testing.T) {
	const n = 6
	key := bytes.Repeat([]byte{0x6b}, 32)
	for round := 0; round < 3; round++ {
		dir := t.TempDir()
		masterPath := filepath.Join(dir, "master.bin")
		if err := os.WriteFile(masterPath, key, 0o600); err != nil {
			t.Fatal(err)
		}
		start := time.Now().Add(400 * time.Millisecond)
		cmds := make([]*exec.Cmd, n)
		outs := make([]*bytes.Buffer, n)
		for i := range cmds {
			cmd := exec.Command(os.Args[0], "-test.run=^TestConcurrentOpenHelper$", "-test.count=1")
			cmd.Env = append(os.Environ(),
				envOpenDir+"="+dir, envOpenID+"="+strconv.Itoa(i), envOpenStart+"="+strconv.FormatInt(start.UnixNano(), 10))
			outs[i] = &bytes.Buffer{}
			cmd.Stdout, cmd.Stderr = outs[i], outs[i]
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			cmds[i] = cmd
		}
		for i, cmd := range cmds {
			if err := cmd.Wait(); err != nil {
				t.Fatalf("round %d child %d: %v\n%s", round, i, err, outs[i])
			}
		}
		assertAllReadable(t, dir, key, n)
	}
}

// TestConcurrentOpenHelper is the child side of TestConcurrentFirstOpenProcesses.
func TestConcurrentOpenHelper(t *testing.T) {
	dir := os.Getenv(envOpenDir)
	if dir == "" {
		t.Skip("helper process only")
	}
	id, _ := strconv.Atoi(os.Getenv(envOpenID))
	startNs, _ := strconv.ParseInt(os.Getenv(envOpenStart), 10, 64)
	time.Sleep(time.Until(time.Unix(0, startNs)))
	v, err := Open(context.Background(), Config{
		DBPath:     filepath.Join(dir, "vault.db"),
		Provider:   providerstest.File{Path: filepath.Join(dir, "master.bin")},
		PolicyYAML: allowAllPolicy,
		KDFParams:  testParams,
		RateLimit:  1_000_000,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "open:", err)
		os.Exit(3)
	}
	err = v.SetSecret(context.Background(), SetSecretRequest{
		Name: concurrentName(id), Namespace: "ns", Agent: SystemAgent, Value: []byte(concurrentValue(id)),
	})
	_ = v.Close()
	if err != nil {
		fmt.Fprintln(os.Stderr, "set:", err)
		os.Exit(4)
	}
	os.Exit(0)
}

// --- kill -9 of the opener that holds the init lock --------------------------

const (
	envKillDir   = "RGT_TEST_KILL_DIR"
	envKillPoint = "RGT_TEST_KILL_POINT" // "bootstrap": before keychain.json exists; "created": right after it was written
)

// stallProvider has a fixed master secret and parks the opener at a chosen
// point of the fresh-vault path, writing a marker file first so the test can
// kill it there.
type stallProvider struct {
	key    []byte
	dir    string
	point  string
	marker string
}

func (p *stallProvider) GetMasterSecret() ([]byte, error) { return append([]byte(nil), p.key...), nil }

func (p *stallProvider) stall(at string) {
	if p.point != at {
		return
	}
	// The marker appears complete or not at all: the test treats it as "this
	// process is parked, holding the lock".
	tmp := p.marker + ".tmp"
	if err := os.WriteFile(tmp, []byte(at), 0o600); err != nil {
		fmt.Fprintln(os.Stderr, "stall marker:", err)
		os.Exit(4)
	}
	if err := os.Rename(tmp, p.marker); err != nil {
		fmt.Fprintln(os.Stderr, "stall marker:", err)
		os.Exit(4)
	}
	// Park until SIGKILL. Not `select {}`: a process whose goroutines are all
	// blocked with no timer pending is killed by the runtime's deadlock
	// detector ("all goroutines are asleep"), which on some platforms ended the
	// "parked" child before the test could kill it. A sleeping timer is a pending
	// timer: no deadlock is ever reported.
	for {
		time.Sleep(time.Hour)
	}
}

func (p *stallProvider) BootstrapMasterSecret() error { p.stall("bootstrap"); return nil }

func (p *stallProvider) PreviousMasterSecret() ([]byte, error) { return nil, os.ErrNotExist }
func (p *stallProvider) ConfirmMasterSecret(string, []byte) error {
	p.stall("created") // keychain.json is on disk, the init lock is still held
	return nil
}
func (p *stallProvider) RecoveryHint() string { return "" }

// TestConcurrentOpenKillHelper is the child of TestConcurrentFirstOpenKill9.
func TestConcurrentOpenKillHelper(t *testing.T) {
	dir := os.Getenv(envKillDir)
	if dir == "" {
		t.Skip("helper process only")
	}
	p := &stallProvider{key: bytes.Repeat([]byte{0x7c}, 32), dir: dir, point: os.Getenv(envKillPoint),
		marker: filepath.Join(dir, "stalled")}
	_, err := Open(context.Background(), Config{DBPath: filepath.Join(dir, "vault.db"), Provider: p,
		PolicyYAML: allowAllPolicy, KDFParams: testParams, RateLimit: 1_000_000})
	fmt.Fprintln(os.Stderr, "open returned:", err)
	os.Exit(3) // it must be killed while parked
}

// A first opener killed with SIGKILL while it holds the init lock, before or
// right after it wrote keychain.json, must neither wedge nor corrupt the
// vault: the lock dies with the process, and the openers that were waiting
// on it create (or load) the keychain and lose no secret.
func TestConcurrentFirstOpenKill9(t *testing.T) {
	const n = 5
	key := bytes.Repeat([]byte{0x7c}, 32)
	for _, point := range []string{"bootstrap", "created"} {
		t.Run(point, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "v")
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(os.Args[0], "-test.run=^TestConcurrentOpenKillHelper$", "-test.count=1")
			cmd.Env = append(os.Environ(), envKillDir+"="+dir, envKillPoint+"="+point)
			// The child's output is read only after Wait has returned (exec's
			// copy goroutines finish before it does): `done` is closed after
			// result is set, and nothing reads result before it sees `done`.
			var childOut bytes.Buffer
			cmd.Stdout, cmd.Stderr = &childOut, &childOut
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			var (
				done   = make(chan struct{})
				result string // "<exit status>\n<output>", valid after <-done
			)
			go func() {
				err := cmd.Wait()
				result = fmt.Sprintf("%v\n%s", err, childOut.String())
				close(done)
			}()
			t.Cleanup(func() { _ = cmd.Process.Kill(); <-done })
			exited := func() bool {
				select {
				case <-done:
					return true
				default:
					return false
				}
			}
			// report is what the child said and how it ended, waiting briefly
			// for a child that is on its way out.
			report := func() string {
				select {
				case <-done:
					return result
				case <-time.After(5 * time.Second):
					return "(the child is still running)"
				}
			}
			// A child that ends before the kill means the scenario "killed
			// while holding the lock" was NOT tested: say why.
			childGone := func(when string) {
				t.Helper()
				t.Fatalf("the child exited %s; it must stay parked until it is killed. Exit status and output:\n%s", when, report())
			}

			// 1. Readiness: the child says it is parked (marker file), or it died.
			marker := filepath.Join(dir, "stalled")
			deadline := time.Now().Add(60 * time.Second)
			for {
				if _, err := os.Stat(marker); err == nil {
					break
				}
				if exited() {
					childGone("before it reached the stall point")
				}
				if time.Now().After(deadline) {
					_ = cmd.Process.Kill() // then read its output: only after it is gone
					t.Fatalf("the child never reached the stall point. Exit status and output:\n%s", report())
				}
				time.Sleep(5 * time.Millisecond)
			}
			// 2. It is parked, alive, and really holds what it should hold.
			if exited() {
				childGone("right after it reached the stall point")
			}
			_, kcErr := os.Stat(filepath.Join(dir, "keychain.json"))
			if (point == "created") != (kcErr == nil) {
				t.Fatalf("keychain.json present = %v at stall point %q", kcErr == nil, point)
			}
			lockPath := filepath.Join(dir, "keychain.json.init.lock")
			if unlock, err := secfile.TryLock(lockPath, 50*time.Millisecond); err == nil {
				unlock()
				// The lock is free: either the child died after the check above
				// (its lock went with it) or it never held it. Say which.
				t.Fatalf("the child is parked at %q but does not hold the init lock. Exit status and output:\n%s", point, report())
			} else if !errors.Is(err, secfile.ErrLockTimeout) {
				t.Fatalf("lock probe: %v", err)
			}

			// 3. The openers start. In the bootstrap case they must queue on the
			// lock the child holds: all but one use a polling stand-in for the
			// blocking lock (same flock, retried every 10 ms) that counts its
			// failed attempts, so the test KNOWS they are waiting on another
			// process; the last one uses the production blocking Lock.
			var (
				wg      sync.WaitGroup
				errs    = make([]error, n)
				waiting [n]atomic.Int64 // failed attempts per polling opener
				queued  = make(chan struct{}, n)
			)
			for i := 0; i < n; i++ {
				wg.Add(1)
				go func(i int) {
					defer wg.Done()
					cfg := Config{DBPath: filepath.Join(dir, "vault.db"),
						Provider: providerstest.NewMemoryFixed(key), PolicyYAML: allowAllPolicy, KDFParams: testParams, RateLimit: 1_000_000}
					cfg.testKeychainSeenMissing = func(string) { queued <- struct{}{} }
					if i < n-1 {
						cfg.testInitLock = func(path string) (func(), error) {
							for {
								unlock, err := secfile.TryLock(path, 0)
								if err == nil {
									return unlock, nil
								}
								if !errors.Is(err, secfile.ErrLockTimeout) {
									return nil, err
								}
								waiting[i].Add(1)
								time.Sleep(10 * time.Millisecond)
							}
						}
					}
					v, err := Open(context.Background(), cfg)
					if err != nil {
						errs[i] = err
						return
					}
					defer func() { _ = v.Close() }()
					errs[i] = v.SetSecret(context.Background(), SetSecretRequest{
						Name: concurrentName(i), Namespace: "ns", Agent: SystemAgent, Value: []byte(concurrentValue(i))})
				}(i)
			}
			if point == "bootstrap" {
				// No keychain.json yet: every opener sees "missing" and queues.
				for i := 0; i < n; i++ {
					select {
					case <-queued:
					case <-time.After(60 * time.Second):
						t.Fatalf("only %d of %d openers reached the init lock", i, n)
					}
				}
				for i := 0; i < n-1; i++ { // each polling opener has been refused the lock
					for waiting[i].Load() == 0 {
						if exited() {
							childGone("while the openers were queued behind it")
						}
						if time.Now().After(deadline.Add(60 * time.Second)) {
							t.Fatalf("opener %d never waited for the init lock", i)
						}
						time.Sleep(2 * time.Millisecond)
					}
				}
			} else {
				// keychain.json exists: the openers load it and finish WITHOUT the
				// lock, while the child is still parked holding it.
				finished := make(chan struct{})
				go func() { wg.Wait(); close(finished) }()
				select {
				case <-finished:
				case <-time.After(60 * time.Second):
					t.Fatalf("the openers did not finish while the child held the lock after creating keychain.json")
				}
				for i, err := range errs {
					if err != nil {
						t.Fatalf("opener %d while the child was parked at %q: %v", i, point, err)
					}
				}
			}
			if exited() {
				childGone("while the openers were queued behind it")
			}

			// 4. kill -9 the lock holder; the lock dies with it.
			if err := cmd.Process.Kill(); err != nil {
				t.Fatalf("kill: %v. Exit status and output:\n%s", err, report())
			}
			<-done
			wg.Wait()
			for i, err := range errs {
				if err != nil {
					t.Fatalf("opener %d after kill -9 at %q: %v", i, point, err)
				}
			}
			assertAllReadable(t, dir, key, n)
		})
	}
}

// Deterministic version of the race of review MED-1: the opener sees no
// keychain.json, and before it can take the init lock another opener creates
// the vault AND stores a secret. The late opener must then load that
// keychain; it must not decide "keychain missing but the vault holds secrets"
// from what it saw before it held the lock.
func TestFirstOpenerLosesRaceAfterWinnerStoredASecret(t *testing.T) {
	key := bytes.Repeat([]byte{0x3d}, 32)
	dir := filepath.Join(t.TempDir(), "v")
	dbPath := filepath.Join(dir, "vault.db")
	cfg := func() Config {
		return Config{DBPath: dbPath, Provider: providerstest.NewMemoryFixed(key), PolicyYAML: allowAllPolicy,
			KDFParams: testParams, RateLimit: 1_000_000}
	}
	var won bool
	hook := func(string) {
		if won {
			return
		}
		won = true
		w, err := Open(context.Background(), cfg()) // the winner, inside the loser's window
		if err != nil {
			t.Errorf("winner: %v", err)
			return
		}
		defer func() { _ = w.Close() }()
		if err := w.SetSecret(context.Background(), SetSecretRequest{
			Name: concurrentName(0), Namespace: "ns", Agent: SystemAgent, Value: []byte(concurrentValue(0))}); err != nil {
			t.Errorf("winner set: %v", err)
		}
	}
	loserCfg := cfg()
	loserCfg.testKeychainSeenMissing = hook // only the loser has the hook; the winner opens plainly

	loser, err := Open(context.Background(), loserCfg)
	if err != nil {
		t.Fatalf("the late opener failed: %v", err)
	}
	defer func() { _ = loser.Close() }()
	if got, err := get(t, loser, "ns", concurrentName(0), 0); err != nil || got != concurrentValue(0) {
		t.Fatalf("the late opener cannot read the winner's secret: %q, %v", got, err)
	}
}

// A truncated keychain.json next to an empty database is not taken for "no
// keychain yet": Open refuses it (ErrInvalidKeychain) and leaves the file as
// it found it (PR #88 review).
func TestOpenRefusesATruncatedKeychain(t *testing.T) {
	key := bytes.Repeat([]byte{0x3e}, 32)
	dir := filepath.Join(t.TempDir(), "v")
	cfg := Config{DBPath: filepath.Join(dir, "vault.db"), Provider: providerstest.NewMemoryFixed(key),
		PolicyYAML: allowAllPolicy, KDFParams: testParams}
	v, err := Open(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	kc := v.KeychainPath()
	_ = v.Close()
	raw, _ := os.ReadFile(kc)
	torn := raw[:len(raw)/2]
	if err := os.WriteFile(kc, torn, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(context.Background(), cfg); !errors.Is(err, keychain.ErrInvalidKeychain) {
		t.Fatalf("Open with a truncated keychain: %v, want ErrInvalidKeychain", err)
	}
	if after, _ := os.ReadFile(kc); !bytes.Equal(after, torn) {
		t.Fatal("Open changed the truncated keychain.json")
	}
}
