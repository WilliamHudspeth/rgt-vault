//go:build unix

package vault

// RGT-562 torture tests: real processes rotate, open and rotate on stale
// handles, and are killed with SIGKILL (also at the exact points between the
// provider switch, the epoch commit and the rename, through the test seams) or
// frozen with SIGSTOP. Whatever the pattern, the vault must re-open afterwards
// with the old or the new master and no secret may be lost. Both real
// providers are covered: the file provider (key file, .prev, .lock) and the
// keyring provider over a fake backend that survives the death of its writer
// (dirKeyring).
//
// RGT_TORTURE_ROUNDS scales the random test and the number of repetitions of
// the scripted matrix (default: a quick run). The test uses os.Args[0] as the
// child, so it runs under -race and any GOMAXPROCS unchanged.

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/providers"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/store"
)

const (
	envRTDir   = "RGT_RT_DIR"
	envRTKind  = "RGT_RT_KIND"
	envRTRole  = "RGT_RT_ROLE"
	envRTMode  = "RGT_RT_MODE"
	envRTID    = "RGT_RT_ID"
	envRTSeed  = "RGT_RT_SEED"
	envRTStart = "RGT_RT_START"
	envRTDur   = "RGT_RT_DUR_MS"
	envRTKill  = "RGT_RT_SEAMKILL" // percent chance to SIGKILL itself at each seam
	envRTOp    = "RGT_RT_OP"
	envRTPhase = "RGT_RT_PHASE"
	envRTSync  = "RGT_RT_SYNC"
)

func rtKind(name string) provKind {
	for _, k := range realProviders() {
		if k.name == name {
			return k
		}
	}
	panic("unknown provider kind " + name)
}

func selfKill() {
	_ = syscall.Kill(os.Getpid(), syscall.SIGKILL)
	time.Sleep(time.Hour) // not reached
}

// exitOpen ends a child whose open failed for good: exit 7 when the vault was
// killed inside the window between the provider's switch of the master and
// the write of the new keychain (the error says the PREVIOUS master opens it:
// the documented restore-previous / mv .prev step applies), exit 3 otherwise.
func exitOpen(what string, err error) {
	fmt.Fprintln(os.Stderr, what+":", err)
	if strings.Contains(err.Error(), "PREVIOUS master secret") {
		os.Exit(7)
	}
	os.Exit(3)
}

func openRetry(dir string, k provKind, within time.Duration) (*Vault, error) {
	deadline := time.Now().Add(within)
	for {
		v, err := openReal(nopTB{}, dir, k)
		if err == nil {
			return v, nil
		}
		if time.Now().After(deadline) {
			return nil, err
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// nopTB lets the provider builders (which take a testing.TB) run in a child.
type nopTB struct{ testing.TB }

func (nopTB) Fatal(a ...any) { fmt.Fprintln(os.Stderr, a...); os.Exit(5) }

func runOp(v *Vault, op string) error {
	switch op {
	case "master":
		return v.RotateMaster(context.Background())
	case "dek":
		return v.RotateDEK(context.Background())
	}
	return fmt.Errorf("unknown op %q", op)
}

func classify(err error) string {
	switch {
	case err == nil:
		return "OK"
	case errors.Is(err, ErrStaleHandle):
		return "STALE"
	case errors.Is(err, ErrRotationPending):
		return "PENDING"
	case errors.Is(err, ErrInconsistent):
		return "INCONSISTENT"
	default:
		return "ERR"
	}
}

// reportOp prints the outcome of a rotation (the parent counts them) and
// fails the child if the error is the old misleading rollback wording.
func reportOp(op string, err error) {
	c := classify(err)
	fmt.Printf("ROT %s %s\n", op, c)
	if c == "ERR" {
		fmt.Printf("ERRMSG %s: %.160s\n", op, strings.ReplaceAll(err.Error(), "\n", " "))
	}
	if err != nil && strings.Contains(err.Error(), "Rollback attack") {
		fmt.Fprintln(os.Stderr, "a rotation reported a rollback attack:", err)
		os.Exit(6)
	}
}

func chaosSeams(v *Vault, pct int, rng *rand.Rand) {
	if pct <= 0 {
		return
	}
	maybe := func() {
		if rng.Intn(100) < pct {
			selfKill()
		}
	}
	v.testBeforeSwap = func() error { maybe(); return nil }
	v.testMasterPreCommit = func() error { maybe(); return nil }
	v.testAfterCommit = func() { maybe() }
	v.testRewriteRow = func(n int) error {
		if n == 3 {
			maybe()
		}
		return nil
	}
}

// Child process of the torture tests (skipped when run normally).
func TestRotateTortureHelper(t *testing.T) {
	dir := os.Getenv(envRTDir)
	if dir == "" {
		t.Skip("helper only")
	}
	k := rtKind(os.Getenv(envRTKind))
	role := os.Getenv(envRTRole)
	id, _ := strconv.Atoi(os.Getenv(envRTID))
	seed, _ := strconv.ParseInt(os.Getenv(envRTSeed), 10, 64)
	rng := rand.New(rand.NewSource(seed + int64(id)))
	pct, _ := strconv.Atoi(os.Getenv(envRTKill))
	startNs, _ := strconv.ParseInt(os.Getenv(envRTStart), 10, 64)

	switch role {
	case "chaos":
		mode := os.Getenv(envRTMode)
		durMs, _ := strconv.Atoi(os.Getenv(envRTDur))
		h, err := openRetry(dir, k, 8*time.Second)
		if err != nil {
			exitOpen("open", err)
		}
		chaosSeams(h, pct, rng)
		fmt.Println("OPEN-OK")
		time.Sleep(time.Until(time.Unix(0, startNs)))
		deadline := time.Now().Add(time.Duration(durMs) * time.Millisecond)
		n := 0
		for time.Now().Before(deadline) {
			if h.usable() != nil { // broken by a failed rotation: re-open, as an operator would
				_ = h.Close()
				if h, err = openRetry(dir, k, 8*time.Second); err != nil {
					exitOpen("re-open", err)
				}
				chaosSeams(h, pct, rng)
			}
			switch rng.Intn(7) {
			case 0, 1:
				reportOp("master", h.RotateMaster(context.Background()))
			case 2:
				if mode == "mixed" {
					reportOp("dek", h.RotateDEK(context.Background()))
				} else if err := setRT(h, id, &n); err != nil {
					fmt.Fprintln(os.Stderr, "set:", err)
				}
			case 3:
				if mode == "mixed" {
					reportOp("master", h.RotateMaster(context.Background()))
				} else if err := setRT(h, id, &n); err != nil {
					fmt.Fprintln(os.Stderr, "set:", err)
				}
			case 4: // a fresh open: completes any pending rotation
				_ = h.Close()
				if h, err = openRetry(dir, k, 8*time.Second); err != nil {
					exitOpen("re-open", err)
				}
				chaosSeams(h, pct, rng)
			default:
				time.Sleep(time.Duration(rng.Intn(15)) * time.Millisecond)
			}
		}
		_ = h.Close()
		os.Exit(0)

	case "holder": // scripted: open, wait for the go signal, rotate on the (by then stale) handle
		sync := os.Getenv(envRTSync)
		h, err := openRetry(dir, k, 8*time.Second)
		if err != nil {
			exitOpen("open", err)
		}
		fmt.Println("OPEN-OK")
		for {
			if _, err := os.Stat(filepath.Join(sync, "go")); err == nil {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		reportOp(os.Getenv(envRTOp), runOp(h, os.Getenv(envRTOp)))
		_ = h.Close()
		os.Exit(0)

	case "killer": // scripted: rotate and die at the chosen point
		h, err := openRetry(dir, k, 8*time.Second)
		if err != nil {
			exitOpen("open", err)
		}
		switch os.Getenv(envRTPhase) {
		case "swap": // after the epoch commit, before the rename
			h.testBeforeSwap = func() error { selfKill(); return nil }
		case "precommit": // after the provider switched the master, before the commit
			h.testMasterPreCommit = func() error { selfKill(); return nil }
		case "rewrite": // inside the DEK rewrite transaction
			h.testRewriteRow = func(n int) error {
				if n == 2 {
					selfKill()
				}
				return nil
			}
		}
		fmt.Println("OPEN-OK")
		_ = runOp(h, os.Getenv(envRTOp))
		os.Exit(4) // must not complete
	}
}

func setRT(h *Vault, id int, n *int) error {
	name := fmt.Sprintf("c%02d_%04d", id, *n)
	*n++
	err := h.SetSecret(context.Background(), SetSecretRequest{
		Name: name, Namespace: "ns", Agent: SystemAgent, Value: []byte("val-" + name),
	})
	if err == nil {
		fmt.Println("SET-OK " + name)
	}
	return err
}

// ---- parent side ----

type rtChild struct {
	cmd  *exec.Cmd
	errb *bytes.Buffer
	mu   sync.Mutex
	sets []string
	rots map[string]int
	done chan struct{}
	out  chan string // every stdout line
}

func startChild(t *testing.T, env ...string) *rtChild {
	t.Helper()
	c := &rtChild{errb: &bytes.Buffer{}, rots: map[string]int{}, done: make(chan struct{}), out: make(chan string, 4096)}
	c.cmd = exec.Command(os.Args[0], "-test.run=^TestRotateTortureHelper$", "-test.count=1")
	c.cmd.Env = append(os.Environ(), env...)
	pr, err := c.cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	c.cmd.Stderr = c.errb
	if err := c.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() {
		defer close(c.done)
		sc := bufio.NewScanner(pr)
		for sc.Scan() {
			line := sc.Text()
			switch {
			case strings.HasPrefix(line, "SET-OK "):
				c.mu.Lock()
				c.sets = append(c.sets, strings.TrimPrefix(line, "SET-OK "))
				c.mu.Unlock()
			case strings.HasPrefix(line, "ERRMSG "):
				c.mu.Lock()
				c.rots[line]++
				c.mu.Unlock()
			case strings.HasPrefix(line, "ROT "):
				c.mu.Lock()
				c.rots[strings.TrimPrefix(line, "ROT ")]++
				c.mu.Unlock()
			}
			select {
			case c.out <- line:
			default:
			}
		}
	}()
	return c
}

func (c *rtChild) waitLine(want string, within time.Duration) bool {
	timeout := time.After(within)
	for {
		select {
		case l := <-c.out:
			if l == want {
				return true
			}
		case <-c.done:
			return false
		case <-timeout:
			return false
		}
	}
}

// exited waits for the child and says whether SIGKILL ended it.
func (c *rtChild) exited() (killed bool, err error) {
	<-c.done
	err = c.cmd.Wait()
	if err != nil {
		if ws, ok := c.cmd.ProcessState.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			return true, nil
		}
	}
	return false, err
}

func rtEnv(dir string, k provKind, kv ...string) []string {
	return append([]string{envRTDir + "=" + dir, envRTKind + "=" + k.name}, kv...)
}

func rtRounds(def int) int {
	if s := os.Getenv("RGT_TORTURE_ROUNDS"); s != "" {
		n, _ := strconv.Atoi(s)
		return n
	}
	return def
}

// seedVault creates the vault with a few secrets under the provider.
func seedVault(t *testing.T, dir string, k provKind, n int) []string {
	t.Helper()
	v := mustOpenReal(t, dir, k)
	defer func() { _ = v.Close() }()
	var names []string
	for i := 0; i < n; i++ {
		name := fmt.Sprintf("seed_%02d", i)
		set(t, v, "ns", name, "val-"+name)
		names = append(names, name)
	}
	return names
}

var restoredPrevious int // rounds that needed the documented restore-previous step (logged)

func tryOpen(t *testing.T, dir string, k provKind, label string) (*Vault, error) {
	t.Helper()
	var v *Vault
	var err error
	done := make(chan struct{})
	go func() { v, err = openReal(t, dir, k); close(done) }()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatalf("%s: re-open hung (stuck lock?) in %s", label, dir)
	}
	return v, err
}

// openVerifiable re-opens the vault. A kill between the provider's switch of
// the master and the write of the re-wrapped keychain leaves keychain.json
// under the PREVIOUS master, which the provider kept: Open then refuses with
// that very message and changes nothing, and the operator's documented step
// (file: mv <key>.prev <key>; keyring: provider keyring restore-previous)
// restores it. Any other failure to open is a bug.
func openVerifiable(t *testing.T, dir string, k provKind, label string) *Vault {
	t.Helper()
	v, err := tryOpen(t, dir, k, label)
	if err != nil && strings.Contains(err.Error(), "PREVIOUS master secret") {
		restoredPrevious++
		switch k.name {
		case "file":
			key := filepath.Join(dir, "master.key")
			if rerr := os.Rename(key+".prev", key); rerr != nil {
				t.Fatalf("%s: restore-previous (mv .prev key): %v", label, rerr)
			}
		case "keyring":
			p := k.mk(t, dir).(*providers.KeyringProvider)
			st, serr := store.Open(context.Background(), filepath.Join(dir, "vault.db"))
			if serr != nil {
				t.Fatal(serr)
			}
			id, ierr := st.VaultID(context.Background())
			_ = st.Close()
			if ierr != nil {
				t.Fatal(ierr)
			}
			abs, _ := filepath.Abs(filepath.Join(dir, "keychain.json"))
			p.BindVaultPath(abs)
			if berr := p.BindVault(id); berr != nil {
				t.Fatal(berr)
			}
			unlock, lerr := p.LockVault()
			if lerr != nil {
				t.Fatal(lerr)
			}
			prev := k.mk(t, dir).(*providers.KeyringProvider)
			prev.BindVaultPath(abs)
			_ = prev.BindVault(id)
			prev.UsePreviousSecret()
			p.ShareLock(prev)
			rerr := p.RestorePreviousSecret(func() error {
				vv, oerr := openReal(t, dir, k)
				if oerr == nil {
					_ = vv.Close()
				}
				return oerr
			})
			unlock()
			if rerr != nil {
				t.Fatalf("%s: restore-previous: %v", label, rerr)
			}
		}
		v, err = tryOpen(t, dir, k, label)
	}
	if err != nil {
		ents, _ := os.ReadDir(dir)
		var names []string
		for _, e := range ents {
			names = append(names, e.Name())
		}
		t.Fatalf("%s: THE VAULT NO LONGER OPENS: %v (dir: %v)", label, err, names)
	}
	return v
}

// verifyRT is the acceptance check: the vault re-opens (no hang), loses no
// secret, its audit chain and database are intact, no pending rotation or
// orphan key temp file is left, and it can rotate both keys again.
func verifyRT(t *testing.T, dir string, k provKind, want []string, label string) {
	t.Helper()
	v := openVerifiable(t, dir, k, label)
	defer func() { _ = v.Close() }()
	for _, name := range want {
		if got, gerr := get(t, v, "ns", name, 0); gerr != nil || got != "val-"+name {
			t.Errorf("%s: LOST secret %s: %q %v", label, name, got, gerr)
		}
	}
	mustVerify(t, v)
	// A keychain.json.new that is still there after a successful open is the
	// leftover of a rotation killed before its commit (Open never deletes a
	// .new: another process may be staging one); the follow-up rotations below
	// must replace it.
	if k.name == "file" {
		ents, _ := os.ReadDir(dir)
		for _, e := range ents {
			if strings.HasPrefix(e.Name(), ".master.key.tmp-") || strings.HasPrefix(e.Name(), ".master.key.prev.vault-id.tmp-") {
				t.Errorf("%s: orphan temp file %s survived the open", label, e.Name())
			}
		}
	}
	db, derr := sql.Open("sqlite", filepath.Join(dir, "vault.db"))
	if derr != nil {
		t.Fatal(derr)
	}
	var ic string
	if err := db.QueryRow("PRAGMA integrity_check").Scan(&ic); err != nil || ic != "ok" {
		t.Errorf("%s: integrity_check = %q %v", label, ic, err)
	}
	_ = db.Close()
	// Still operable: both rotations work and nothing is lost by them.
	if err := v.RotateMaster(context.Background()); err != nil {
		t.Errorf("%s: RotateMaster after recovery: %v", label, err)
	}
	if err := v.RotateDEK(context.Background()); err != nil {
		t.Errorf("%s: RotateDEK after recovery: %v", label, err)
	}
	for _, name := range want {
		if got, gerr := get(t, v, "ns", name, 0); gerr != nil || got != "val-"+name {
			t.Errorf("%s: LOST secret %s after the follow-up rotations: %q %v", label, name, got, gerr)
		}
	}
}

// TestRotateTortureScripted is the deterministic matrix: B rotates and is
// killed at a chosen point of its rotation; A, a handle opened BEFORE B (a
// `serve` taking POST /v1/rotate), then rotates. Master 1: file and keyring.
func TestRotateTortureScripted(t *testing.T) {
	if os.Getenv(envRTDir) != "" {
		t.Skip()
	}
	type scenario struct{ killerOp, phase string }
	scenarios := []scenario{{"master", "swap"}, {"dek", "swap"}, {"master", "precommit"}, {"dek", "rewrite"}}
	reps := rtRounds(2)
	for r := 0; r < reps; r++ {
		for _, k := range realProviders() {
			for _, sc := range scenarios {
				for _, holderOp := range []string{"master", "dek"} {
					label := fmt.Sprintf("round %d %s killer=%s@%s holder=%s", r, k.name, sc.killerOp, sc.phase, holderOp)
					dir := t.TempDir()
					seeded := seedVault(t, dir, k, 8)
					sync := t.TempDir()

					holder := startChild(t, rtEnv(dir, k, envRTRole+"=holder", envRTID+"=1", envRTOp+"="+holderOp, envRTSync+"="+sync)...)
					if !holder.waitLine("OPEN-OK", 30*time.Second) {
						t.Fatalf("%s: holder did not open: %s", label, holder.errb.String())
					}
					killer := startChild(t, rtEnv(dir, k, envRTRole+"=killer", envRTID+"=2", envRTOp+"="+sc.killerOp, envRTPhase+"="+sc.phase)...)
					killed, err := killer.exited()
					if !killed {
						t.Fatalf("%s: the killer was not killed at its seam (err %v): %s", label, err, killer.errb.String())
					}
					if err := os.WriteFile(filepath.Join(sync, "go"), nil, 0o600); err != nil {
						t.Fatal(err)
					}
					hk, herr := holder.exited()
					if hk || herr != nil {
						t.Fatalf("%s: the holder failed: killed=%v %v: %s", label, hk, herr, holder.errb.String())
					}
					verifyRT(t, dir, k, seeded, label)
				}
			}
		}
	}
}

// runChaosRound starts n chaos children, freezes some and kills some.
func runChaosRound(t *testing.T, dir string, k provKind, mode string, n int, killFrac float64, seamPct int, durMs int, rng *rand.Rand) (sets []string, killed int, rots map[string]int, failures []string) {
	start := time.Now().Add(400 * time.Millisecond)
	children := make([]*rtChild, n)
	seed := rng.Int63()
	for i := 0; i < n; i++ {
		children[i] = startChild(t, rtEnv(dir, k, envRTRole+"=chaos", envRTMode+"="+mode, envRTID+"="+strconv.Itoa(i),
			envRTSeed+"="+strconv.FormatInt(seed, 10), envRTStart+"="+strconv.FormatInt(start.UnixNano(), 10),
			envRTDur+"="+strconv.Itoa(durMs), envRTKill+"="+strconv.Itoa(seamPct))...)
	}
	for _, c := range children { // freeze a fraction for a while, at a random moment
		if rng.Float64() < 0.4 {
			at := time.Until(start) + time.Duration(rng.Intn(durMs))*time.Millisecond
			pause := time.Duration(rng.Intn(120)) * time.Millisecond
			go func(c *rtChild) {
				time.Sleep(at)
				_ = c.cmd.Process.Signal(syscall.SIGSTOP)
				time.Sleep(pause)
				_ = c.cmd.Process.Signal(syscall.SIGCONT)
			}(c)
		}
	}
	for _, c := range children { // SIGKILL a fraction at random moments
		if rng.Float64() < killFrac {
			d := time.Until(start) + time.Duration(rng.Intn(durMs))*time.Millisecond
			go func(c *rtChild) {
				time.Sleep(d)
				_ = c.cmd.Process.Signal(syscall.SIGKILL)
			}(c)
		}
	}
	rots = map[string]int{}
	for i, c := range children {
		kd, err := c.exited()
		var ee *exec.ExitError
		if kd {
			killed++
		} else if errors.As(err, &ee) && ee.ExitCode() == 7 {
			// the child found the vault in the restore-previous window; verifyRT performs that step
		} else if err != nil {
			failures = append(failures, fmt.Sprintf("child %d: %v: %s", i, err, c.errb.String()))
		}
		c.mu.Lock()
		sets = append(sets, c.sets...)
		for k, v := range c.rots {
			rots[k] += v
		}
		c.mu.Unlock()
	}
	return
}

func TestRotateTortureRandom(t *testing.T) {
	if os.Getenv(envRTDir) != "" {
		t.Skip()
	}
	seed := time.Now().UnixNano()
	t.Logf("seed %d", seed)
	rng := rand.New(rand.NewSource(seed))
	rounds := rtRounds(2)
	totalKilled := 0
	totals := map[string]int{}
	for r := 0; r < rounds; r++ {
		for _, k := range realProviders() {
			for _, mode := range []string{"master", "mixed"} {
				label := fmt.Sprintf("round %d %s/%s", r, k.name, mode)
				dir := t.TempDir()
				want := seedVault(t, dir, k, 10)
				sets, killed, rots, failures := runChaosRound(t, dir, k, mode, 6, 0.5, 6, 1500, rng)
				totalKilled += killed
				for k, v := range rots {
					totals[k] += v
				}
				for _, f := range failures {
					t.Errorf("%s: a child that was not killed failed: %s", label, f)
				}
				want = append(want, sets...)
				verifyRT(t, dir, k, want, label)
				// A second wave on the same, possibly half-rotated vault, no kills.
				sets2, _, _, failures2 := runChaosRound(t, dir, k, mode, 4, 0, 0, 800, rng)
				for _, f := range failures2 {
					t.Errorf("%s second wave: %s", label, f)
				}
				verifyRT(t, dir, k, append(want, sets2...), label+" (second wave)")
			}
		}
	}
	t.Logf("children killed: %d; rotation outcomes: %v; vaults that needed restore-previous: %d", totalKilled, totals, restoredPrevious)
}
