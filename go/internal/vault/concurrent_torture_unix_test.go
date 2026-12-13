//go:build unix

package vault

// RGT-549 torture tests (from the security review of PR #88): many real
// processes open the same NEW vault at random moments, each sets secrets, some
// are killed with SIGKILL at random points. No opener may fail, no secret that
// was reported stored may be lost, nothing may hang on a stale lock, and the
// database must stay intact. RGT_TORTURE_ROUNDS scales every test (default is
// a quick run; the review ran 600+ openers).

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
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

	"github.com/WilliamHudspeth/rgt-vault/go/internal/providers/providerstest"
	_ "modernc.org/sqlite"
)

const (
	envTDir   = "RGT_TORTURE_DIR"
	envTID    = "RGT_TORTURE_ID"
	envTStart = "RGT_TORTURE_START"
	envTSets  = "RGT_TORTURE_SETS"
)

func tortureOpen(dir string) (*Vault, error) {
	return Open(context.Background(), Config{
		DBPath:     filepath.Join(dir, "vault.db"),
		Provider:   providerstest.File{Path: filepath.Join(dir, "master.bin")},
		PolicyYAML: allowAllPolicy,
		KDFParams:  testParams,
		RateLimit:  1_000_000,
	})
}

// Child: open, set K secrets, report each success on stdout.
func TestConcurrentTortureHelper(t *testing.T) {
	dir := os.Getenv(envTDir)
	if dir == "" {
		t.Skip("helper only")
	}
	id, _ := strconv.Atoi(os.Getenv(envTID))
	startNs, _ := strconv.ParseInt(os.Getenv(envTStart), 10, 64)
	k, _ := strconv.Atoi(os.Getenv(envTSets))
	if k == 0 {
		k = 1
	}
	time.Sleep(time.Until(time.Unix(0, startNs)))
	v, err := tortureOpen(dir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "open:", err)
		os.Exit(3)
	}
	fmt.Println("OPEN-OK")
	for j := 0; j < k; j++ {
		name := fmt.Sprintf("s_%02d_%02d", id, j)
		if err := v.SetSecret(context.Background(), SetSecretRequest{
			Name: name, Namespace: "ns", Agent: SystemAgent, Value: []byte("val-" + name),
		}); err != nil {
			fmt.Fprintln(os.Stderr, "set:", err)
			os.Exit(4)
		}
		fmt.Println("SET-OK " + name)
	}
	_ = v.Close()
	os.Exit(0)
}

type tchild struct {
	cmd  *exec.Cmd
	out  *bytes.Buffer
	errb *bytes.Buffer
	mu   sync.Mutex
	sets []string
	done chan struct{}
}

func runRound(t *testing.T, dir string, n, sets int, killFrac float64, rng *rand.Rand) (ok []string, killed int, failed []string) {
	start := time.Now().Add(300 * time.Millisecond)
	children := make([]*tchild, n)
	for i := 0; i < n; i++ {
		c := &tchild{out: &bytes.Buffer{}, errb: &bytes.Buffer{}, done: make(chan struct{})}
		jitter := time.Duration(rng.Intn(20)) * time.Millisecond
		c.cmd = exec.Command(os.Args[0], "-test.run=^TestConcurrentTortureHelper$", "-test.count=1")
		c.cmd.Env = append(os.Environ(), envTDir+"="+dir, envTID+"="+strconv.Itoa(i),
			envTStart+"="+strconv.FormatInt(start.Add(jitter).UnixNano(), 10), envTSets+"="+strconv.Itoa(sets))
		pr, err := c.cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		c.cmd.Stderr = c.errb
		if err := c.cmd.Start(); err != nil {
			t.Fatal(err)
		}
		go func(c *tchild) {
			defer close(c.done)
			sc := bufio.NewScanner(pr)
			for sc.Scan() {
				line := sc.Text()
				if s, ok := strings.CutPrefix(line, "SET-OK "); ok {
					c.mu.Lock()
					c.sets = append(c.sets, s)
					c.mu.Unlock()
				}
			}
		}(c)
		children[i] = c
	}
	// Freeze a fraction for 0-80 ms at a random moment around the open
	// (SIGSTOP/SIGCONT): a process paused between its look at keychain.json
	// and its next step is what exposed the pre-fix ordering.
	for _, c := range children {
		if rng.Float64() < 0.5 {
			at := time.Until(start) + time.Duration(rng.Intn(60000))*time.Microsecond
			pause := time.Duration(rng.Intn(80000)) * time.Microsecond
			go func(c *tchild, at, pause time.Duration) {
				time.Sleep(at)
				_ = c.cmd.Process.Signal(syscall.SIGSTOP)
				time.Sleep(pause)
				_ = c.cmd.Process.Signal(syscall.SIGCONT)
			}(c, at, pause)
		}
	}
	// Kill a fraction at random moments around the open.
	for _, c := range children {
		if rng.Float64() < killFrac {
			d := time.Until(start) + time.Duration(rng.Intn(40000))*time.Microsecond
			go func(c *tchild, d time.Duration) {
				time.Sleep(d)
				_ = c.cmd.Process.Signal(syscall.SIGKILL)
			}(c, d)
		}
	}
	for i, c := range children {
		<-c.done
		err := c.cmd.Wait()
		c.mu.Lock()
		ok = append(ok, c.sets...)
		c.mu.Unlock()
		if err != nil {
			if ws, isWS := c.cmd.ProcessState.Sys().(syscall.WaitStatus); isWS && ws.Signaled() {
				killed++
			} else {
				failed = append(failed, fmt.Sprintf("child %d: %v: %s", i, err, c.errb.String()))
			}
		}
	}
	return ok, killed, failed
}

func verifyRound(t *testing.T, dir string, ok []string) {
	t.Helper()
	done := make(chan struct{})
	var v *Vault
	var err error
	go func() { v, err = tortureOpen(dir); close(done) }()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatalf("re-open hung (stuck lock?) in %s", dir)
	}
	if err != nil {
		ents, _ := os.ReadDir(dir)
		var names []string
		for _, e := range ents {
			names = append(names, e.Name())
		}
		t.Fatalf("re-open after round failed: %v (dir: %v)", err, names)
	}
	defer func() { _ = v.Close() }()
	for _, name := range ok {
		got, gerr := get(t, v, "ns", name, 0)
		if gerr != nil || got != "val-"+name {
			t.Errorf("LOST secret %s: %q %v", name, got, gerr)
		}
	}
	mustVerify(t, v)
	db, derr := sql.Open("sqlite", filepath.Join(dir, "vault.db"))
	if derr != nil {
		t.Fatal(derr)
	}
	defer db.Close()
	var ic string
	if err := db.QueryRow("PRAGMA integrity_check").Scan(&ic); err != nil || ic != "ok" {
		t.Errorf("integrity_check = %q %v", ic, err)
	}
}

func TestConcurrentTortureNoKill(t *testing.T) {
	if os.Getenv(envTDir) != "" {
		t.Skip()
	}
	rng := rand.New(rand.NewSource(time.Now().UnixNano()))
	rounds := 3
	if s := os.Getenv("RGT_TORTURE_ROUNDS"); s != "" {
		rounds, _ = strconv.Atoi(s)
	}
	for r := 0; r < rounds; r++ {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "master.bin"), bytes.Repeat([]byte{0x42}, 32), 0o600); err != nil {
			t.Fatal(err)
		}
		ok, killed, failed := runRound(t, dir, 10, 3, 0, rng)
		if len(failed) > 0 || killed > 0 {
			t.Fatalf("round %d: failed=%v killed=%d", r, failed, killed)
		}
		if len(ok) != 30 {
			t.Fatalf("round %d: %d sets reported", r, len(ok))
		}
		verifyRound(t, dir, ok)
	}
}

func TestConcurrentTortureKill9(t *testing.T) {
	if os.Getenv(envTDir) != "" {
		t.Skip()
	}
	seed := time.Now().UnixNano()
	t.Logf("seed %d", seed)
	rng := rand.New(rand.NewSource(seed))
	rounds := 4
	if s := os.Getenv("RGT_TORTURE_ROUNDS"); s != "" {
		rounds, _ = strconv.Atoi(s)
	}
	totalKilled, totalFailed := 0, 0
	for r := 0; r < rounds; r++ {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "master.bin"), bytes.Repeat([]byte{0x42}, 32), 0o600); err != nil {
			t.Fatal(err)
		}
		ok, killed, failed := runRound(t, dir, 8, 2, 0.6, rng)
		totalKilled += killed
		totalFailed += len(failed)
		for _, f := range failed {
			t.Errorf("round %d: an opener that was not killed failed: %s", r, f)
		}
		verifyRound(t, dir, ok)
		// A second wave on the same (possibly half-made) vault, no kills.
		ok2, _, failed2 := runRound(t, dir, 4, 2, 0, rng)
		for _, f := range failed2 {
			t.Errorf("round %d second-wave failure: %s", r, f)
		}
		verifyRound(t, dir, append(ok, ok2...))
	}
	t.Logf("killed %d, non-kill failures %d", totalKilled, totalFailed)
	if totalFailed != 0 {
		t.Fatalf("%d openers that were not killed failed", totalFailed)
	}
}

// Focused: openers spread over the window in which the first winner creates
// the keychain and writes its first secret.
func TestConcurrentTortureStatCountWindow(t *testing.T) {
	if os.Getenv(envTDir) != "" {
		t.Skip()
	}
	rng := rand.New(rand.NewSource(time.Now().UnixNano()))
	rounds := 4
	if s := os.Getenv("RGT_TORTURE_ROUNDS"); s != "" {
		rounds, _ = strconv.Atoi(s)
	}
	bad := 0
	for r := 0; r < rounds; r++ {
		dir := t.TempDir()
		_ = os.WriteFile(filepath.Join(dir, "master.bin"), bytes.Repeat([]byte{0x42}, 32), 0o600)
		start := time.Now().Add(300 * time.Millisecond)
		var cmds []*exec.Cmd
		var errs []*bytes.Buffer
		for i := 0; i < 16; i++ {
			c := exec.Command(os.Args[0], "-test.run=^TestConcurrentTortureHelper$", "-test.count=1")
			jit := time.Duration(rng.Intn(40000)) * time.Microsecond
			c.Env = append(os.Environ(), envTDir+"="+dir, envTID+"="+strconv.Itoa(i),
				envTStart+"="+strconv.FormatInt(start.Add(jit).UnixNano(), 10), envTSets+"=1")
			b := &bytes.Buffer{}
			c.Stderr = b
			if err := c.Start(); err != nil {
				t.Fatal(err)
			}
			cmds = append(cmds, c)
			errs = append(errs, b)
		}
		for i, c := range cmds {
			if err := c.Wait(); err != nil {
				bad++
				t.Logf("round %d child %d: %v %s", r, i, err, strings.TrimSpace(errs[i].String()))
			}
		}
	}
	if bad > 0 {
		t.Errorf("%d openers failed", bad)
	}
}
