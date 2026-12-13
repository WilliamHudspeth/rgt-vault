//go:build unix

package store

// RGT-563: real process death (SIGKILL) at every statement boundary of every
// migration, and several processes migrating the same database while some of
// them are killed.

import (
	"bytes"
	"context"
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
)

const (
	envMigDB    = "RGT_TEST_MIGRATE_DB"
	envMigKill  = "RGT_TEST_MIGRATE_KILL"  // "version:boundary", empty: never
	envMigStart = "RGT_TEST_MIGRATE_START" // unix nanoseconds
)

// Child: open the database; die with SIGKILL at the requested boundary.
func TestMigrateHelper(t *testing.T) {
	path := os.Getenv(envMigDB)
	if path == "" {
		t.Skip("helper only")
	}
	if ns, err := strconv.ParseInt(os.Getenv(envMigStart), 10, 64); err == nil {
		time.Sleep(time.Until(time.Unix(0, ns)))
	}
	var kv, kk = -1, -1
	if spec := os.Getenv(envMigKill); spec != "" {
		_, _ = fmt.Sscanf(spec, "%d:%d", &kv, &kk)
	}
	hook := func(v, d, ops int) error {
		if v == kv && d == kk {
			_ = syscall.Kill(os.Getpid(), syscall.SIGKILL)
			select {} // not reached
		}
		return nil
	}
	s, err := openWith(context.Background(), path, openOptions{migrateHook: hook})
	if err != nil {
		fmt.Fprintln(os.Stderr, "open:", err)
		os.Exit(3)
	}
	_ = s.Close()
	fmt.Println("OPEN-OK")
	os.Exit(0)
}

func helperCmd(path, kill string, start time.Time) *exec.Cmd {
	cmd := exec.Command(os.Args[0], "-test.run=^TestMigrateHelper$", "-test.count=1")
	cmd.Env = append(os.Environ(), envMigDB+"="+path, envMigKill+"="+kill,
		envMigStart+"="+strconv.FormatInt(start.UnixNano(), 10))
	return cmd
}

func killed(err error) bool {
	ee, ok := err.(*exec.ExitError)
	if !ok {
		return false
	}
	ws, ok := ee.Sys().(syscall.WaitStatus)
	return ok && ws.Signaled() && ws.Signal() == syscall.SIGKILL
}

// TestMigrateKill9EveryBoundary: SIGKILL the process at every statement
// boundary of every migration (database at the preceding schema version, with
// data); the next normal open must migrate it correctly.
func TestMigrateKill9EveryBoundary(t *testing.T) {
	bs := boundaries(t)
	for v := 1; v <= 5; v++ {
		referenceDump(t, v-1)
	}
	for v := 1; v <= 5; v++ {
		for k := 0; k < bs[v]; k++ {
			t.Run(fmt.Sprintf("migration%d/boundary%d", v, k), func(t *testing.T) {
				t.Parallel()
				path := filepath.Join(t.TempDir(), "vault.db")
				if v-1 >= 0 {
					buildAt(t, path, v-1)
					seed(t, path, v-1)
				}
				cmd := helperCmd(path, fmt.Sprintf("%d:%d", v, k), time.Now())
				var out bytes.Buffer
				cmd.Stdout, cmd.Stderr = &out, &out
				if err := cmd.Run(); !killed(err) {
					t.Fatalf("child was not SIGKILLed at the seam: %v\n%s", err, out.String())
				}
				verifyFinal(t, path, v-1).Close()
			})
		}
	}
}

// TestMigrateConcurrentKill9: N processes open the same not-yet-migrated
// database at once; about half are killed at a random boundary of a random
// migration. Every process that was not killed must open successfully, and the
// survivor database must end at the final schema with the data intact.
func TestMigrateConcurrentKill9(t *testing.T) {
	rounds := 3
	if s := os.Getenv("RGT_TORTURE_ROUNDS"); s != "" {
		if n, err := strconv.Atoi(s); err == nil && n > 0 {
			rounds = n
		}
	}
	for s := -1; s <= 4; s++ {
		referenceDump(t, s)
	}
	bs := boundaries(t)
	rng := rand.New(rand.NewSource(time.Now().UnixNano()))
	for round := 0; round < rounds; round++ {
		start := rng.Intn(6) - 1 // -1..4
		path := filepath.Join(t.TempDir(), "vault.db")
		if start >= 0 {
			buildAt(t, path, start)
			seed(t, path, start)
		}
		const n = 10
		begin := time.Now().Add(250 * time.Millisecond)
		type res struct {
			err  error
			out  string
			kill string
		}
		results := make([]res, n)
		var wg sync.WaitGroup
		for i := 0; i < n; i++ {
			kill := ""
			if rng.Intn(2) == 0 {
				v := rng.Intn(5) + 1
				kill = fmt.Sprintf("%d:%d", v, rng.Intn(bs[v]))
			}
			cmd := helperCmd(path, kill, begin.Add(time.Duration(rng.Intn(15))*time.Millisecond))
			var out bytes.Buffer
			cmd.Stdout, cmd.Stderr = &out, &out
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				results[i] = res{err: cmd.Run(), out: out.String(), kill: kill}
			}(i)
			// cmd.Run is started in the goroutine: keep the loop's rng use serial.
		}
		wg.Wait()
		for i, r := range results {
			switch {
			case r.err == nil:
			case r.kill != "" && killed(r.err):
			default:
				t.Errorf("round %d (start %d) child %d (kill=%q) failed although it was not killed: %v\n%s",
					round, start, i, r.kill, r.err, strings.TrimSpace(r.out))
			}
		}
		verifyFinal(t, path, start).Close()
	}
}
