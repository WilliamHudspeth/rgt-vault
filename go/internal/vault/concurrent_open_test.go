package vault

// RGT-549: two (or more) processes opening the same NEW vault at the same
// moment must end up sharing one keychain.json. Before the fix every opener
// took the fresh path and overwrote keychain.json with its own DEK, so all
// but the last writer's secrets became undecryptable.

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/providers/providerstest"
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
