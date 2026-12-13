//go:build unix

package servecmd

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/tlstest"
)

// reopenLogFile sends SIGHUP five times, each one only after the previous was
// handled (a "log file reopened" record in the file). A signal still in flight
// when the daemon stops would arrive with no handler left and kill the test
// binary ("signal: hangup") under load.
func reopenLogFile(t *testing.T, logPath string) {
	t.Helper()
	for i := 1; i <= 5; i++ {
		if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
			t.Fatal(err)
		}
		waitFor(t, "the SIGHUP to be handled", func() bool {
			b, _ := os.ReadFile(logPath)
			return strings.Count(string(b), "log file reopened") >= i
		})
	}
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// logrotate's sequence: rename the active file, create a new empty one, send
// SIGHUP. The daemon must reopen the path and write to the NEW file.
func TestSIGHUPReopensLogFile(t *testing.T) {
	dir := filepath.Join(secureDir(t), "logs")
	logPath := filepath.Join(dir, "rgt-vault.log")
	r := startTLS(t, "--port", "0", "--log-file", logPath)
	do(t, "GET", "http://"+r.addr+"/healthz?marker=before", "", "")

	rotated := logPath + ".1"
	if err := os.Rename(logPath, rotated); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(logPath, nil, 0o600); err != nil { // logrotate's `create`
		t.Fatal(err)
	}
	if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the reopen record in the new file", func() bool {
		b, _ := os.ReadFile(logPath)
		return strings.Contains(string(b), "log file reopened")
	})
	do(t, "GET", "http://"+r.addr+"/healthz?marker=after", "", "")
	waitFor(t, "a request record in the new file", func() bool {
		b, _ := os.ReadFile(logPath)
		return strings.Contains(string(b), "http_request")
	})

	old, _ := os.ReadFile(rotated)
	fresh, _ := os.ReadFile(logPath)
	if !strings.Contains(string(old), "Starting HTTP server") {
		t.Errorf("the rotated file lost its history:\n%s", old)
	}
	if strings.Contains(string(fresh), "Starting HTTP server") {
		t.Errorf("startup record leaked into the new file (it was not reopened):\n%s", fresh)
	}
	if strings.Contains(string(old), "log file reopened") {
		t.Errorf("post-rotation records went to the rotated file:\n%s", old)
	}
	fi, err := os.Stat(logPath)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("new log file: %v mode %v, want 0600", err, fi)
	}
	r.stop()
}

// One SIGHUP does both jobs: the TLS certificate is reloaded AND the log file
// reopened.
func TestSIGHUPReloadsTLSAndReopensLogFile(t *testing.T) {
	ca := tlstest.NewCA(t)
	f := ca.Localhost(t, t.TempDir())
	logPath := filepath.Join(secureDir(t), "both.log")
	r := startTLS(t, tlsArgs(f, "--tls-reload-interval", "0", "--log-file", logPath)...)
	first := serial(t, r.addr, ca)
	want := replaceCert(t, ca, f)
	if first == want {
		t.Fatal("test setup: same serial")
	}
	if err := os.Rename(logPath, logPath+".1"); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	waitSerial(t, r.addr, ca, want)
	waitFor(t, "the log file to be recreated by the reopen", func() bool {
		b, _ := os.ReadFile(logPath)
		return strings.Contains(string(b), "log file reopened")
	})
}

// A failed reopen keeps logging to the old file and says so on stderr.
func TestSIGHUPReopenFailureKeepsOldFile(t *testing.T) {
	dir := filepath.Join(secureDir(t), "logs")
	logPath := filepath.Join(dir, "rgt-vault.log")
	r := startTLS(t, "--port", "0", "--log-file", logPath)
	// Make the path a directory: Reopen must refuse it.
	if err := os.Rename(logPath, logPath+".1"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(logPath, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the reopen failure on stderr", func() bool {
		return strings.Contains(r.logs.String(), "could not reopen the log file")
	})
	do(t, "GET", "http://"+r.addr+"/healthz", "", "")
	waitFor(t, "records still reaching the old file", func() bool {
		b, _ := os.ReadFile(logPath + ".1")
		return strings.Contains(string(b), "http_request")
	})
}

// A SIGHUP during start-up (logrotate sends one every day) must not kill the
// daemon: exit 129 counts as a clean stop for systemd's Restart=on-failure, so
// it would stay down (RGT-512 review M1). The process catches it from the very
// start (CaptureFreezeSignalsEarly, as main does) and replays it once the
// handler is attached.
func TestSIGHUPDuringStartupDoesNotKillTheDaemon(t *testing.T) {
	CaptureFreezeSignalsEarly()
	t.Cleanup(StopEarlyCapture)
	logPath := filepath.Join(secureDir(t), "startup.log")

	stop := make(chan struct{})
	done := make(chan struct{})
	go func() { // HUP every few ms while the vault is being opened (Argon2) and the server starts
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
				_ = syscall.Kill(os.Getpid(), syscall.SIGHUP)
				time.Sleep(5 * time.Millisecond)
			}
		}
	}()
	r := startTLS(t, "--port", "0", "--log-file", logPath)
	close(stop)
	<-done
	// Still alive and serving, and the daemon's own handler took over.
	do(t, "GET", "http://"+r.addr+"/healthz", "", "")
	// The HUPs sent during start-up were replayed and logged "reopened" already:
	// wait until that count stops moving, then send one more and wait for ITS
	// record. Stopping the daemon with a signal still in flight would leave the
	// signal no handler and kill the test binary.
	reopened := func() int { b, _ := os.ReadFile(logPath); return strings.Count(string(b), "log file reopened") }
	base, stable := reopened(), 0
	for stable < 10 {
		time.Sleep(20 * time.Millisecond)
		if n := reopened(); n != base {
			base, stable = n, 0
		} else {
			stable++
		}
	}
	if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "SIGHUP handled after start-up", func() bool { return reopened() > base })
}

// A HUP that arrived BEFORE Run (between process start and the handler) is
// replayed, not lost.
func TestEarlySIGHUPIsReplayed(t *testing.T) {
	CaptureFreezeSignalsEarly()
	t.Cleanup(StopEarlyCapture)
	if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	logPath := filepath.Join(secureDir(t), "early.log")
	startTLS(t, "--port", "0", "--log-file", logPath)
	waitFor(t, "the early SIGHUP to be replayed", func() bool {
		b, _ := os.ReadFile(logPath)
		return strings.Contains(string(b), "log file reopened")
	})
}
