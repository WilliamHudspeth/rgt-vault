package servecmd

import (
	"bytes"
	"context"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/actions"
)

// RGT-509: serve hands the HTTP actions the address its listener really
// bound, also for --port 0, so the vault's own API is never a destination.
func TestServeRegistersItsOwnAddresses(t *testing.T) {
	e := map[string]string{
		"RGT_VAULT_TOKEN_FILE": filepath.Join(t.TempDir(), "srv.token"),
		"RGT_VAULT_DB":         filepath.Join(t.TempDir(), "vault", "vault.db"),
	}
	set := make(chan *actions.AddrSet, 1)
	ready := make(chan string, 1)
	done := make(chan error, 1)
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		done <- execute(ctx, []string{"--port", "0"}, Env{
			Getenv: env(e), Stdout: &bytes.Buffer{}, LogOutput: &bytes.Buffer{},
			Ready:      func(a string) { ready <- a },
			OnOwnAddrs: func(s *actions.AddrSet) { set <- s },
		})
	}()
	var addr string
	select {
	case addr = <-ready:
	case err := <-done:
		t.Fatalf("serve exited early: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("server did not start")
	}
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Error("shutdown timed out")
		}
	}()
	_, port, _ := net.SplitHostPort(addr)
	if port == "0" || port == "" {
		t.Fatalf("no real port in %q", addr)
	}
	var s *actions.AddrSet
	select {
	case s = <-set:
	case <-time.After(5 * time.Second):
		t.Fatal("no own-address set")
	}
	cfg := actions.Config{OwnAddrSet: s}
	// a request aimed at the bound address is the server's own, by any loopback name
	for _, h := range []string{"127.0.0.1", "localhost", "localhost."} {
		if !cfg.IsOwnAddress(h, port) {
			t.Errorf("%s:%s is not recognised as the server's own address", h, port)
		}
	}
	if cfg.IsOwnAddress("127.0.0.1", "1") {
		t.Error("another port counted as own")
	}
}

// A host the own-address check cannot parse must stop serve at start-up: the
// protection of the vault's own API is never silently off.
func TestServeFailsClosedOnAnUnusableOwnAddress(t *testing.T) {
	e := map[string]string{
		"RGT_VAULT_TOKEN_FILE": filepath.Join(t.TempDir(), "srv.token"),
		"RGT_VAULT_DB":         filepath.Join(t.TempDir(), "vault", "vault.db"),
	}
	called := false
	err := execute(context.Background(), []string{"--host", "bad host", "--port", "0", "--allow-insecure-non-loopback"}, Env{
		Getenv: env(e), Stdout: &bytes.Buffer{}, LogOutput: &bytes.Buffer{},
		Ready: func(string) { called = true },
	})
	if err == nil || !strings.Contains(err.Error(), "own address") {
		t.Fatalf("serve --host 'bad host': %v", err)
	}
	if called {
		t.Fatal("the server started")
	}
}
