package server

import (
	"context"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/actions"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/providers/providerstest"
)

// RGT-509: StackOptions.OwnAddrs reaches the HTTP actions, so an agent cannot
// aim a leased secret at the vault's own listen address. Fails if the wiring
// in stack.go is dropped.
func TestStackRefusesItsOwnAddress(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("vault api"))
	}))
	t.Cleanup(srv.Close)
	port := srv.URL[strings.LastIndex(srv.URL, ":")+1:]

	open := func(own *actions.AddrSet) *Stack {
		dir := t.TempDir()
		master := make([]byte, 32)
		_, _ = rand.Read(master)
		s, err := OpenStack(context.Background(), StackOptions{
			DBPath:              filepath.Join(dir, "vault", "vault.db"),
			MasterProvider:      providerstest.File{Path: writeFile(t, filepath.Join(dir, "master.bin"), string(master))},
			AllowPrivateNetwork: true,
			KDFParams:           testKDF,
			OwnAddrs:            own,
			actionsOverride: func(c *actions.Config) {
				c.UnrestrictedDestinations = true
				pool := srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
				c.RootCAs = pool
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		return s
	}
	secret := []byte("tok_0123456789abcdef0123")
	params := map[string]any{"url": srv.URL + "/v1/whoami"}

	// the configured address first, then (as serve does after Listen) the real one
	set, err := actions.NewAddrSet("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := open(set)
	if err := set.Set("127.0.0.1:" + port); err != nil {
		t.Fatal(err)
	}
	_, err = s.Actions.Execute(context.Background(), "http_get_with_auth", secret, params)
	if err == nil || !strings.Contains(err.Error(), "own address") {
		t.Fatalf("own address not refused: %v", err)
	}
	if hits.Load() != 0 {
		t.Fatal("the request reached the own address")
	}
	// without OwnAddrs the same call goes through (the check is the wiring's doing)
	s2 := open(nil)
	if out, err := s2.Actions.Execute(context.Background(), "http_get_with_auth", secret, params); err != nil || out["body_text"] != "vault api" {
		t.Fatalf("control: %v %v", out, err)
	}
}

// A malformed own address in the actions config stops the stack from opening
// (fail closed) rather than leaving the vault's own API unprotected.
func TestStackRefusesAMalformedOwnAddress(t *testing.T) {
	dir := t.TempDir()
	master := make([]byte, 32)
	_, _ = rand.Read(master)
	_, err := OpenStack(context.Background(), StackOptions{
		DBPath:         filepath.Join(dir, "vault", "vault.db"),
		MasterProvider: providerstest.File{Path: writeFile(t, filepath.Join(dir, "master.bin"), string(master))},
		KDFParams:      testKDF,
		actionsOverride: func(c *actions.Config) {
			c.OwnAddresses = []string{"127.0.0.1"} // no port
		},
	})
	if err == nil || !strings.Contains(err.Error(), "own address") {
		t.Fatalf("OpenStack: %v", err)
	}
}
