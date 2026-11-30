package mcp_test

// RGT-536 review (MED-1): through the real stack, a honeytoken name must look
// to the model like any other refused name.

import (
	"context"
	"io"
	"log"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/auth"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/kdf"
	rgtmcp "github.com/WilliamHudspeth/rgt-vault/go/internal/mcp"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/providers/providerstest"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/server"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/store"
)

const honeyPolicy = `rules:
  - effect: allow
    agent: "*"
    namespace: "*"
    purpose: "*"
    action: "*"
`

func TestSDKClient_HoneytokenLooksLikeAnOrdinaryDenial(t *testing.T) {
	dir := t.TempDir()
	policy := filepath.Join(dir, "policy.yaml")
	if err := os.WriteFile(policy, []byte(honeyPolicy), 0o600); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(dir, "vault", "vault.db")
	stack, err := server.OpenStack(context.Background(), server.StackOptions{
		DBPath: dbPath, PolicyFile: policy, MasterProvider: providerstest.NewMemory(),
		KDFParams: kdf.Params{MemoryCost: 1024, TimeCost: 1, Parallelism: 1},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stack.Close() })
	st, err := store.Open(context.Background(), dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.AddHoneytoken(context.Background(), "prod", "AWS_ROOT_KEY"); err != nil {
		t.Fatal(err)
	}

	tokens := auth.OpenStore(filepath.Join(dir, "tokens.json"))
	tok, _, err := tokens.Mint(auth.MintOptions{Agent: "bot", Scopes: []auth.Scope{auth.ScopeAgent, auth.ScopeLease}})
	if err != nil {
		t.Fatal(err)
	}
	h, err := server.New(server.Config{Vault: stack.Vault, Tokens: tokens, Actions: stack.Actions, Capabilities: stack.Capabilities})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)

	logs := &lockedBuf{}
	s := rgtmcp.NewServer(srv.URL, tok)
	s.SetLogger(log.New(io.MultiWriter(logs), "", 0))
	cs, ctx := sdkSession(t, s)
	key := map[string]any{"namespace": "prod", "name": "AWS_ROOT_KEY"}
	exec := map[string]any{"namespace": "prod", "name": "AWS_ROOT_KEY", "action": "echo"}

	for tool, args := range map[string]map[string]any{"lease_secret": key, "execute_secret": exec} {
		txt, isErr := callTool(t, cs, ctx, tool, args)
		if !isErr {
			t.Fatalf("%s on a honeytoken succeeded: %q", tool, txt)
		}
		if strings.Contains(txt, "AWS_ROOT_KEY") || strings.Contains(strings.ToLower(txt), "honeytoken") {
			t.Errorf("%s: the honeytoken is identifiable: %q", tool, txt)
		}
		if !strings.HasPrefix(txt, "PolicyDeniedError: access denied (HTTP 403, incident ") {
			t.Errorf("%s: not shaped like an ordinary denial: %q", tool, txt)
		}
	}
	// The operator's log keeps the real reason.
	if !strings.Contains(logs.String(), "Honeytoken access detected") {
		t.Errorf("operator log lacks the real detail: %q", logs.String())
	}
}
