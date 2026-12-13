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
	"regexp"
	"strings"
	"testing"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/auth"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/kdf"
	rgtmcp "github.com/WilliamHudspeth/rgt-vault/go/internal/mcp"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/providers/providerstest"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/server"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/store"
)

// Only "bot" in "prod" is allowed: "secret-ns" is a denied namespace.
const honeyPolicy = `rules:
  - effect: allow
    agent: bot
    namespace: prod
    purpose: "*"
    action: "*"
`

func TestSDKClient_HoneytokenIsIndistinguishableFromADenial(t *testing.T) {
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
	for _, h := range [][2]string{{"prod", "AWS_ROOT_KEY"}, {"secret-ns", "HONEY2"}} {
		if err := st.AddHoneytoken(context.Background(), h[0], h[1]); err != nil {
			t.Fatal(err)
		}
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
	incident := regexp.MustCompile(`incident [0-9a-f]+`)
	// (honeytoken in an allowed namespace), (honeytoken in a denied
	// namespace) and (a real policy denial) must read the same, byte for
	// byte except the incident id, for both tools.
	targets := []struct{ label, ns, name string }{
		{"decoy, allowed namespace", "prod", "AWS_ROOT_KEY"},
		{"decoy, denied namespace", "secret-ns", "HONEY2"},
		{"real denial", "secret-ns", "REAL"},
	}
	for _, tool := range []string{"lease_secret", "execute_secret"} {
		var first string
		for _, tg := range targets {
			args := map[string]any{"namespace": tg.ns, "name": tg.name}
			if tool == "execute_secret" {
				args["action"] = "echo"
			}
			txt, isErr := callTool(t, cs, ctx, tool, args)
			if !isErr {
				t.Fatalf("%s/%s succeeded: %q", tool, tg.label, txt)
			}
			if strings.Contains(txt, tg.name) || strings.Contains(strings.ToLower(txt), "honeytoken") {
				t.Errorf("%s/%s: identifiable: %q", tool, tg.label, txt)
			}
			norm := incident.ReplaceAllString(txt, "incident X")
			if norm != "PolicyDeniedError: access denied (HTTP 403, incident X)" {
				t.Errorf("%s/%s: unexpected text %q", tool, tg.label, txt)
			}
			if first == "" {
				first = norm
			} else if norm != first {
				t.Errorf("%s/%s differs from the first target: %q vs %q", tool, tg.label, norm, first)
			}
		}
	}
	// The operator's log keeps the backend's answer. Since RGT-555 the server
	// itself no longer says "Honeytoken access detected" to any client (the
	// audit row HONEYTOKEN_TRIGGERED is where the operator sees the decoy), so
	// the log carries the same denial text a real denial has.
	if !strings.Contains(logs.String(), "denied read access") || strings.Contains(logs.String(), "Honeytoken access detected") {
		t.Errorf("operator log: %q", logs.String())
	}
	var trips int
	rows, err := st.GetAuditLog(context.Background(), 200)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if r.Action == "HONEYTOKEN_TRIGGERED" {
			trips++
		}
	}
	if trips != 4 { // two decoys, two tools
		t.Errorf("HONEYTOKEN_TRIGGERED rows = %d, want 4", trips)
	}
}
