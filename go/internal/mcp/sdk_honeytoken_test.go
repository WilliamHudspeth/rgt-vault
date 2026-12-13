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
	// Through MCP, for both tools: a decoy in a namespace the agent may use
	// reads like a name that does not exist, a decoy in a denied namespace
	// like a real policy denial; byte for byte except the incident id and the
	// name.
	pairs := []struct{ label, ns, decoy, plain string }{
		{"allowed namespace vs missing name", "prod", "AWS_ROOT_KEY", "NO_SUCH_KEY"},
		{"denied namespace vs real denial", "secret-ns", "HONEY2", "REAL"},
	}
	norm := func(txt, name string) string {
		return strings.ReplaceAll(incident.ReplaceAllString(txt, "incident X"), name, "NAME")
	}
	for _, tool := range []string{"lease_secret", "execute_secret"} {
		for _, pr := range pairs {
			var got [2]string
			for i, name := range []string{pr.decoy, pr.plain} {
				args := map[string]any{"namespace": pr.ns, "name": name}
				if tool == "execute_secret" {
					args["action"] = "echo"
				}
				txt, isErr := callTool(t, cs, ctx, tool, args)
				if !isErr {
					t.Fatalf("%s/%s succeeded: %q", tool, pr.label, txt)
				}
				if strings.Contains(strings.ToLower(txt), "honeytoken") {
					t.Errorf("%s/%s: identifiable: %q", tool, pr.label, txt)
				}
				got[i] = norm(txt, name)
			}
			if got[0] != got[1] {
				t.Errorf("%s/%s: decoy reads %q, the plain answer is %q", tool, pr.label, got[0], got[1])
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
