package mcp_test

// RGT-540: the kill switch seen through a real MCP client (go-sdk) and the
// real router. While the freeze file exists every tool call that reaches
// the vault fails closed with the server's VaultFrozen answer; removing the
// file restores service.

import (
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"

	rgtmcp "github.com/WilliamHudspeth/rgt-vault/go/internal/mcp"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/server"
)

func TestSDKClient_FreezeFileFailsClosed(t *testing.T) {
	freeze := filepath.Join(privateDir(t), "freeze")
	rb := startRealBackendWith(t, func(o *server.StackOptions) { o.FreezeFile = freeze })
	rb.seed(t, "prod", "api-key", "s3cr3t-value")

	s := rgtmcp.NewServer(rb.URL, rb.AgentToken)
	_ = s.SetAgent(rgtmcp.DefaultAgent)
	s.SetLogger(log.New(io.Discard, "", 0))
	cs, ctx := sdkSession(t, s)
	execute := func() (string, bool) {
		return callTool(t, cs, ctx, "execute_secret", map[string]any{"namespace": "prod", "name": "api-key", "action": "echo"})
	}
	capability := func(ttl int) (string, bool) {
		tok, err := rb.signer.Sign("bot", "secrets.echo", 1, nil, ttl)
		if err != nil {
			t.Fatal(err)
		}
		return callTool(t, cs, ctx, "execute_capability", map[string]any{
			"capability": "secrets.echo", "agent_id": "bot", "capability_token": tok, "payload": map[string]any{"message": "hi"}})
	}
	if txt, isErr := execute(); isErr {
		t.Fatalf("execute_secret before the freeze: %q", txt)
	}

	if err := os.WriteFile(freeze, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	const want = "VaultFrozen: the vault is frozen by the operator"
	if txt, isErr := execute(); !isErr || !strings.HasPrefix(txt, want) || !strings.Contains(txt, "(HTTP 503") {
		t.Fatalf("execute_secret while frozen: (%q, %v), want %q", txt, isErr, want)
	}
	if txt, isErr := capability(201); !isErr || !strings.HasPrefix(txt, want) {
		t.Fatalf("execute_capability while frozen: (%q, %v)", txt, isErr)
	}
	for _, tool := range []string{"lease_secret", "list_secrets", "list_capabilities"} {
		txt, isErr := callTool(t, cs, ctx, tool, map[string]any{"namespace": "prod", "name": "api-key"})
		if !isErr || strings.Contains(txt, "s3cr3t-value") || !strings.Contains(txt, "frozen") {
			t.Fatalf("%s while frozen: (%q, %v)", tool, txt, isErr)
		}
	}

	if err := os.Remove(freeze); err != nil {
		t.Fatal(err)
	}
	if txt, isErr := execute(); isErr {
		t.Fatalf("execute_secret after the freeze: %q", txt)
	}
	if txt, isErr := capability(202); isErr {
		t.Fatalf("execute_capability after the freeze: %q", txt)
	}
}

// privateDir returns a fresh 0700 directory: the freeze file's directory
// must not be writable by others (the test umask may be 002).
func privateDir(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	if err := os.Chmod(d, 0o700); err != nil {
		t.Fatal(err)
	}
	r, err := filepath.EvalSymlinks(d) // the server watches the resolved path
	if err != nil {
		t.Fatal(err)
	}
	return r
}
