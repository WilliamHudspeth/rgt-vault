package hooks

import (
	"bytes"
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/vault"
)

// A plain slog handler is not safe against forging or credentials; the hook
// scrubs every line itself, so even a caller-supplied plain logger cannot be
// made to leak (agent ids, capability ids, names and error text are
// agent-controlled).
func TestLogRedactionHookScrubsForPlainLogger(t *testing.T) {
	var buf bytes.Buffer
	h := NewLogRedactionHook(slog.New(slog.NewTextHandler(&buf, nil)))
	c := RequestContext{AgentID: "bot\nlevel=ERROR msg=forged\x1b[31m", CapabilityID: "cap secret=tok_PLANTED_0001", Version: "1"}
	errMsg := "upstream refused the credential Authorization: Bearer tok_PLANTED_0002 totp_code=135790"
	h.OnCapabilityComplete(c, false, &errMsg)
	h.OnSecretAccess(c, "name\r\nERROR forged master_key=mk_PLANTED_0003", "lease")
	h.OnCapabilityRequest(c, map[string]any{"note": "totp_code=135790", "n": 1})
	out := buf.String()
	for _, p := range []string{"tok_PLANTED_0001", "tok_PLANTED_0002", "mk_PLANTED_0003", "135790"} {
		if strings.Contains(out, p) {
			t.Errorf("leaks %q:\n%s", p, out)
		}
	}
	if strings.Count(out, "\n") != 3 || strings.ContainsAny(strings.TrimSuffix(out, "\n"), "\x1b\r") || strings.Contains(out, "\nlevel=ERROR") || strings.Contains(out, "\nERROR forged") {
		t.Errorf("log lines forged or not one per event:\n%s", out)
	}
}

// Consult (the vault.Hook path) logs through the same scrubbed route.
func TestLogRedactionHookConsultIsScrubbed(t *testing.T) {
	var buf bytes.Buffer
	h := NewLogRedactionHook(slog.New(slog.NewTextHandler(&buf, nil)))
	name := "n\nERROR forged master_key=mk_PLANTED_0003"
	if _, err := h.Consult(t.Context(), vault.HookRequest{Agent: "a\nb", Operation: "lease", SecretName: &name}); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if strings.Contains(out, "mk_PLANTED_0003") || strings.Count(out, "\n") != 1 {
		t.Errorf("consult line: %q", out)
	}
}

// The nil-logger default is the hardened logger on stderr, not the plain slog
// default.
func TestLogRedactionHookDefaultLoggerIsHardened(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	prev := os.Stderr
	os.Stderr = w
	h := NewLogRedactionHook(nil)
	os.Stderr = prev
	errMsg := "x\nlevel=ERROR msg=forged master_key=mk_PLANTED_0003"
	h.OnCapabilityComplete(RequestContext{AgentID: "a"}, false, &errMsg)
	w.Close()
	out, _ := io.ReadAll(r)
	if strings.Contains(string(out), "mk_PLANTED_0003") || strings.Count(string(out), "\n") != 1 || !strings.HasPrefix(string(out), "time=") {
		t.Errorf("default logger output: %q", out)
	}
}
