package hooks

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/logging/logtest"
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

// The nil-logger default is the process logger at the time of the call (under
// `serve`, the hardened one: the lines reach every sink), and a zero-value hook
// does not panic.
func TestLogRedactionHookNilLoggerUsesProcessLogger(t *testing.T) {
	var buf bytes.Buffer
	logtest.Install(t, &buf)
	h := NewLogRedactionHook(nil)
	errMsg := "x\nlevel=ERROR msg=forged master_key=mk_PLANTED_0003 key=hunter2-planted"
	h.OnCapabilityComplete(RequestContext{AgentID: "a"}, false, &errMsg)
	(&LogRedactionHook{}).OnSecretAccess(RequestContext{AgentID: "a"}, "n", "lease") // must not panic
	out := buf.String()
	if strings.Contains(out, "mk_PLANTED_0003") || strings.Contains(out, "hunter2-planted") || !strings.HasPrefix(out, "time=") {
		t.Errorf("default logger output: %q", out)
	}
	if !strings.Contains(out, "component=hooks") {
		t.Errorf("not through the process logger:\n%s", out)
	}
}

// The hook's own sensitive-key list (key, seed, private, ...) applies to free
// text, not only to parameter maps.
func TestLogRedactionHookScrubsFreeTextByItsOwnKeyList(t *testing.T) {
	var buf bytes.Buffer
	h := NewLogRedactionHook(slog.New(slog.NewTextHandler(&buf, nil)))
	h.OnSecretAccess(RequestContext{AgentID: "key=hunter2-planted"}, "seed: abcd-planted private=zzz-planted", "lease")
	out := buf.String()
	for _, p := range []string{"hunter2-planted", "abcd-planted", "zzz-planted"} {
		if strings.Contains(out, p) {
			t.Errorf("leaks %q: %s", p, out)
		}
	}
}

// Same for the hook's agent-controlled fields.
func TestLogRedactionHookPEMCutByTheBoundLeavesNoBody(t *testing.T) {
	var buf bytes.Buffer
	h := NewLogRedactionHook(slog.New(slog.NewTextHandler(&buf, nil)))
	body := strings.Repeat("MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7\n", 20)
	pem := "agent " + strings.Repeat("x", 60) + " -----BEGIN PRIVATE KEY-----\n" + body + "-----END PRIVATE KEY-----"
	h.OnSecretAccess(RequestContext{AgentID: pem}, pem, "lease")
	if strings.Contains(buf.String(), "MIIEvQ") {
		t.Errorf("PEM body logged:\n%.400s", buf.String())
	}
}
