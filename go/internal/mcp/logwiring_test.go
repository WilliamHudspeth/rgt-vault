package mcp

import (
	"bytes"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/logging/logtest"
)

// What the MCP server logs about a failing backend (transport errors name the
// URL; response bodies are backend-controlled) goes through the Redactor and is
// control-character encoded, whether it logs to a logger it was given or to the
// process logger.
func TestMCPLogsAreScrubbedAndEncoded(t *testing.T) {
	const (
		tok  = "tok_PLANTED_0001"
		totp = "135790"
		mk   = "mk_PLANTED_0002"
	)
	hostile := "secret=" + tok + "/totp_code=" + totp + "/master_key=" + mk
	check := func(t *testing.T, out string) {
		t.Helper()
		for _, p := range []string{tok, totp, mk} {
			if strings.Contains(out, p) {
				t.Errorf("leaks %q:\n%s", p, out)
			}
		}
		if !strings.Contains(out, "backend unreachable") || !strings.Contains(out, "component=mcp") && !strings.Contains(out, "tool=lease_secret") {
			t.Errorf("failure not logged:\n%s", out)
		}
		if strings.Count(out, "\ntime=") != 0 {
			t.Errorf("forged record:\n%s", out)
		}
	}
	args := map[string]any{"namespace": hostile, "name": "n\nlevel=ERROR msg=forged"}

	t.Run("given logger", func(t *testing.T) {
		var buf bytes.Buffer
		s := NewServer("http://127.0.0.1:1", "agent-bearer-SECRET")
		s.SetLogger(testLogger(&buf))
		if text, isErr := s.callTool("lease_secret", args); !isErr || text != "backend unreachable" {
			t.Fatalf("got (%q, %v)", text, isErr)
		}
		check(t, buf.String())
	})
	t.Run("default is hardened stderr, not the process logger", func(t *testing.T) {
		var proc bytes.Buffer
		logtest.Install(t, &proc) // an embedder's process default must stay untouched
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		prev := os.Stderr
		os.Stderr = w
		s := NewServer("http://127.0.0.1:1", "agent-bearer-SECRET") // no SetLogger
		os.Stderr = prev
		s.callTool("lease_secret", args)
		w.Close()
		raw, _ := io.ReadAll(r)
		check(t, string(raw))
		if proc.Len() != 0 {
			t.Errorf("mcp wrote to the process logger (stdout hazard): %q", proc.String())
		}
	})
	t.Run("backend body", func(t *testing.T) {
		var buf bytes.Buffer
		s, b, _ := capServer(t)
		s.SetLogger(testLogger(&buf))
		b.set(500, `{"error":"x","detail":"failed: Authorization: Bearer `+tok+` `+hostile+`\nlevel=ERROR msg=forged"}`)
		s.callTool("lease_secret", map[string]any{"namespace": "ns", "name": "n"})
		out := buf.String()
		for _, p := range []string{tok, totp, mk} {
			if strings.Contains(out, p) {
				t.Errorf("leaks %q:\n%s", p, out)
			}
		}
		if !strings.Contains(out, "backend error") || strings.Count(out, "\n") != 1 {
			t.Errorf("backend error not one record:\n%s", out)
		}
	})
	t.Run("disabled", func(t *testing.T) {
		var buf bytes.Buffer
		logtest.Install(t, &buf)
		s := NewServer("http://127.0.0.1:1", "t")
		s.SetLogger(nil) // nil disables logging
		s.callTool("lease_secret", args)
		if buf.Len() != 0 {
			t.Errorf("logged although disabled: %q", buf.String())
		}
	})
}
