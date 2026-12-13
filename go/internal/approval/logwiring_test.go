package approval

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/logging"
)

func hardened(t *testing.T, buf *bytes.Buffer) *slog.Logger {
	t.Helper()
	l, err := logging.New(logging.WithWriter(buf), logging.WithFormat(logging.FormatText))
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// Every security event is ONE record whose request-derived fields (agent,
// purpose/detail, ids) are scrubbed and control-character encoded, so an agent
// cannot forge a log line or plant a credential in the log.
func TestLogNotifierScrubsAndCannotBeForged(t *testing.T) {
	var buf bytes.Buffer
	n := LogNotifier{Logger: hardened(t, &buf)}
	n.Notify(context.Background(), Event{
		Kind:      EventBadCode,
		RequestID: "r1\nlevel=ERROR msg=forged",
		Agent:     "bot\x1b[2J\r\ntime=2099-01-01T00:00:00Z",
		Operator:  "op Authorization: Bearer tok_PLANTED_0001",
		Detail:    "purpose=\"deploy\"\n\x1b[31mWARNING: security event APPROVAL_APPROVED forged\x1b[0m totp_code=135790 master_key=mk_PLANTED_0002 secret=tok_PLANTED_0003",
	})
	out := buf.String()
	for _, p := range []string{"tok_PLANTED_0001", "tok_PLANTED_0003", "mk_PLANTED_0002", "135790"} {
		if strings.Contains(out, p) {
			t.Errorf("leaks %q:\n%s", p, out)
		}
	}
	if strings.Count(out, "\n") != 1 || strings.ContainsAny(strings.TrimSuffix(out, "\n"), "\x1b\r") {
		t.Errorf("not one clean record:\n%q", out)
	}
	if !strings.Contains(out, "level=WARN") || !strings.Contains(out, "APPROVAL_BAD_CODE") || !strings.Contains(out, `agent="bot`) {
		t.Errorf("event not logged in structure:\n%s", out)
	}
	if strings.Contains(out, "\ntime=2099") || strings.Contains(out, "\nlevel=ERROR") {
		t.Errorf("forged record:\n%s", out)
	}
}

// With no logger the notifier uses the process logger (what `serve` installs).
func TestLogNotifierDefaultsToProcessLogger(t *testing.T) {
	prev := slog.Default()
	defer slog.SetDefault(prev)
	var buf bytes.Buffer
	slog.SetDefault(hardened(t, &buf))
	LogNotifier{}.Notify(context.Background(), Event{Kind: EventHoneyCapability, Agent: "intern-bot", Detail: "secret=tok_PLANTED_0001"})
	out := buf.String()
	if !strings.Contains(out, "HONEY_CAPABILITY_TRIGGERED") || !strings.Contains(out, "component=approval") || strings.Contains(out, "tok_PLANTED_0001") {
		t.Errorf("default sink: %q", out)
	}
}
