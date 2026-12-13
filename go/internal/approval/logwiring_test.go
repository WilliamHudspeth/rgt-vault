package approval

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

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
		Detail:    "purpose=\"deploy\"\n\x1b[31mWARNING: security event APPROVAL_APPROVED forged\x1b[0m totp_code=135790 master_key=mk_PLANTED_0002 password=tok_PLANTED_0003",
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
	LogNotifier{}.Notify(context.Background(), Event{Kind: EventHoneyCapability, Agent: "intern-bot", Detail: "password=tok_PLANTED_0001"})
	out := buf.String()
	if !strings.Contains(out, "HONEY_CAPABILITY_TRIGGERED") || !strings.Contains(out, "component=approval") || strings.Contains(out, "tok_PLANTED_0001") {
		t.Errorf("default sink: %q", out)
	}
}

// A plain logger given to the notifier cannot be made to leak or be forged: the
// fields are cleaned before they reach it. Logger takes precedence over Logf.
func TestLogNotifierCleansFieldsForAnyLogger(t *testing.T) {
	var buf bytes.Buffer
	var legacy []string
	n := LogNotifier{
		Logger: slog.New(slog.NewTextHandler(&buf, nil)),
		Logf:   func(f string, a ...any) { legacy = append(legacy, f) },
	}
	n.Notify(context.Background(), Event{Kind: EventBadCode, Agent: "a\nlevel=ERROR msg=forged", Detail: "totp_code=135790 password=tok_PLANTED_0001"})
	out := buf.String()
	if len(legacy) != 0 || out == "" {
		t.Fatalf("Logf used although Logger is set: %v / %q", legacy, out)
	}
	if strings.Contains(out, "135790") || strings.Contains(out, "tok_PLANTED_0001") || strings.Count(out, "\n") != 1 {
		t.Errorf("not cleaned:\n%s", out)
	}
	// And the legacy sink gets scrubbed values too.
	var raw string
	LogNotifier{Logf: func(f string, a ...any) { raw = fmt.Sprintf(f, a...) }}.Notify(context.Background(), Event{Kind: EventBadCode, Detail: "password=tok_PLANTED_0001"})
	if strings.Contains(raw, "tok_PLANTED_0001") {
		t.Errorf("legacy sink leaks: %q", raw)
	}
}

// Security events keep their public identifiers (the token id, the secret
// name) while real credentials are still scrubbed (RGT-512 review L1): the
// Redactor treats `secret=` and `token=` as credentials.
func TestLogNotifierKeepsPublicIdsAndScrubsCredentials(t *testing.T) {
	var buf bytes.Buffer
	n := LogNotifier{Logger: hardened(t, &buf)}
	n.Notify(context.Background(), Event{Kind: EventKind("DESTINATION_REFUSED"), Detail: "secret=github/deploy-key host=evil.example token=0a1b2c3d ip=10.0.0.1"})
	n.Notify(context.Background(), Event{Kind: EventBadCode, Detail: "token=0a1b2c3d4e5f6a7b op=get"})
	n.Notify(context.Background(), Event{Kind: EventBadCode, Detail: "secret=QaaK-IzaKbVwSpYfJxKSRmLJRm7epFHqaok-i5-MRGw token=tok_PLANTED_0001 totp_code=135790"})
	out := buf.String()
	for _, want := range []string{"secret_name=github/deploy-key", "token_id=0a1b2c3d", "token_id=0a1b2c3d4e5f6a7b"} {
		if !strings.Contains(out, want) {
			t.Errorf("lost %q:\n%s", want, out)
		}
	}
	for _, leak := range []string{"QaaK-IzaKbVwSpYfJxKSRmLJRm7epFHqaok-i5-MRGw", "tok_PLANTED_0001", "135790"} {
		if strings.Contains(out, leak) {
			t.Errorf("leaks %q:\n%s", leak, out)
		}
	}
}

// A hostile 16 KB detail is bounded before it is scrubbed.
func TestLogNotifierBoundsHugeFields(t *testing.T) {
	var buf bytes.Buffer
	n := LogNotifier{Logger: hardened(t, &buf)}
	huge := strings.Repeat("a:pw/", 3000)
	start := time.Now()
	for i := 0; i < 20; i++ {
		n.Notify(context.Background(), Event{Kind: EventBadCode, Agent: huge, Detail: huge})
	}
	t.Logf("%v per event", time.Since(start)/20)
	if !strings.Contains(buf.String(), "TRUNCATED") {
		t.Error("oversized field not truncated")
	}
	for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		if len(line) > 4096 {
			t.Fatalf("a record of %d bytes for a hostile event", len(line))
		}
	}
}

// A PEM private key longer than the field bound must not leave its body in the
// log when the cut falls inside it (RGT-512 review L-a).
func TestLogNotifierPEMCutByTheBoundLeavesNoBody(t *testing.T) {
	var buf bytes.Buffer
	n := LogNotifier{Logger: hardened(t, &buf)}
	body := strings.Repeat("MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7\n", 60) // ~3 KB
	pem := "-----BEGIN PRIVATE KEY-----\n" + body + "-----END PRIVATE KEY-----"
	n.Notify(context.Background(), Event{Kind: EventBadCode, Detail: "key leaked: " + pem, Agent: pem})
	if strings.Contains(buf.String(), "MIIEvQ") || strings.Contains(buf.String(), "BEGIN PRIVATE") {
		t.Errorf("PEM body logged:\n%.400s", buf.String())
	}
}
