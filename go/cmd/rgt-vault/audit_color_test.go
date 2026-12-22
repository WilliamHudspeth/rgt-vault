package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"
)

// Colors are for a person at a terminal, change no text, and can be turned off.
func TestAuditTableColor(t *testing.T) {
	old := auditIsTerminal
	defer func() { auditIsTerminal = old }()
	t.Setenv("TERM", "xterm-256color")
	t.Setenv("WT_SESSION", "x")
	t.Setenv("NO_COLOR", "")
	s := func(v string) *string { return &v }
	es := []auditEntry{
		{ID: 1, Timestamp: "2026-12-22T10:00:00Z", Action: "DESTINATION_REFUSED", Secret: s("A"), Details: s("d")},
		{ID: 2, Timestamp: "2026-12-22T10:00:01Z", Action: "HONEYTOKEN_TRIGGERED", Secret: s("B"), Details: s("d")},
		{ID: 3, Timestamp: "2026-12-22T10:00:02Z", Action: "ACTION_EXECUTED", Secret: s("C"), Details: s("d")},
		{ID: 4, Timestamp: "2026-12-22T10:00:03Z", Action: "TOKEN_MINTED", Secret: s("D"), Details: s("d")},
		{ID: 5, Timestamp: "2026-12-22T10:00:04Z", Action: "DENIED\x1b[2J", Secret: s("E\x1b[2J"), Details: s("d\x1b[2J")},
	}
	table := func(terminal bool) string {
		auditIsTerminal = func(io.Writer) bool { return terminal }
		var b strings.Builder
		if err := writeTable(&b, es, true, 80); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	plain, colored := table(false), table(true)
	if strings.Contains(plain, "\x1b") {
		t.Fatalf("escape codes without a terminal: %q", plain)
	}
	for _, want := range []string{"\x1b[33mDESTINATION_REFUSED\x1b[0m", "\x1b[1;31mHONEYTOKEN_TRIGGERED\x1b[0m", "\x1b[32mACTION_EXECUTED\x1b[0m"} {
		if !strings.Contains(colored, want) {
			t.Errorf("missing %q in %q", want, colored)
		}
	}
	if strings.Contains(colored, "\x1b[2J") {
		t.Errorf("a row's own escape codes reach the terminal: %q", colored)
	}
	if got := regexp.MustCompile(`\x1b\[[0-9;]*m`).ReplaceAllString(colored, ""); got != plain {
		t.Errorf("color changed the text:\n%q\n%q", got, plain)
	}
	t.Setenv("NO_COLOR", "1")
	if table(true) != plain {
		t.Error("NO_COLOR ignored")
	}
	t.Setenv("NO_COLOR", "")
	t.Setenv("WT_SESSION", "")
	if runtime.GOOS == "windows" && table(true) != plain {
		t.Error("a legacy Windows console got escape codes")
	}
}

// Watching in a wide window shows the whole reason; a narrow one keeps the usual limit.
func TestAuditFollowUsesWideWindow(t *testing.T) {
	isolateEnv(t)
	t.Setenv("TERM", "xterm-256color")
	t.Setenv("WT_SESSION", "x")
	t.Setenv("NO_COLOR", "")
	oldT, oldC, oldP := auditIsTerminal, auditColumns, auditFollowPoll
	defer func() { auditIsTerminal, auditColumns, auditFollowPoll = oldT, oldC, oldP }()
	auditIsTerminal = func(io.Writer) bool { return true }
	auditFollowPoll = time.Millisecond
	detail := strings.Repeat("d", 104) + " reason=HOST_NOT_LISTED"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintf(w, `{"entries":[{"id":1,"timestamp":"2026-12-22T10:00:00Z","action":"DESTINATION_REFUSED","agent_id":"a","secret_name":"S","details":%q}]}`, detail)
	}))
	defer srv.Close()
	for _, noColor := range []string{"", "1"} {
		t.Setenv("NO_COLOR", noColor) // it turns off color, not the layout
		for cols, whole := range map[int]bool{211: true, 100: false, 0: false} {
			auditColumns = func(io.Writer) int { return cols }
			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			var out syncBuilder
			runContext(ctx, []string{"--host", srv.URL, "--token", cliToken, "audit", "--follow"}, strings.NewReader(""), &out, &out)
			cancel()
			if got := strings.Contains(out.String(), detail); got != whole || !strings.Contains(out.String(), "DESTINATION_REFUSED") {
				t.Errorf("%d columns: whole detail shown = %v, want %v\n%s", cols, got, whole, out.String())
			}
		}
	}
}
