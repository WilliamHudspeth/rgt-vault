package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// RGT-527: the readable audit command.

func auditFixture(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("testdata/audit_response.json")
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSuffix(string(b), "\n")
}

func auditCLI(t *testing.T, body string, args ...string) (int, string, string, string) {
	t.Helper()
	isolateEnv(t)
	srv, seen := recordingServer(t, 200, body)
	all := append([]string{"--host", srv.URL, "--token", cliToken, "audit"}, args...)
	code, out, errb := runCLI(t, "", all...)
	q := ""
	if len(*seen) > 0 {
		q = (*seen)[0].Query
	}
	return code, out, errb, q
}

func ids(out string) []string {
	var got []string
	for _, l := range strings.Split(strings.TrimSpace(out), "\n")[1:] { // skip header
		got = append(got, strings.Fields(l)[0])
	}
	return got
}

func TestAuditJSONByteForByte(t *testing.T) {
	body := auditFixture(t)
	// Not a terminal (a test buffer): today's output, byte for byte, with
	// and without --json; the server body plus one newline.
	for _, args := range [][]string{{}, {"--json"}, {"--json", "--limit", "7"}} {
		code, out, _, _ := auditCLI(t, "  "+body+"\n\n", args...)
		if code != 0 || out != body+"\n" {
			t.Fatalf("%v: code %d out %q", args, code, out)
		}
	}
	// Even on a terminal --json wins.
	old := auditIsTerminal
	auditIsTerminal = func(io.Writer) bool { return true }
	defer func() { auditIsTerminal = old }()
	code, out, _, q := auditCLI(t, body, "--json", "--limit", "5")
	if code != 0 || out != body+"\n" || q != "limit=5" {
		t.Fatalf("terminal --json: %d %q q=%q", code, out, q)
	}
}

func TestAuditTable(t *testing.T) {
	t.Setenv("NO_COLOR", "1") // the only escape codes left would come from the rows themselves
	old := auditIsTerminal
	auditIsTerminal = func(io.Writer) bool { return true }
	defer func() { auditIsTerminal = old }()
	code, out, _, _ := auditCLI(t, auditFixture(t))
	if code != 0 {
		t.Fatal(out)
	}
	lines := strings.Split(strings.TrimRight(out, "\n"), "\n")
	if len(lines) != 10 || !strings.HasPrefix(lines[0], "ID  ") {
		t.Fatalf("lines = %d\n%s", len(lines), out)
	}
	// Oldest first; columns line up on the same offsets in every row.
	if got := strings.Join(ids(out), ","); got != "3,4,5,6,7,8,9,10,11" {
		t.Fatalf("ids = %s", got)
	}
	col := strings.Index(lines[0], "ACTION")
	for _, l := range lines[1:] {
		if col >= len(l) || l[col-1] != ' ' || l[col] == ' ' {
			t.Fatalf("misaligned ACTION column in %q (col %d)", l, col)
		}
	}
	row7 := lines[5]
	for _, want := range []string{"2026-11-29T12:00:07Z", "ACTION_EXECUTED", "coder", "GITHUB_TOKEN", "destination=api.github.com:443 status=2xx"} {
		if !strings.Contains(row7, want) {
			t.Errorf("row 7 %q lacks %q", row7, want)
		}
	}
	// The lease rows show the agent from their details.
	if !strings.Contains(lines[4], "LEASE_GRANTED") || !strings.Contains(lines[4], "coder") {
		t.Errorf("lease row: %q", lines[4])
	}
	// No control characters or bidi override from the stored detail.
	if strings.ContainsRune(out, 0x1b) || strings.ContainsRune(out, 0x202e) {
		t.Fatalf("terminal-control characters reach the table: %q", out)
	}
	// --table works when piped; the detail is shortened unless --wide.
	old2 := auditDetailRunes
	auditDetailRunes = 20
	defer func() { auditDetailRunes = old2 }()
	auditIsTerminal = func(io.Writer) bool { return false }
	_, short, _, _ := auditCLI(t, auditFixture(t), "--table")
	_, wide, _, _ := auditCLI(t, auditFixture(t), "--table", "--wide")
	if !strings.Contains(short, "…") || strings.Contains(wide, "…") || !strings.Contains(wide, "reason=HOST_NOT_LISTED") {
		t.Fatalf("detail width:\n%s\n%s", short, wide)
	}
}

func TestAuditFilters(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 30, 0, 0, time.UTC)
	oldNow := auditNow
	auditNow = func() time.Time { return now }
	defer func() { auditNow = oldNow }()
	cases := []struct {
		name string
		args []string
		want string // ids, oldest first
	}{
		{"none", nil, "3,4,5,6,7,8,9,10,11"},
		{"action exact", []string{"--action", "ACTION_EXECUTED"}, "7"},
		{"action case-insensitive glob", []string{"--action", "lease_*"}, "6,8"},
		{"action repeatable", []string{"--action", "ACTION_EXECUTED", "--action", "SET_*"}, "3,7"},
		{"agent id", []string{"--agent", "intern"}, "4"},
		{"agent in lease details", []string{"--agent", "coder"}, "6,7,8"},
		{"agent no partial match", []string{"--agent", "code"}, ""},
		{"secret", []string{"--secret", "OTHER"}, "3,4"},
		{"since duration", []string{"--since", "45m"}, "5,6,7,8,9,10,11"},
		{"since days", []string{"--since", "1d"}, "4,5,6,7,8,9,10,11"},
		{"since rfc3339", []string{"--since", "2026-11-29T12:00:07Z"}, "7,8,9,10,11"},
		{"since date", []string{"--since", "2026-11-29"}, "4,5,6,7,8,9,10,11"},
		// HTTP_API (9) and HTTP_OPERATOR (11) and the allowed HOOK_READ (5) are
		// hidden; the hook DENY (10) is not.
		{"no-noise", []string{"--no-noise"}, "3,4,6,7,8,10"},
		{"combined", []string{"--no-noise", "--agent", "coder", "--secret", "GITHUB_TOKEN", "--since", "1h"}, "6,7,8"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			code, out, errb, _ := auditCLI(t, auditFixture(t), append([]string{"--table"}, c.args...)...)
			if code != 0 {
				t.Fatalf("code %d %s", code, errb)
			}
			got := ""
			if strings.Count(out, "\n") > 1 {
				got = strings.Join(ids(out), ",")
			}
			if got != c.want {
				t.Fatalf("ids = %q, want %q\n%s", got, c.want, out)
			}
		})
	}
	// --json with a filter: the matching entries only, bytes unchanged.
	code, out, _, _ := auditCLI(t, auditFixture(t), "--json", "--action", "ACTION_EXECUTED")
	want := `{"entries":[{"id":7,"action":"ACTION_EXECUTED","secret_name":"GITHUB_TOKEN","timestamp":"2026-11-29T12:00:07+00:00","details":"namespace=github agent=coder action=http_get_with_auth destination=api.github.com:443 status=2xx","prev_hash":"h6","entry_hash":"h7","policy_hash":"p","agent_id":"coder"}]}` + "\n"
	if code != 0 || out != want {
		t.Fatalf("filtered json: %d %q", code, out)
	}
}

func TestAuditBadFlags(t *testing.T) {
	for _, args := range [][]string{
		{"--since", "yesterday"}, {"--since", "-5m"}, {"--action", "[bad"}, {"--action", " "},
		{"--secret", "ns/name"}, {"--json", "--table"},
	} {
		code, _, errb, _ := auditCLI(t, auditFixture(t), args...)
		if code != 1 || !strings.HasPrefix(errb, "Error: ") {
			t.Errorf("%v: code %d stderr %q", args, code, errb)
		}
	}
}

func TestAuditServerErrorAndBadBody(t *testing.T) {
	isolateEnv(t)
	srv, _ := recordingServer(t, 403, `{"error":"x"}`)
	if code, _, errb := runCLI(t, "", "--host", srv.URL, "--token", cliToken, "audit"); code != 1 || !strings.Contains(errb, "403") {
		t.Fatalf("%d %q", code, errb)
	}
	for _, body := range []string{`not json`, `{"entries":[1]}`} {
		if code, _, _, _ := auditCLI(t, body, "--table"); code != 1 {
			t.Errorf("body %q: code %d", body, code)
		}
	}
}

func TestParseSinceEmpty(t *testing.T) {
	if got, err := parseSince("", time.Now()); err != nil || !got.IsZero() {
		t.Fatal(got, err)
	}
	if got := agentOf(auditEntry{}); got != "" {
		t.Fatal(got)
	}
	d := "Agent: a-b.c_9, more"
	if got := agentOf(auditEntry{Details: &d}); got != "a-b.c_9" {
		t.Fatal(got)
	}
}

// --follow prints the tail, then only rows with a higher id, in order.
func TestAuditFollow(t *testing.T) {
	isolateEnv(t)
	var mu sync.Mutex
	rows := []string{row(1, "SET_SECRET"), row(2, "LEASE_GRANTED")} // oldest first
	var calls atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if calls.Add(1) == 2 {
			rows = append(rows, row(3, "HTTP_API"), row(4, "ACTION_EXECUTED"))
		}
		var rev []string
		for i := len(rows) - 1; i >= 0; i-- {
			rev = append(rev, rows[i])
		}
		_, _ = fmt.Fprintf(w, `{"entries":[%s]}`, strings.Join(rev, ","))
	}))
	defer srv.Close()
	oldPoll := auditFollowPoll
	auditFollowPoll = 5 * time.Millisecond
	defer func() { auditFollowPoll = oldPoll }()

	for _, asJSON := range []bool{false, true} {
		calls.Store(0)
		mu.Lock()
		rows = rows[:2]
		mu.Unlock()
		ctx, cancel := context.WithCancel(context.Background())
		var sb syncBuilder
		done := make(chan int, 1)
		args := []string{"--host", srv.URL, "--token", cliToken, "audit", "--follow", "--no-noise", "--table"}
		if asJSON {
			args = []string{"--host", srv.URL, "--token", cliToken, "audit", "--follow", "--no-noise", "--json"}
		}
		go func() {
			done <- runContext(ctx, args, strings.NewReader(""), &sb, &sb)
		}()
		deadline := time.After(5 * time.Second)
		for !strings.Contains(sb.String(), "ACTION_EXECUTED") {
			select {
			case <-deadline:
				t.Fatalf("no follow output: %q", sb.String())
			case <-time.After(5 * time.Millisecond):
			}
		}
		// Let at least two more polls run after the new rows appeared: a row
		// that is printed again by a later poll (an id comparison that is
		// off by one) would show twice.
		for calls.Load() < 5 {
			select {
			case <-deadline:
				t.Fatalf("too few polls: %d", calls.Load())
			case <-time.After(5 * time.Millisecond):
			}
		}
		cancel()
		if code := <-done; code != 0 {
			t.Fatalf("exit %d: %s", code, sb.String())
		}
		out := sb.String()
		if strings.Contains(out, "HTTP_API") || strings.Count(out, "ACTION_EXECUTED") != 1 ||
			strings.Index(out, "SET_SECRET") > strings.Index(out, "LEASE_GRANTED") ||
			strings.Index(out, "LEASE_GRANTED") > strings.Index(out, "ACTION_EXECUTED") {
			t.Fatalf("json=%v follow output:\n%s", asJSON, out)
		}
		if !asJSON {
			if strings.Count(out, "ID  ") != 1 {
				t.Fatalf("header printed %d times:\n%s", strings.Count(out, "ID  "), out)
			}
			// Rows of later polls line up with the first table.
			lines := strings.Split(strings.TrimSpace(out), "\n")
			col := strings.Index(lines[0], "ACTION")
			for _, l := range lines[1:] {
				if len(l) <= col || l[col-1] != ' ' || l[col] == ' ' {
					t.Fatalf("misaligned follow row %q in\n%s", l, out)
				}
			}
		}
	}
}

func TestAuditFollowError(t *testing.T) {
	isolateEnv(t)
	var n atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if n.Add(1) > 1 {
			w.WriteHeader(500)
			return
		}
		_, _ = fmt.Fprint(w, `{"entries":[]}`)
	}))
	defer srv.Close()
	oldPoll := auditFollowPoll
	auditFollowPoll = time.Millisecond
	defer func() { auditFollowPoll = oldPoll }()
	var sb syncBuilder
	code := runContext(context.Background(), []string{"--host", srv.URL, "--token", cliToken, "audit", "--follow"},
		strings.NewReader(""), &sb, &sb)
	if code != 1 || !strings.Contains(sb.String(), "500") {
		t.Fatalf("%d %q", code, sb.String())
	}
}

func row(id int, action string) string {
	return fmt.Sprintf(`{"id":%d,"action":%q,"secret_name":null,"timestamp":"2026-11-29T12:00:00+00:00","details":null,"prev_hash":null,"entry_hash":"h%d","policy_hash":null,"agent_id":null}`, id, action, id)
}

type syncBuilder struct {
	mu sync.Mutex
	b  strings.Builder
}

func (s *syncBuilder) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuilder) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// limitServer answers like the real server: the newest `limit` rows of the
// fixture (newest first).
func limitServer(t *testing.T, body string) *httptest.Server {
	t.Helper()
	all, err := parseEntries([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		if n < 1 || n > len(all) {
			n = len(all)
		}
		raws := make([]json.RawMessage, 0, n)
		for _, e := range all[:n] {
			raws = append(raws, e.raw)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"entries": raws})
	}))
	t.Cleanup(srv.Close)
	return srv
}

// RGT-376 rule: a filtered read that searched only the newest `limit` rows
// says so; an empty answer must not read as "no such event".
func TestAuditFilterWindowNote(t *testing.T) {
	isolateEnv(t)
	srv := limitServer(t, auditFixture(t))
	runA := func(args ...string) (int, string, string) {
		return runCLI(t, "", append([]string{"--host", srv.URL, "--token", cliToken, "audit"}, args...)...)
	}
	// ACTION_EXECUTED is row 7 of 9: the newest 3 rows do not reach it.
	code, out, errb := runA("--table", "--limit", "3", "--action", "ACTION_EXECUTED")
	if code != 0 || strings.Count(out, "\n") != 1 || !strings.Contains(errb, "searched only the newest 3 rows") {
		t.Fatalf("table: %d out=%q err=%q", code, out, errb)
	}
	code, out, errb = runA("--json", "--limit", "3", "--action", "ACTION_EXECUTED")
	if code != 0 || out != `{"entries":[],"truncated":true,"scanned":3}`+"\n" || errb != "" {
		t.Fatalf("json: %d out=%q err=%q", code, out, errb)
	}
	// A full window that does contain the row still warns: older rows may match too.
	if _, _, errb = runA("--table", "--limit", "5", "--action", "ACTION_EXECUTED"); !strings.Contains(errb, "newest 5 rows") {
		t.Fatalf("full window: %q", errb)
	}
	// A window larger than the log, or no filter: nothing to warn about.
	for _, args := range [][]string{{"--table", "--limit", "100", "--action", "ACTION_EXECUTED"}, {"--table", "--limit", "3"}} {
		if _, out, errb = runA(args...); errb != "" || out == "" {
			t.Fatalf("%v: out=%q err=%q", args, out, errb)
		}
	}
	code, out, _ = runA("--json", "--limit", "100", "--action", "ACTION_EXECUTED")
	if code != 0 || strings.Contains(out, "truncated") {
		t.Fatalf("json no warning: %q", out)
	}
}

// The agent_id column is not part of the audit hash input, so an
// ACTION_EXECUTED row's agent is read from its hashed details.
func TestAuditExecutedAgentFromHashedDetails(t *testing.T) {
	body := `{"entries":[{"id":1,"action":"ACTION_EXECUTED","secret_name":"T","timestamp":"2026-11-29T12:00:07+00:00","details":"namespace=github agent=coder action=http_get_with_auth destination=a.example:443 status=2xx","prev_hash":null,"entry_hash":"h","policy_hash":null,"agent_id":"innocent"}]}`
	_, out, _, _ := auditCLI(t, body, "--table")
	if !strings.Contains(out, "coder") || strings.Contains(out, "innocent") {
		t.Fatalf("table shows the unhashed column: %q", out)
	}
	if _, out, _, _ = auditCLI(t, body, "--table", "--agent", "innocent"); strings.Count(out, "\n") != 1 {
		t.Fatalf("--agent matched the tampered column: %q", out)
	}
	if _, out, _, _ = auditCLI(t, body, "--table", "--agent", "coder"); strings.Count(out, "\n") != 2 {
		t.Fatalf("--agent coder: %q", out)
	}
}

func TestAuditSinceUnreadableTimestamp(t *testing.T) {
	body := `{"entries":[{"id":1,"action":"X","secret_name":null,"timestamp":"garbage","details":null,"prev_hash":null,"entry_hash":"h","policy_hash":null,"agent_id":null}]}`
	_, out, errb, _ := auditCLI(t, body, "--table", "--since", "1h")
	if strings.Count(out, "\n") != 1 || !strings.Contains(errb, "1 row(s) with an unreadable timestamp") {
		t.Fatalf("out=%q err=%q", out, errb)
	}
}

// At the server's maximum there is nothing to raise: the note says older rows
// cannot be reached.
func TestAuditFilterWindowNoteAtMaximum(t *testing.T) {
	isolateEnv(t)
	var rows []string
	for i := 1000; i >= 1; i-- {
		rows = append(rows, row(i, "SET_SECRET"))
	}
	srv, _ := recordingServer(t, 200, `{"entries":[`+strings.Join(rows, ",")+`]}`)
	_, _, errb := runCLI(t, "", "--host", srv.URL, "--token", cliToken, "audit", "--table", "--limit", "1000", "--action", "NOPE")
	if !strings.Contains(errb, "the most the server returns") || strings.Contains(errb, "Raise --limit") {
		t.Fatalf("note at the maximum: %q", errb)
	}
}

// Every table column is cleaned, not just the detail: an agent, secret,
// action or timestamp with ESC or a bidi override must not reach the terminal.
func TestAuditTableCleansEveryColumn(t *testing.T) {
	dirty := `\u001b[31mX\u202eY\u0007`
	body := `{"entries":[{"id":1,"action":"ACT` + dirty + `","secret_name":"SEC` + dirty + `","timestamp":"TS` + dirty + `","details":"D` + dirty + `","prev_hash":null,"entry_hash":"h","policy_hash":null,"agent_id":"AG` + dirty + `"}]}`
	_, out, _, _ := auditCLI(t, body, "--table")
	for _, r := range out {
		if r == 0x1b || r == 0x202e || r == 7 {
			t.Fatalf("control character %U reaches the table: %q", r, out)
		}
	}
	for _, want := range []string{"ACT", "SEC", "TS", "AG", "D"} {
		if strings.Count(out, want+"?[31mX?Y?") < 1 {
			t.Errorf("column %s not shown cleaned in %q", want, out)
		}
	}
}

// A later --follow poll uses the first table's layout, not its own: the new
// row has shorter cells than the first table's widest ones, so a per-poll
// layout would pull its columns to the left.
func TestAuditFollowKeepsFirstLayout(t *testing.T) {
	isolateEnv(t)
	long := func(id int, action, agent string) string {
		return fmt.Sprintf(`{"id":%d,"action":%q,"secret_name":"S","timestamp":"2026-11-29T12:00:00+00:00","details":"d","prev_hash":null,"entry_hash":"h%d","policy_hash":null,"agent_id":%q}`, id, action, id, agent)
	}
	var mu sync.Mutex
	rows := []string{long(1, "DESTINATION_REFUSED", "a-very-long-agent-name")}
	var calls atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if calls.Add(1) == 2 {
			rows = append(rows, long(2, "X", "b"))
		}
		var rev []string
		for i := len(rows) - 1; i >= 0; i-- {
			rev = append(rev, rows[i])
		}
		_, _ = fmt.Fprintf(w, `{"entries":[%s]}`, strings.Join(rev, ","))
	}))
	defer srv.Close()
	old := auditFollowPoll
	auditFollowPoll = 5 * time.Millisecond
	defer func() { auditFollowPoll = old }()
	ctx, cancel := context.WithCancel(context.Background())
	var sb syncBuilder
	done := make(chan int, 1)
	go func() {
		done <- runContext(ctx, []string{"--host", srv.URL, "--token", cliToken, "audit", "--follow", "--table"}, strings.NewReader(""), &sb, &sb)
	}()
	deadline := time.After(5 * time.Second)
	for !strings.Contains(sb.String(), "  X  ") {
		select {
		case <-deadline:
			t.Fatalf("no new row: %q", sb.String())
		case <-time.After(5 * time.Millisecond):
		}
	}
	cancel()
	<-done
	lines := strings.Split(strings.TrimSpace(sb.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("lines: %q", lines)
	}
	// SECRET column starts at the same offset in every line.
	off := strings.Index(lines[0], "SECRET")
	for _, l := range lines[1:] {
		if len(l) <= off || l[off] != 'S' || l[off-1] != ' ' {
			t.Fatalf("row not in the first layout (SECRET at %d): %q", off, lines)
		}
	}
}
