package main

// `rgt-vault audit` (RGT-527): a readable table with filters. --json (and
// any non-terminal stdout without --table) keeps the original output, the
// server's JSON body, byte for byte.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	termsize "github.com/charmbracelet/x/term"
	"github.com/spf13/cobra"
)

// Test seams.
var (
	auditIsTerminal   = isTerminal
	auditNow          = time.Now
	auditFollowPoll   = 2 * time.Second
	auditMaxLimit     = 1000 // the server's maximum for ?limit=
	auditFollowFetch  = 1000 // rows fetched per poll (the server maximum)
	auditDetailRunes  = 100  // table detail width without --wide
	auditNoiseActions = []string{"HTTP_API", "HTTP_OPERATOR"}
)

// auditEntry is one row of GET /v1/audit. Raw keeps the exact bytes so a
// filtered --json output does not rewrite the server's fields.
type auditEntry struct {
	ID        int64   `json:"id"`
	Action    string  `json:"action"`
	Secret    *string `json:"secret_name"`
	Timestamp string  `json:"timestamp"`
	Details   *string `json:"details"`
	AgentID   *string `json:"agent_id"`
	raw       json.RawMessage
}

// auditFilter holds the client-side filters. The zero value matches all.
type auditFilter struct {
	actions []string // upper-case globs, OR
	agent   string
	secret  string
	since   time.Time
	noNoise bool
}

func (f auditFilter) active() bool {
	return len(f.actions) > 0 || f.agent != "" || f.secret != "" || !f.since.IsZero() || f.noNoise
}

func globMatch(pat, s string) bool {
	ok, _ := path.Match(pat, strings.ToUpper(s))
	return ok
}

// agentOf is the row's agent: the agent= of an ACTION_EXECUTED row's hashed
// details, else the agent_id column, or, for the vault's own
// lease rows (which leave agent_id empty), the "Agent: NAME" in the details.
func agentOf(e auditEntry) string {
	// An ACTION_EXECUTED row repeats the agent inside its hashed details
	// (the agent_id column is not hashed), so that value is the verified one.
	if e.Action == "ACTION_EXECUTED" && e.Details != nil {
		for _, f := range strings.Fields(*e.Details) {
			if v, ok := strings.CutPrefix(f, "agent="); ok {
				return v
			}
		}
	}
	if e.AgentID != nil && *e.AgentID != "" {
		return *e.AgentID
	}
	if e.Details == nil {
		return ""
	}
	const marker = "Agent: "
	i := strings.Index(*e.Details, marker)
	if i < 0 {
		return ""
	}
	rest := (*e.Details)[i+len(marker):]
	end := strings.IndexFunc(rest, func(r rune) bool {
		return !(r == '_' || r == '-' || r == '.' || unicode.IsLetter(r) || unicode.IsDigit(r))
	})
	if end < 0 {
		end = len(rest)
	}
	return rest[:end]
}

// isNoise reports the rows --no-noise hides: request rows, and hook rows whose
// decision is "allow". A hook DENY or FREEZE is recorded only as a HOOK_<OP>
// row (details {"decision": "deny", ...}); it stays visible, as does a hook
// row whose decision cannot be read.
func isNoise(e auditEntry) bool {
	for _, p := range auditNoiseActions {
		if globMatch(p, e.Action) {
			return true
		}
	}
	if !globMatch("HOOK_*", e.Action) || e.Details == nil {
		return false
	}
	var d struct {
		Decision string `json:"decision"`
	}
	return json.Unmarshal([]byte(*e.Details), &d) == nil && d.Decision == "allow"
}

func (f auditFilter) match(e auditEntry) bool {
	if f.noNoise && isNoise(e) {
		return false
	}
	if len(f.actions) > 0 {
		ok := false
		for _, p := range f.actions {
			if globMatch(p, e.Action) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	if f.agent != "" && agentOf(e) != f.agent {
		return false
	}
	if f.secret != "" && (e.Secret == nil || *e.Secret != f.secret) {
		return false
	}
	if !f.since.IsZero() {
		ts, err := time.Parse(time.RFC3339Nano, e.Timestamp)
		if err != nil || ts.Before(f.since) {
			return false
		}
	}
	return true
}

// parseSince accepts a duration back from now ("90m", "36h", "7d") or an
// absolute RFC3339 time or date.
func parseSince(s string, now time.Time) (time.Time, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, nil
	}
	if strings.HasSuffix(s, "d") {
		if n, err := strconv.ParseFloat(strings.TrimSuffix(s, "d"), 64); err == nil && n >= 0 {
			return now.Add(-time.Duration(n * float64(24*time.Hour))), nil
		}
	}
	if d, err := time.ParseDuration(s); err == nil {
		if d < 0 {
			return time.Time{}, fmt.Errorf("--since %q: a duration must not be negative", s)
		}
		return now.Add(-d), nil
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t, nil
	}
	if t, err := time.Parse("2006-01-02", s); err == nil {
		return t, nil
	}
	return time.Time{}, fmt.Errorf("--since %q: use a duration (90m, 36h, 7d) or an RFC3339 time (2026-11-28T10:00:00Z)", s)
}

func parseEntries(body []byte) ([]auditEntry, error) {
	var resp struct {
		Entries []json.RawMessage `json:"entries"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("parsing audit response: %w", err)
	}
	out := make([]auditEntry, 0, len(resp.Entries))
	for _, raw := range resp.Entries {
		var e auditEntry
		if err := json.Unmarshal(raw, &e); err != nil {
			return nil, fmt.Errorf("parsing audit entry: %w", err)
		}
		e.raw = raw
		out = append(out, e)
	}
	return out, nil
}

// auditFetch returns the newest limit entries, newest first, and the raw body.
func (c *cli) auditFetch(limit int) ([]auditEntry, []byte, error) {
	body, status, err := c.do(http.MethodGet, c.host+"/v1/audit?limit="+strconv.Itoa(limit), nil)
	if err != nil {
		return nil, nil, err
	}
	if status != http.StatusOK {
		return nil, nil, c.apiErr("audit", status, body)
	}
	es, err := parseEntries(body)
	return es, body, err
}

// printable replaces control and format characters (an agent controls part
// of the detail text; it must not move the cursor or recolour the terminal)
// and shortens to max runes (0 = no limit).
func printable(s string, max int) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if max > 0 && n >= max {
			b.WriteString("…")
			break
		}
		switch {
		case r == utf8.RuneError, unicode.IsControl(r), unicode.Is(unicode.Cf, r), unicode.Is(unicode.Zl, r), unicode.Is(unicode.Zp, r):
			r = '?'
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func shortTime(ts string) string {
	if t, err := time.Parse(time.RFC3339Nano, ts); err == nil {
		return t.UTC().Format("2006-01-02T15:04:05Z")
	}
	return printable(ts, 25)
}

func tableRow(e auditEntry, detailRunes int) []string {
	d := ""
	if e.Details != nil {
		d = *e.Details
	}
	sec := ""
	if e.Secret != nil {
		sec = *e.Secret
	}
	return []string{strconv.FormatInt(e.ID, 10), shortTime(e.Timestamp), printable(e.Action, 40),
		dash(printable(agentOf(e), 40)), dash(printable(sec, 60)), dash(printable(d, detailRunes))}
}

// tableLayout holds the column widths so the rows printed by later --follow
// polls line up with the first table. A longer cell only widens its own row.
type tableLayout struct {
	w     [5]int
	sized bool
	color bool // paint the ACTION cell by outcome (a terminal only, see auditColor)
}

// auditColor reports whether the table may use colors: only on a terminal,
// and never when the user opted out (https://no-color.org). A legacy Windows
// console would print the escape codes, so there only Windows Terminal counts.
func auditColor(w io.Writer) bool {
	if os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" || !auditIsTerminal(w) {
		return false
	}
	return runtime.GOOS != "windows" || os.Getenv("WT_SESSION") != ""
}

// auditColumns is the width of the terminal w writes to, 0 when unknown.
var auditColumns = func(w io.Writer) int {
	f, ok := w.(*os.File)
	if !ok {
		return 0
	}
	cols, _, err := termsize.GetSize(f.Fd())
	if err != nil {
		return 0
	}
	return cols
}

// actionColor is the SGR code for an action: red for a decoy or tamper alert,
// yellow for anything refused or cut off, green for an approval or a call that
// was made, "" for the rest. It only decorates; the text always says the same.
func actionColor(action string) string {
	has := func(words ...string) bool {
		for _, w := range words {
			if strings.Contains(action, w) {
				return true
			}
		}
		return false
	}
	switch {
	case has("HONEY", "TAMPER") && has("TRIGGERED", "TAMPER"):
		return "1;31"
	case has("DENIED", "REFUSED", "FAILED", "BAD_CODE", "REVOKED", "_FROZEN", "EXPIRED"):
		return "33"
	case has("APPROVED", "EXECUTED"):
		return "32"
	}
	return ""
}

var tableHeader = []string{"ID", "TIME (UTC)", "ACTION", "AGENT", "SECRET", "DETAIL"}

func (l *tableLayout) line(w io.Writer, cells []string) error {
	var b strings.Builder
	for i := 0; i < 5; i++ {
		code := ""
		if l.color && i == 2 {
			code = actionColor(cells[i])
		}
		if code != "" {
			b.WriteString("\x1b[" + code + "m" + cells[i] + "\x1b[0m")
		} else {
			b.WriteString(cells[i])
		}
		for n := utf8.RuneCountInString(cells[i]); n < l.w[i]+2; n++ {
			b.WriteByte(' ')
		}
	}
	b.WriteString(cells[5])
	b.WriteByte('\n')
	_, err := io.WriteString(w, b.String())
	return err
}

// write prints es (oldest first) and, when header is set, the header. The
// first call sizes the columns to its rows; later calls reuse them.
func (l *tableLayout) write(w io.Writer, es []auditEntry, header bool, detailRunes int) error {
	rows := make([][]string, 0, len(es))
	for _, e := range es {
		rows = append(rows, tableRow(e, detailRunes))
	}
	if !l.sized {
		l.sized = true
		for _, r := range append([][]string{tableHeader}, rows...) {
			for i := 0; i < 5; i++ {
				if n := utf8.RuneCountInString(r[i]); n > l.w[i] {
					l.w[i] = n
				}
			}
		}
	}
	if header {
		if err := l.line(w, tableHeader); err != nil {
			return err
		}
	}
	for _, r := range rows {
		if err := l.line(w, r); err != nil {
			return err
		}
	}
	return nil
}

func writeTable(w io.Writer, es []auditEntry, header bool, detailRunes int) error {
	l := tableLayout{color: auditColor(w)}
	return l.write(w, es, header, detailRunes)
}

// reversed returns es oldest first (the server answers newest first).
func reversed(es []auditEntry) []auditEntry {
	out := make([]auditEntry, len(es))
	for i, e := range es {
		out[len(es)-1-i] = e
	}
	return out
}

func filterEntries(es []auditEntry, f auditFilter) []auditEntry {
	out := make([]auditEntry, 0, len(es))
	for _, e := range es {
		if f.match(e) {
			out = append(out, e)
		}
	}
	return out
}

// writeJSONEntries prints {"entries":[...]} with the entries' own bytes. When
// the filter searched only part of the log, truncated and scanned say so, in
// the shape the server uses for its own filtered reads (RGT-376).
func writeJSONEntries(w io.Writer, es []auditEntry, truncated bool, scanned int) error {
	raws := make([]json.RawMessage, 0, len(es))
	for _, e := range es {
		raws = append(raws, e.raw)
	}
	if !truncated {
		scanned = 0
	}
	b, err := json.Marshal(struct {
		Entries   []json.RawMessage `json:"entries"`
		Truncated bool              `json:"truncated,omitempty"`
		Scanned   int               `json:"scanned,omitempty"`
	}{raws, truncated, scanned})
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(w, string(b))
	return err
}

type auditOptions struct {
	limit              int
	json, table, wide  bool
	follow, noNoise    bool
	actions            []string
	agent, secret, sin string
	filter             auditFilter // built from the flags above
}

func (o *auditOptions) build() error {
	if o.json && o.table {
		return errors.New("--json and --table cannot be combined")
	}
	if strings.Contains(o.secret, "/") {
		return errors.New("--secret takes the secret name only (audit rows do not store the namespace)")
	}
	f := auditFilter{agent: o.agent, secret: o.secret, noNoise: o.noNoise}
	for _, a := range o.actions {
		p := strings.ToUpper(strings.TrimSpace(a))
		if p == "" {
			return errors.New("--action must not be empty")
		}
		if _, err := path.Match(p, ""); err != nil {
			return fmt.Errorf("--action %q: %w", a, err)
		}
		f.actions = append(f.actions, p)
	}
	since, err := parseSince(o.sin, auditNow())
	if err != nil {
		return err
	}
	f.since = since
	o.filter = f
	return nil
}

// auditNotes writes the stderr notes a filtered read needs so that an empty or
// short answer is never mistaken for "no such event" (RGT-376): the filter ran
// over the newest rows only, and --since cannot judge a row whose timestamp
// does not parse.
func auditNotes(errw io.Writer, o auditOptions, es []auditEntry) (truncated bool) {
	if !o.filter.active() {
		return false
	}
	if len(es) >= o.limit {
		truncated = true
		if o.limit >= auditMaxLimit {
			fmt.Fprintf(errw, "note: searched only the newest %d rows, the most the server returns; older rows cannot be reached with this command (the server has no paging), so an empty answer does not mean no such event.\n", len(es))
		} else {
			fmt.Fprintf(errw, "note: searched only the newest %d rows; older rows may match. Raise --limit (up to %d) to search further.\n", len(es), auditMaxLimit)
		}
	}
	if !o.filter.since.IsZero() {
		bad := 0
		for _, e := range es {
			if _, err := time.Parse(time.RFC3339Nano, e.Timestamp); err != nil {
				bad++
			}
		}
		if bad > 0 {
			fmt.Fprintf(errw, "note: %d row(s) with an unreadable timestamp were left out by --since.\n", bad)
		}
	}
	return truncated
}

func (c *cli) runAuditCmd(ctx context.Context, o auditOptions, errw io.Writer) error {
	if err := o.build(); err != nil {
		return err
	}
	asTable := o.table || (!o.json && auditIsTerminal(c.stdout))
	detail := auditDetailRunes
	if o.wide {
		detail = 0
	}
	es, body, err := c.auditFetch(o.limit)
	if err != nil {
		return err
	}
	if !o.follow {
		switch {
		case !asTable && !o.filter.active():
			// The original output, byte for byte.
			fmt.Fprintln(c.stdout, strings.TrimSpace(string(body)))
			return nil
		case !asTable:
			truncated := auditNotes(io.Discard, o, es)
			return writeJSONEntries(c.stdout, filterEntries(es, o.filter), truncated, len(es))
		}
		auditNotes(errw, o, es)
		return writeTable(c.stdout, reversed(filterEntries(es, o.filter)), true, detail)
	}
	auditNotes(errw, o, es)
	return c.auditFollow(ctx, o, asTable, detail, es)
}

// auditFollow prints the current tail, then polls for rows with a higher id.
// With --json each row is one compact JSON object per line.
func (c *cli) auditFollow(ctx context.Context, o auditOptions, asTable bool, detail int, es []auditEntry) error {
	var last int64
	layout := tableLayout{color: auditColor(c.stdout)}
	if asTable && auditIsTerminal(c.stdout) {
		// A person is watching: leave room for the usual longer cells, so rows that arrive later line up.
		layout.w = [5]int{4, 20, 21, 12, 15}
		if room := auditColumns(c.stdout) - (4 + 20 + 21 + 12 + 15 + 5*2) - 1; !o.wide && room > detail {
			detail = room // use a wide window instead of cutting the reason off
		}
	}
	emit := func(batch []auditEntry, header bool) error { // batch is oldest first
		for _, e := range batch {
			if e.ID > last {
				last = e.ID
			}
		}
		batch = filterEntries(batch, o.filter)
		if asTable {
			if len(batch) == 0 && !header {
				return nil
			}
			return layout.write(c.stdout, batch, header, detail)
		}
		for _, e := range batch {
			if _, err := fmt.Fprintln(c.stdout, string(bytes.TrimSpace(e.raw))); err != nil {
				return err
			}
		}
		return nil
	}
	if err := emit(reversed(es), true); err != nil {
		return err
	}
	t := time.NewTicker(auditFollowPoll)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
		more, _, err := c.auditFetch(auditFollowFetch)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		var fresh []auditEntry
		for _, e := range reversed(more) {
			if e.ID > last {
				fresh = append(fresh, e)
			}
		}
		if err := emit(fresh, false); err != nil {
			return err
		}
	}
}

func newAuditCmd(newOperatorCLI func() *cli) *cobra.Command {
	var o auditOptions
	cmd := &cobra.Command{
		Use:   "audit",
		Short: "Print audit log entries (table on a terminal; --json for the raw output)",
		Long: "Print the newest audit log entries.\n\n" +
			"On a terminal the output is an aligned table, oldest first: id, time (UTC), action, agent,\n" +
			"secret, detail. When stdout is not a terminal, or with --json, the output is the server's JSON\n" +
			"unchanged ({\"entries\": [...]}, newest first); --table forces the table.\n\n" +
			"Filters run in the client over the newest --limit rows (at most 1000), so a filter can only\n" +
			"find rows inside that window: raise --limit to look further back. When the window was full,\n" +
			"a note on stderr says so (and --json adds \"truncated\": true and \"scanned\": N), so an empty\n" +
			"answer is not read as \"no such event\". With a filter, --json prints {\"entries\": [...]} with\n" +
			"only the matching entries.\n\n" +
			"  --action GLOB    action name, e.g. ACTION_EXECUTED or 'LEASE_*' (repeatable, case-insensitive)\n" +
			"  --agent NAME     rows of one agent (agent_id, or the \"Agent: NAME\" in lease rows)\n" +
			"  --secret NAME    rows of one secret (name only; rows do not store the namespace)\n" +
			"  --since WHEN     a duration (90m, 36h, 7d) or an RFC3339 time or date\n" +
			"  --no-noise       hide HTTP_API and HTTP_OPERATOR rows and HOOK_* rows the hook allowed\n" +
			"  --follow         keep printing new rows (poll); with --json one object per line",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return newOperatorCLI().runAuditCmd(cmd.Context(), o, cmd.ErrOrStderr())
		},
	}
	fl := cmd.Flags()
	fl.IntVar(&o.limit, "limit", 100, "maximum entries to fetch (1-1000); filters apply within them")
	fl.BoolVar(&o.json, "json", false, "print the server's JSON output (the default when stdout is not a terminal)")
	fl.BoolVar(&o.table, "table", false, "print the table even when stdout is not a terminal")
	fl.BoolVar(&o.wide, "wide", false, "do not shorten the detail column")
	fl.StringArrayVar(&o.actions, "action", nil, "only this action name or glob (repeatable)")
	fl.StringVar(&o.agent, "agent", "", "only rows of this agent")
	fl.StringVar(&o.secret, "secret", "", "only rows of this secret name")
	fl.StringVar(&o.sin, "since", "", "only rows newer than a duration (90m, 7d) or an RFC3339 time")
	fl.BoolVar(&o.noNoise, "no-noise", false, "hide HTTP_API, HTTP_OPERATOR and allowed HOOK_* rows")
	fl.BoolVar(&o.follow, "follow", false, "keep printing new rows until interrupted")
	return cmd
}
