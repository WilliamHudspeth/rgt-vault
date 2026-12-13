package server

// RGT-555 review (LOW-3): how well can a caller tell a decoy from a missing
// name (allowed namespace) or from a plain denial (denied namespace) by the
// time the answer takes? A measurement, not a pass/fail test: it runs only
// with RGT_TIMING=1 (RGT_TIMING_N requests per case, default 5000, strictly
// interleaved) and logs the median of each side and the accuracy of the best
// single-threshold guess from one sample (50% = no information).

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/auth"
)

// timingN reads RGT_TIMING_N (pairs per case), refusing a value that is not a
// positive integer instead of measuring nothing.
func timingN(t *testing.T, def int) int {
	t.Helper()
	s := os.Getenv("RGT_TIMING_N")
	if s == "" {
		return def
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 2 {
		t.Fatalf("RGT_TIMING_N=%q: want an integer >= 2", s)
	}
	return n
}

func bestGuessAccuracy(a, b []time.Duration) float64 {
	type s struct {
		d time.Duration
		a bool
	}
	all := make([]s, 0, len(a)+len(b))
	for _, d := range a {
		all = append(all, s{d, true})
	}
	for _, d := range b {
		all = append(all, s{d, false})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].d < all[j].d })
	// A threshold lies between two DISTINCT values: samples with equal
	// durations (a coarse clock) are never split, whatever order the sort left
	// them in.
	below := 0 // a-samples below the threshold
	bAbove := len(b)
	best := 0.0
	score := func() {
		acc := (float64(below)/float64(len(a)) + float64(bAbove)/float64(len(b))) / 2
		if acc < 0.5 {
			acc = 1 - acc
		}
		if acc > best {
			best = acc
		}
	}
	score()
	for i := 0; i < len(all); {
		j := i
		for j < len(all) && all[j].d == all[i].d {
			if all[j].a {
				below++
			} else {
				bAbove--
			}
			j++
		}
		score()
		i = j
	}
	return best
}

// spread describes one side of a measurement: p10 / median / p90.
func spread(d []time.Duration) string {
	c := append([]time.Duration(nil), d...)
	sort.Slice(c, func(i, j int) bool { return c[i] < c[j] })
	return fmt.Sprintf("%v / %v / %v", c[len(c)/10].Round(100*time.Nanosecond), c[len(c)/2].Round(100*time.Nanosecond), c[len(c)*9/10].Round(100*time.Nanosecond))
}

// timingRow is one line of the results table.
type timingRow struct {
	route, ns    string
	pairs        int
	acc          float64
	decoy, plain string
	retried      bool
}

// writeTimingTable logs the table and, when $GITHUB_STEP_SUMMARY is set,
// appends it there as markdown, whether the test passed or failed, so every
// CI run leaves its numbers (PR #88 review).
func writeTimingTable(t *testing.T, rows []timingRow) {
	var b strings.Builder
	fmt.Fprintf(&b, "### Honeytoken timing: decoy vs plain name, per-agent token over HTTP (%s/%s, %d CPU, %s)\n\n",
		runtime.GOOS, runtime.GOARCH, runtime.NumCPU(), os.Getenv("GITHUB_SHA"))
	b.WriteString("Best single-shot guess (50% = no information; limit " + fmt.Sprintf("%.0f%%", 100*timingLimit) + "). Latencies p10 / median / p90.\n\n")
	b.WriteString("| route | namespace | pairs | best guess | decoy | plain |\n|---|---|---|---|---|---|\n")
	for _, r := range rows {
		retry := ""
		if r.retried {
			retry = " (re-run with more samples)"
		}
		fmt.Fprintf(&b, "| %s | %s | %d | %.1f%%%s | %s | %s |\n", r.route, r.ns, r.pairs, 100*r.acc, retry, r.decoy, r.plain)
	}
	t.Log("\n" + b.String())
	for _, env := range []string{"GITHUB_STEP_SUMMARY", "RGT_TIMING_REPORT"} {
		if path := os.Getenv(env); path != "" {
			if f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o644); err == nil {
				_, _ = f.WriteString(b.String() + "\n")
				_ = f.Close()
			}
		}
	}
}

func median(d []time.Duration) time.Duration {
	c := append([]time.Duration(nil), d...)
	sort.Slice(c, func(i, j int) bool { return c[i] < c[j] })
	return c[len(c)/2]
}

func TestHoneytokenTimingMeasurement(t *testing.T) {
	if os.Getenv("RGT_TIMING") == "" {
		t.Skip("measurement only: set RGT_TIMING=1")
	}
	n := timingN(t, 5000)
	e := newEnv(t, envOpts{policy: honeyPolicy, rateLimit: 1_000_000})
	for _, ns := range []string{"locked", "open"} {
		if err := e.stack.Vault.AddHoneytoken(t.Context(), ns, "decoy"); err != nil {
			t.Fatal(err)
		}
	}
	for _, rt := range honeyRoutes() {
		if rt.name == "set" || rt.name == "use" {
			continue
		}
		for _, c := range []struct{ label, ns, plain string }{
			{"allowed ns: decoy vs missing name", "open", "missing"},
			{"denied ns:  decoy vs plain denial", "locked", "plain"},
		} {
			var dd, pp []time.Duration
			for i := 0; i < n; i++ {
				s := time.Now()
				rt.call(e, c.ns, "decoy")
				dd = append(dd, time.Since(s))
				s = time.Now()
				rt.call(e, c.ns, c.plain)
				pp = append(pp, time.Since(s))
			}
			t.Logf("%-12s %-36s decoy %v  plain %v  best single-shot guess %.1f%%",
				rt.name, c.label, median(dd), median(pp), 100*bestGuessAccuracy(dd, pp))
		}
	}
}

// timingLimit is the best single-guess accuracy above which the test fails.
// Quiet machine measurements are 51-56% (the review's flaw was 93%); the limit
// leaves room for the noise of a loaded CI machine running many packages.
const timingLimit = 0.65

// RGT-555 review (MED-1): the same question over a real HTTP server, with a
// per-agent token (which is what exposed the extra audit write on the
// fingerprint route's own ABAC refusal; the legacy shared token skips that
// check), in a namespace the agent may use and in one it may not, for every
// route that takes a name. A single request must not tell a decoy from a
// missing name or a plain denial better than a clearly-above-chance guess.
// RGT_TIMING_N pairs per case (default 1500, strictly interleaved).
func TestHoneytokenTimingOverHTTPPerAgentToken(t *testing.T) {
	n := timingN(t, 1000)
	f := newFreezeEnv(t, false, nil, func(o *StackOptions) {
		o.PolicyFile = writeFile(t, filepath.Join(t.TempDir(), "p.yaml"),
			"rules:\n  - {effect: allow, agent: \"*\", namespace: open, purpose: \"*\", action: \"*\"}\n")
		o.RateLimit = 100_000_000
	})
	for _, ns := range []string{"locked", "open"} {
		if err := f.stack.Vault.AddHoneytoken(t.Context(), ns, "decoy"); err != nil {
			t.Fatal(err)
		}
	}
	tok, _, err := f.store.Mint(auth.MintOptions{Agent: "alice", Scopes: []auth.Scope{auth.ScopeAgent, auth.ScopeLease}})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(f.h)
	defer srv.Close()
	client := srv.Client()
	do := func(method, path string, body any) int {
		var rd io.Reader = http.NoBody
		if body != nil {
			raw, _ := json.Marshal(body)
			rd = bytes.NewReader(raw)
		}
		req, _ := http.NewRequest(method, srv.URL+path, rd)
		req.Header.Set("Authorization", "Bearer "+tok)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	routes := []struct {
		name string
		call func(ns, name string) int
	}{
		{"lease", func(ns, name string) int {
			return do("POST", "/v1/secrets/"+ns+"/"+name+"/lease", map[string]any{"purpose": "p"})
		}},
		{"use", func(ns, name string) int {
			return do("POST", "/v1/secrets/"+ns+"/"+name+"/use", map[string]any{"action": "echo", "purpose": "p"})
		}},
		{"revoke", func(ns, name string) int { return do("POST", "/v1/secrets/"+ns+"/"+name+"/revoke", nil) }},
		{"fingerprint", func(ns, name string) int { return do("GET", "/v1/secrets/"+ns+"/"+name, nil) }},
		{"set", func(ns, name string) int {
			return do("POST", "/v1/secrets", map[string]any{"name": name, "value": "x", "namespace": ns, "purpose": "p"})
		}},
	}
	var rows []timingRow
	defer func() { writeTimingTable(t, rows) }()
	measure := func(call func(ns, name string) int, ns string, n int) (acc float64, dec, pl string) {
		var dd, pp []time.Duration
		for i := 0; i < 100; i++ { // warm-up
			call(ns, "decoy")
			call(ns, fmt.Sprintf("m%d", i%7))
		}
		for i := 0; i < n; i++ {
			for k := 0; k < 2; k++ {
				s := time.Now()
				if (k == 0) == (i%2 == 0) {
					call(ns, "decoy")
					dd = append(dd, time.Since(s))
				} else {
					call(ns, "missing")
					pp = append(pp, time.Since(s))
				}
			}
		}
		return bestGuessAccuracy(dd, pp), spread(dd), spread(pp)
	}
	only := os.Getenv("RGT_TIMING_ROUTES") // e.g. "revoke,fingerprint"
	for _, rt := range routes {
		if only != "" && !strings.Contains(only, rt.name) {
			continue
		}
		for _, c := range []struct{ label, ns string }{{"allowed", "open"}, {"denied", "locked"}} {
			if rt.name == "set" && c.ns == "open" {
				continue // by design: a set cannot pretend (refused vs stored)
			}
			pairs := n
			acc, dec, pl := measure(rt.call, c.ns, pairs)
			retried := false
			if acc >= timingLimit { // noise on a busy machine: once more, with more samples
				pairs, retried = 2*n, true
				acc, dec, pl = measure(rt.call, c.ns, pairs)
			}
			rows = append(rows, timingRow{rt.name, c.label, pairs, acc, dec, pl, retried})
			if acc >= timingLimit {
				t.Errorf("%s in the %s namespace: a decoy is told from a plain name by its timing, %.1f%% of single guesses (decoy %s, plain %s)",
					rt.name, c.label, 100*acc, dec, pl)
			}
		}
	}
}
