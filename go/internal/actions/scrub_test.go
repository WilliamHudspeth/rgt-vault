package actions

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// RGT-542. The secret below is a placeholder, not a credential.
const scrubSecret = "tok_AbC123/+=xyZ9-q.w"

func mustScrubber(t *testing.T, secret string) *scrubber {
	t.Helper()
	sc := newScrubber([]byte(secret))
	if sc == nil {
		t.Fatal("no scrubber")
	}
	return sc
}

// assertNoNeedle fails if any form of the secret survives in out (whitespace
// ignored, as the matcher ignores it).
func assertNoNeedle(t *testing.T, sc *scrubber, out string) {
	t.Helper()
	st := string(stripSpace([]byte(out)))
	for _, n := range sc.needles {
		if strings.Contains(st, string(n)) {
			t.Fatalf("a form of the secret survived: %q in %q", n, out)
		}
	}
}

func wrapEvery(s string, n int, sep string) string {
	var b strings.Builder
	for i := 0; i < len(s); i += n {
		end := i + n
		if end > len(s) {
			end = len(s)
		}
		b.WriteString(s[i:end])
		if end < len(s) {
			b.WriteString(sep)
		}
	}
	return b.String()
}

func TestScrubForms(t *testing.T) {
	sc := mustScrubber(t, scrubSecret)
	S := scrubSecret
	jsonStr := func(v string) string { b, _ := json.Marshal(v); return string(b[1 : len(b)-1]) }
	pctLower := func(s string) string { return lowerPctHex(s) }
	forms := map[string]string{
		"raw":                  S,
		"bearer":               "Authorization: Bearer " + S,
		"hex lower":            hex.EncodeToString([]byte(S)),
		"hex upper":            strings.ToUpper(hex.EncodeToString([]byte(S))),
		"query escape":         url.QueryEscape(S),
		"path escape":          url.PathEscape(S),
		"every byte %XX":       pctEncode(S, keepNone),
		"every byte %xx":       pctLower(pctEncode(S, keepNone)),
		"unreserved only":      pctEncode(S, keepUnreserved),
		"encodeURIComponent":   pctEncode(S, keepURIComponent),
		"double encoded":       pctEncode(url.QueryEscape(S), keepUnreserved),
		"json (go, html)":      jsonStr(S),
		"json slash":           jsonEscape(S, jsonOpts{slash: true}),
		"json all \\u lower":   jsonEscape(S, jsonOpts{all: true}),
		"json all \\u upper":   jsonEscape(S, jsonOpts{all: true, upper: true}),
		"json in json":         jsonStr(`{"h":"` + jsonStr(S) + `"}`),
		"html entities":        html.EscapeString(S),
		"fold crlf-space":      S[:7] + "\r\n " + S[7:],
		"fold many":            strings.Join(strings.Split(S, ""), "\t"),
		"fold space":           S[:3] + " " + S[3:],
		"base64 raw std":       base64.RawStdEncoding.EncodeToString([]byte(S)),
		"base64 raw url":       base64.RawURLEncoding.EncodeToString([]byte(S)),
		"base64 mime wrapped":  wrapEvery(base64.StdEncoding.EncodeToString([]byte("user:"+S)), 8, "\r\n"),
		"base64 basic":         base64.StdEncoding.EncodeToString([]byte("user:" + S)),
		"base64 offset 1":      base64.StdEncoding.EncodeToString([]byte("x" + S + "tail")),
		"base64 offset 2":      base64.URLEncoding.EncodeToString([]byte("xx" + S)),
		"base64 offset 0 pad":  base64.StdEncoding.EncodeToString([]byte(S + "!!")),
		"base64 of header":     base64.StdEncoding.EncodeToString([]byte("Authorization: Bearer " + S)),
		"base64 of base64 raw": "", // filled below: not covered, asserted separately
	}
	delete(forms, "base64 of base64 raw")
	for name, f := range forms {
		in := "pre-é-✓ " + f + " ✓-post"
		out, hit := sc.scrubBytes([]byte(in), false)
		if !hit {
			t.Errorf("%s: not found in %q", name, in)
			continue
		}
		if !strings.HasPrefix(string(out), "pre-é-✓ ") || !strings.HasSuffix(string(out), " ✓-post") {
			t.Errorf("%s: surroundings damaged: %q", name, out)
		}
		assertNoNeedle(t, sc, string(out))
	}
	// Plain forms are replaced by exactly one marker (the whole form).
	for _, name := range []string{"raw", "hex lower", "query escape", "json (go, html)", "fold crlf-space", "fold many"} {
		out, _ := sc.scrubBytes([]byte("a "+forms[name]+" b"), false)
		if string(out) != "a [REDACTED] b" {
			t.Errorf("%s: %q", name, out)
		}
	}
}

func TestScrubDoesNotChangeCleanText(t *testing.T) {
	sc := mustScrubber(t, scrubSecret)
	for _, in := range []string{
		"", "plain body", `{"a":"tok_AbC123","b":"xyZ9-q.w"}`, "tok_AbC12 3/+=xyZ9-q.", // one byte short
		strings.Repeat("tok_", 1000), "héllo ✓ wörld",
	} {
		out, hit := sc.scrubBytes([]byte(in), false)
		if hit || string(out) != in {
			t.Errorf("%q changed to %q", in, out)
		}
	}
	// A nil scrubber (all-whitespace secret) is a no-op, not a panic.
	var nilSc *scrubber
	if out, hit := nilSc.scrubBytes([]byte("x"), false); hit || string(out) != "x" {
		t.Fatal("nil scrubber changed data")
	}
	if newScrubber([]byte("  \t ")) != nil {
		t.Fatal("whitespace-only secret must give no scrubber")
	}
}

// The marker is a fixed string: the output never reveals the secret's length.
func TestScrubMarkerHidesLength(t *testing.T) {
	for _, s := range []string{"abcd1234", strings.Repeat("k", 300)} {
		sc := mustScrubber(t, s)
		out, _ := sc.scrubBytes([]byte("x "+s+" y"), false)
		if string(out) != "x [REDACTED] y" {
			t.Fatalf("%d-byte secret: %q", len(s), out)
		}
	}
}

func TestScrubCaseFoldedLabels(t *testing.T) {
	sc := mustScrubber(t, "Tok_ABCdef123")
	if got := sc.label("tok_abcdef123.b.test:443"); got != "[REDACTED].b.test:443" {
		t.Fatalf("label: %q", got)
	}
	if got := sc.label("a.test:443"); got != "a.test:443" {
		t.Fatalf("clean label: %q", got)
	}
	if _, hit := sc.scrubString("tok_abcdef123", false); hit {
		t.Fatal("exact scrub matched a different case")
	}
	if got, hit := sc.scrubString("see TOK_ABCDEF123 here", true); !hit || got != "see [REDACTED] here" {
		t.Fatalf("folded scrub: %q", got)
	}
}

func TestScrubOverlapsMerge(t *testing.T) {
	sc := mustScrubber(t, scrubSecret)
	in := scrubSecret + scrubSecret + " " + url.QueryEscape(scrubSecret) + scrubSecret[:5]
	out, hit := sc.scrubBytes([]byte(in), false)
	if !hit || !strings.HasSuffix(string(out), scrubSecret[:5]) || strings.Contains(string(out), scrubSecret) {
		t.Fatalf("%q", out)
	}
	assertNoNeedle(t, sc, string(out))
}

func TestScrubTrimPartial(t *testing.T) {
	sc := mustScrubber(t, scrubSecret)
	for k := 1; k < len(scrubSecret); k++ {
		in := "body " + scrubSecret[:k]
		out, removed := sc.trimPartial([]byte(in))
		if k < minPartialFlag {
			if string(out) != in || removed != 0 {
				t.Fatalf("k=%d: short prefix must be left alone: %q %d", k, out, removed)
			}
			continue
		}
		if string(out) != "body " || removed != k {
			t.Fatalf("k=%d: %q removed=%d", k, out, removed)
		}
	}
	if out, removed := sc.trimPartial([]byte("body ends here")); string(out) != "body ends here" || removed != 0 {
		t.Fatalf("clean tail changed: %q %d", out, removed)
	}
	// whitespace between the cut and the prefix
	if out, _ := sc.trimPartial([]byte("a " + scrubSecret[:6] + "  \n ")); string(out) != "a " {
		t.Fatalf("spaced prefix: %q", out)
	}
}

// Worst case for a naive matcher: a body that is almost the secret everywhere,
// and a long secret. Time stays linear-ish (the test only fails on a blow-up).
func TestScrubWorkIsBounded(t *testing.T) {
	secret := strings.Repeat("a", 4000) + "b"
	sc := mustScrubber(t, secret)
	body := []byte(strings.Repeat("a", 1<<20))
	start := time.Now()
	out, hit := sc.scrubBytes(body, false)
	if hit || len(out) != len(body) {
		t.Fatal("false match")
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("scrubbing 1 MiB took %s", d)
	}
	// Many matches: every needle form repeated across 1 MiB.
	body = []byte(strings.Repeat("x "+secret[:50]+scrubSecret+" ", 1<<14))
	sc = mustScrubber(t, scrubSecret)
	start = time.Now()
	if _, hit := sc.scrubBytes(body, false); !hit {
		t.Fatal("no match")
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("scrubbing a dense body took %s", d)
	}
}

// ---------------------------------------------------------------------------
// Through the HTTP actions, against a mock upstream that reflects the request.
// ---------------------------------------------------------------------------

func bareToken() string { return testSecret } // what testSecret sends after "Bearer "

func reflectingUpstream(t *testing.T, mutate ...func(*Config)) (*Registry, string, *[]Executed) {
	t.Helper()
	tok := bareToken()
	mux := http.NewServeMux()
	mux.HandleFunc("/auth", func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, r.Header.Get("Authorization"))
	})
	mux.HandleFunc("/cookie", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "session", Value: strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")})
		_, _ = fmt.Fprint(w, "ok")
	})
	mux.HandleFunc("/header-echo", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Echo-Auth", r.Header.Get("Authorization"))
		w.Header().Add("X-Multi", "one")
		w.Header().Add("X-Multi", "Bearer "+tok)
		w.Header()[tok] = []string{"name-echo"} // the secret as a header NAME
		w.Header().Set("Content-Type", strings.ToLower(tok)+"/plain")
		_, _ = fmt.Fprint(w, "ok")
	})
	mux.HandleFunc("/location", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "https://example.invalid/cb?token="+url.QueryEscape(tok)+"&x=1")
		_, _ = fmt.Fprint(w, "ok")
	})
	mux.HandleFunc("/json", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"headers": map[string]string{"Authorization": r.Header.Get("Authorization")},
			"note":    "café ✓",
		})
	})
	mux.HandleFunc("/json-escaped", func(w http.ResponseWriter, r *http.Request) {
		// every character as a \u escape, upper-case digits
		_, _ = fmt.Fprint(w, `{"a":"`+jsonEscape(tok, jsonOpts{all: true, upper: true})+`"}`)
	})
	mux.HandleFunc("/b64", func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, base64.StdEncoding.EncodeToString([]byte("user:"+tok)))
	})
	mux.HandleFunc("/pct", func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, "q="+url.QueryEscape(r.Header.Get("Authorization")))
	})
	mux.HandleFunc("/chunks", func(w http.ResponseWriter, r *http.Request) {
		// one byte per chunk, flushed: no chunk holds the whole secret
		body := "left " + r.Header.Get("Authorization") + " right"
		for i := 0; i < len(body); i++ {
			_, _ = w.Write([]byte{body[i]})
			w.(http.Flusher).Flush()
		}
	})
	mux.HandleFunc("/fold", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Folded", tok[:9]+"\r\n "+tok[9:])
		_, _ = fmt.Fprint(w, "ok")
	})
	mux.HandleFunc("/clean", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Request-Id", "req-123")
		_, _ = fmt.Fprint(w, `{"ok":true,"msg":"hello"}`)
	})
	mux.HandleFunc("/bad-utf8", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("\xff\xfe " + r.Header.Get("Authorization") + " \xc3"))
	})
	srv, cfg := tlsServer(t, mux)
	var mu sync.Mutex
	var rows []Executed
	cfg.OnExecuted = func(_ context.Context, e Executed) error {
		mu.Lock()
		defer mu.Unlock()
		rows = append(rows, e)
		return nil
	}
	for _, m := range mutate {
		m(&cfg)
	}
	return registry(t, cfg), srv.URL, &rows
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// assertNoSecret: neither the secret nor any encoded form of it is in what
// the agent would receive (the JSON-encoded result).
func assertNoSecret(t *testing.T, out map[string]any) {
	t.Helper()
	sc := mustScrubber(t, bareToken())
	enc := mustJSON(t, out)
	var decoded map[string]any
	_ = json.Unmarshal([]byte(enc), &decoded)
	for _, view := range []string{enc, fmt.Sprint(decoded), fmt.Sprint(out)} {
		if strings.Contains(view, bareToken()) || strings.Contains(strings.ToLower(view), strings.ToLower(bareToken())) {
			t.Fatalf("secret reached the agent: %s", view)
		}
		assertNoNeedle(t, sc, view)
	}
}

func get(t *testing.T, r *Registry, base, path string) map[string]any {
	t.Helper()
	out, err := run(t, r, "http_get_with_auth", map[string]any{"url": base + path})
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return out
}

func TestReflectedAuthorizationIsScrubbed(t *testing.T) {
	r, base, rows := reflectingUpstream(t)
	for _, p := range []string{"/auth", "/cookie", "/header-echo", "/location", "/json", "/json-escaped", "/b64", "/pct", "/chunks", "/fold", "/bad-utf8"} {
		out := get(t, r, base, p)
		assertNoSecret(t, out)
		if out["redacted"] != true {
			t.Errorf("%s: redaction not reported: %v", p, out)
		}
	}
	// exact shapes for the simplest reflections
	out := get(t, r, base, "/auth")
	if out["body_text"] != "Bearer [REDACTED]" || out["status"] != 200 {
		t.Fatalf("/auth: %v", out)
	}
	out = get(t, r, base, "/chunks")
	if out["body_text"] != "left Bearer [REDACTED] right" {
		t.Fatalf("/chunks (secret split across chunks): %v", out["body_text"])
	}
	out = get(t, r, base, "/cookie")
	h := out["headers"].(map[string]any)
	if c, _ := h["Set-Cookie"].(string); !strings.HasPrefix(c, "session=[REDACTED]") {
		t.Fatalf("cookie: %v", h)
	}
	out = get(t, r, base, "/location")
	if l, _ := out["headers"].(map[string]any)["Location"].(string); l != "https://example.invalid/cb?token=[REDACTED]&x=1" {
		t.Fatalf("Location: %q", l)
	}
	out = get(t, r, base, "/json")
	var body struct {
		Headers map[string]string `json:"headers"`
		Note    string            `json:"note"`
	}
	if err := json.Unmarshal([]byte(out["body_text"].(string)), &body); err != nil || body.Headers["Authorization"] != "Bearer [REDACTED]" || body.Note != "café ✓" {
		t.Fatalf("/json body %q: %v %+v", out["body_text"], err, body)
	}
	out = get(t, r, base, "/header-echo")
	hd := out["headers"].(map[string]any)
	if hd["X-Echo-Auth"] != "Bearer [REDACTED]" || hd["X-Multi"] != "one, Bearer [REDACTED]" || hd["[REDACTED]"] != "name-echo" || out["content_type"] != "[REDACTED]/plain" {
		t.Fatalf("headers: %v ct=%v", hd, out["content_type"])
	}
	out = get(t, r, base, "/fold")
	if v := out["headers"].(map[string]any)["X-Folded"]; v != "[REDACTED]" {
		t.Fatalf("folded header: %q", v)
	}
	out = get(t, r, base, "/bad-utf8")
	if bt := out["body_text"].(string); !strings.Contains(bt, "Bearer [REDACTED]") || !strings.HasPrefix(bt, "�") {
		t.Fatalf("invalid UTF-8 around the secret: %q", bt)
	}
	// every reflecting call left an ACTION_EXECUTED record that says so,
	// and the detail text says only that.
	for _, e := range *rows {
		if !e.Redacted || !strings.HasSuffix(e.AuditDetails(), " status=2xx redacted=true") {
			t.Fatalf("audit row: %+v %q", e, e.AuditDetails())
		}
	}
}

func TestPostAndOpenAIResponsesAreScrubbed(t *testing.T) {
	srv, cfg := tlsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"echo": r.Header.Get("Authorization")})
	}))
	r := registry(t, cfg)
	for name, params := range map[string]map[string]any{
		"http_post_with_auth": {"url": srv.URL, "body": "x"},
		"openai_chat":         {"base_url": srv.URL, "model": "m", "messages": []any{map[string]any{"role": "user", "content": "hi"}}},
	} {
		out, err := run(t, r, name, params)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		assertNoSecret(t, out)
		if out["redacted"] != true || !strings.Contains(out["body_text"].(string), "Bearer [REDACTED]") {
			t.Fatalf("%s: %v", name, out)
		}
	}
}

// A response that does not contain the secret is returned exactly as before:
// same keys, no "redacted", and an unchanged audit row.
func TestCleanResponseIsUnchanged(t *testing.T) {
	r, base, rows := reflectingUpstream(t)
	out := get(t, r, base, "/clean")
	if _, has := out["redacted"]; has {
		t.Fatalf("redacted key on a clean response: %v", out)
	}
	if out["body_text"] != `{"ok":true,"msg":"hello"}` || out["headers"].(map[string]any)["X-Request-Id"] != "req-123" || out["truncated"] != false {
		t.Fatalf("clean response changed: %v", out)
	}
	if len(*rows) != 1 || (*rows)[0].Redacted || strings.Contains((*rows)[0].AuditDetails(), "redacted") {
		t.Fatalf("audit row for a clean response: %+v", *rows)
	}
}

func TestTruncationNeverLeavesASecretPrefix(t *testing.T) {
	tok := bareToken()
	mux := http.NewServeMux()
	mux.HandleFunc("/at", func(w http.ResponseWriter, r *http.Request) {
		// the secret starts 3 bytes before the cap
		_, _ = fmt.Fprint(w, strings.Repeat("x", 97)+r.Header.Get("Authorization")[len("Bearer "):]+strings.Repeat("y", 500))
	})
	mux.HandleFunc("/padded", func(w http.ResponseWriter, r *http.Request) {
		// the secret's tail is far beyond the cap and the read margin
		_, _ = fmt.Fprint(w, strings.Repeat("x", 90)+tok[:7]+strings.Repeat(" ", 5000)+tok[7:])
	})
	mux.HandleFunc("/big", func(w http.ResponseWriter, r *http.Request) {
		for i := 0; i < 64; i++ {
			_, _ = w.Write([]byte(strings.Repeat("z", 1<<16)))
		}
	})
	srv, cfg := tlsServer(t, mux)
	cfg.MaxResponseBytes = 100
	r := registry(t, cfg)

	out := get(t, r, srv.URL, "/at")
	bt := out["body_text"].(string)
	if len(bt) > 100 || out["truncated"] != true || !strings.HasPrefix(bt, strings.Repeat("x", 97)+"[") || out["redacted"] != true {
		t.Fatalf("/at: %q %v", bt, out)
	}
	assertNoSecret(t, out)

	out = get(t, r, srv.URL, "/padded")
	bt = out["body_text"].(string)
	if bt != strings.Repeat("x", 90) || out["truncated"] != true {
		t.Fatalf("/padded must drop the partial secret: %q", bt)
	}
	// 7 bytes of prefix were removed: counts as a redaction
	if out["redacted"] != true {
		t.Fatalf("/padded: %v", out)
	}

	// A body far over the cap is read only up to the cap plus one margin.
	out = get(t, r, srv.URL, "/big")
	if bt = out["body_text"].(string); len(bt) != 100 || out["truncated"] != true {
		t.Fatalf("/big: len=%d %v", len(bt), out["truncated"])
	}
	if _, has := out["redacted"]; has {
		t.Fatal("redacted on a clean oversized body")
	}
}

// The credential in the host of a redirect the upstream chose must not reach
// the agent (error text) or the audit rows (refusal destination).
func TestRedirectToSecretHostIsScrubbedInErrorsAndAudit(t *testing.T) {
	e := newDestEnv(t)
	r := e.registry(allowAllRules+"destinations:\n  github/GITHUB_TOKEN: [\"a.test:PORTA\"]\n", DestinationsEnforce,
		func(c *Config) { c.MaxRedirects = 3 })
	_, err := e.get(r, &githubUse, e.aURL("/r-secret"))
	wantRefused(t, err, ReasonRedirectOffList)
	if strings.Contains(strings.ToLower(err.Error()), strings.ToLower(string(e.secret))) {
		t.Fatalf("secret in the error: %v", err)
	}
	if !strings.Contains(err.Error(), "[REDACTED]") {
		t.Fatalf("error should show the marker: %v", err)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.audits) == 0 {
		t.Fatal("no audit row")
	}
	for _, a := range e.audits {
		if strings.Contains(strings.ToLower(a.AuditDetails()+a.AlertDetail(0)), strings.ToLower(string(e.secret))) {
			t.Fatalf("secret in a refusal row: %s", a.AuditDetails())
		}
	}
	if !strings.Contains(e.audits[len(e.audits)-1].Destination, "[REDACTED]") {
		t.Fatalf("destination: %q", e.audits[len(e.audits)-1].Destination)
	}
	for _, a := range e.alerts {
		if strings.Contains(strings.ToLower(a), strings.ToLower(string(e.secret))) {
			t.Fatalf("secret in an alert: %s", a)
		}
	}
	if strings.Contains(e.logs.String(), string(e.secret)) {
		t.Fatal("secret in the logs")
	}
	e.assertBUntouched()
}

// A guard refusal that names the secret-bearing host (no destination policy,
// only the per-action allow-list) is scrubbed too, and stays the same kind.
func TestGuardRefusalNamingTheSecretIsScrubbed(t *testing.T) {
	tok := bareToken()
	srv, cfg := tlsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://"+strings.ToLower(tok)+".example/x", http.StatusFound)
	}))
	cfg.MaxRedirects = 2
	host := strings.TrimPrefix(srv.URL, "https://")
	cfg.HostAllowlist = map[string][]string{"*": {host}}
	var rec Executed
	cfg.OnExecuted = func(_ context.Context, e Executed) error { rec = e; return nil }
	r := registry(t, cfg)
	_, err := run(t, r, "http_get_with_auth", map[string]any{"url": srv.URL})
	if err == nil {
		t.Fatal("redirect to an unlisted host accepted")
	}
	if strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tok)) || !strings.Contains(err.Error(), "[REDACTED]") {
		t.Fatalf("error: %v", err)
	}
	if !rec.Redacted || !strings.Contains(rec.AuditDetails(), "redacted=true") {
		t.Fatalf("audit row: %+v", rec)
	}
	if !strings.Contains(err.Error(), "allow-list") {
		t.Fatalf("the rest of the message is kept: %v", err)
	}
}

func TestScrubErrKeepsKind(t *testing.T) {
	sc := mustScrubber(t, scrubSecret)
	for _, in := range []error{
		rejectErr("host %q is bad", scrubSecret),
		execErr("host %s", scrubSecret),
		&Error{kind: ErrDestinationRefused, msg: "destination " + scrubSecret},
	} {
		out, hit := sc.scrubErr(in)
		if !hit || strings.Contains(out.Error(), scrubSecret) {
			t.Fatalf("%v -> %v", in, out)
		}
		ie, oe := in.(*Error), out.(*Error)
		if oe.kind != ie.kind || oe.class != ie.class {
			t.Fatalf("kind changed: %+v -> %+v", ie, oe)
		}
	}
	clean := execErr("fine")
	if out, hit := sc.scrubErr(clean); hit || out != clean {
		t.Fatal("clean error replaced")
	}
}
