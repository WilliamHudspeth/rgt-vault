package actions

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"testing"
	"unicode/utf16"
)

// Security review of PR #91: an echoing listed host plus an agent-chosen body
// must not be an oracle for the secret. The first version dropped a trailing
// partial match at the size cap, so whether bytes were cut (and the redacted
// flag) depended on the secret, and an agent recovered it byte by byte.

func echoServer(t *testing.T) (*httptest.Server, Config) {
	return tlsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		_, _ = w.Write(b)
		_, _ = w.Write([]byte("\n")) // a framing byte after the echo (newline, JSON close, ...)
	}))
}

// encodings of a prefix of s, the way the oracle PoC placed them at the cap
func prefixForms(s string) []string {
	h := fmt.Sprintf("%x", s)
	return []string{
		s,
		jsonEscape(s, jsonOpts{all: true}),
		jsonEscape(s, jsonOpts{all: true, upper: true}),
		pctEncode(s, keepNone),
		lowerPctHex(pctEncode(s, keepNone)),
		h, strings.ToUpper(h),
		base64.StdEncoding.EncodeToString([]byte(s)),
		url.QueryEscape(s),
	}
}

func TestEchoingHostIsNoOracleAtTheCap(t *testing.T) {
	for _, capBytes := range []int64{0, 4096} {
		srv, cfg := echoServer(t)
		cfg.MaxResponseBytes = capBytes
		r := registry(t, cfg)
		limit := int(DefaultMaxResponseBytes)
		if capBytes > 0 {
			limit = int(capBytes)
		}
		probe := func(tail string) map[string]any {
			body := strings.Repeat("A", limit-len(tail)) + tail // the guess ends exactly at the cap
			out, err := run(t, r, "http_post_with_auth", map[string]any{"url": srv.URL, "body": body})
			if err != nil {
				t.Fatal(err)
			}
			return out
		}
		// the baseline: a same-length tail that is not part of the secret
		step := 1
		if capBytes == 0 {
			step = 8 // 1 MiB bodies: sample the prefix lengths
		}
		for n := 1; n < len(testSecret); n += step {
			for _, form := range prefixForms(testSecret[:n]) {
				if len(form) > 200 {
					continue
				}
				got := probe(form)
				want := probe(strings.Repeat("~", len(form)))
				if got["redacted"] != nil || want["redacted"] != nil {
					t.Fatalf("cap=%d: redacted set for a partial form %q: %v", capBytes, form, got["redacted"])
				}
				if got["body_text"] != strings.Repeat("A", limit-len(form))+form[:0]+got["body_text"].(string)[limit-len(form):] ||
					len(got["body_text"].(string)) != len(want["body_text"].(string)) ||
					got["truncated"] != want["truncated"] {
					t.Fatalf("cap=%d: the result depends on the secret for tail %q: len %d vs %d, truncated %v vs %v",
						capBytes, form, len(got["body_text"].(string)), len(want["body_text"].(string)), got["truncated"], want["truncated"])
				}
				if got["body_text"].(string)[limit-len(form):] != form {
					t.Fatalf("cap=%d: clean text at the cap was altered: %q", capBytes, got["body_text"].(string)[limit-len(form):])
				}
			}
		}
		// a COMPLETE form is still replaced (that is the feature)
		out := probe(testSecret)
		if out["redacted"] != true || strings.Contains(out["body_text"].(string), testSecret) {
			t.Fatalf("complete secret at the cap: %v", out["redacted"])
		}
	}
}

// For the same response bytes, two different secrets produce byte-identical
// results unless a complete form of one of them is present.
func TestResultIsIndependentOfTheSecretWithoutACompleteMatch(t *testing.T) {
	secrets := []string{"sk-TEST-SECRET-1234567890", "tok_zzzzzzzzzzzzzzzzzzzz", "A1b2C3d4E5f6G7h8", "xxxxxxxx"}
	body := strings.Repeat("lorem ipsum \\u00 %73%6B 736b2d ", 20) + "sk-TEST-SEC" + strings.Repeat(" ", 3)
	var mu sync.Mutex
	srvs := map[string]*httptest.Server{}
	var results []map[string]any
	for _, sec := range secrets {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Static", "same")
			_, _ = w.Write([]byte(body))
		}))
		t.Cleanup(srv.Close)
		pool := x509.NewCertPool()
		pool.AddCert(srv.Certificate())
		for _, capBytes := range []int64{64, 128, 100000} {
			cfg := Config{AllowPrivateNetwork: true, RootCAs: pool, MaxResponseBytes: capBytes}
			r := registry(t, cfg)
			out, err := r.Execute(context.Background(), "http_get_with_auth", []byte(sec), map[string]any{"url": srv.URL})
			if err != nil {
				t.Fatal(err)
			}
			delete(out["headers"].(map[string]any), "Date")
			mu.Lock()
			results = append(results, map[string]any{"sec": sec, "cap": capBytes, "out": out})
			mu.Unlock()
		}
		srvs[sec] = srv
	}
	byCap := map[int64][]map[string]any{}
	for _, r := range results {
		byCap[r["cap"].(int64)] = append(byCap[r["cap"].(int64)], r["out"].(map[string]any))
	}
	for c, outs := range byCap {
		for i := 1; i < len(outs); i++ {
			if !reflect.DeepEqual(outs[0], outs[i]) {
				t.Fatalf("cap=%d: the result depends on the secret:\n%v\n%v", c, outs[0], outs[i])
			}
		}
	}
}

// The reviewer's recovery loop, run against the fixed code: no probe fires.
func TestOracleRecoveryLoopFindsNothing(t *testing.T) {
	srv, cfg := echoServer(t)
	cfg.MaxResponseBytes = 4096
	r := registry(t, cfg)
	limit := 4096
	probes := 0
	oracle := func(tail string) bool {
		probes++
		body := strings.Repeat("A", limit-len(tail)) + tail
		out, err := run(t, r, "http_post_with_auth", map[string]any{"url": srv.URL, "body": body})
		if err != nil {
			t.Fatal(err)
		}
		return out["redacted"] == true || len(out["body_text"].(string)) != limit
	}
	hexd := "0123456789abcdef"
	enc := func(s string) string { return jsonEscape(s, jsonOpts{all: true}) }
	for h := 0; h < 16; h++ {
		if oracle(enc("") + `\u00` + string(hexd[h])) {
			t.Fatalf("the first byte of the secret leaks through the cap (probe %d)", probes)
		}
	}
	// the first byte, right: still nothing
	if oracle(enc(testSecret[:1]) + `\u00`) {
		t.Fatal("oracle fires on a correct prefix")
	}
	// a 3-byte secret is refused outright (one probe would find it)
	r2, _ := NewBuiltinRegistry(Config{AllowPrivateNetwork: true, RootCAs: cfg.RootCAs, UnrestrictedDestinations: true})
	_, err := r2.Execute(context.Background(), "http_get_with_auth", []byte("abc"), map[string]any{"url": srv.URL})
	if err == nil || !strings.Contains(err.Error(), "too short") {
		t.Fatalf("short secret: %v", err)
	}
}

func TestSecretLengthLimits(t *testing.T) {
	srv, cfg := tlsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = fmt.Fprint(w, "ok") }))
	cfg.UnrestrictedDestinations = true
	r, _ := NewBuiltinRegistry(cfg)
	for _, tc := range []struct {
		n  int
		ok bool
	}{{0, false}, {7, false}, {minScrubSecret, true}, {maxScrubSecret, true}, {maxScrubSecret + 1, false}} {
		_, err := r.Execute(context.Background(), "http_get_with_auth", bytes.Repeat([]byte("k"), tc.n), map[string]any{"url": srv.URL})
		if (err == nil) != tc.ok {
			t.Errorf("%d bytes: err=%v", tc.n, err)
		}
		if err != nil && strings.Contains(err.Error(), "kkkk") {
			t.Errorf("error quotes the secret: %v", err)
		}
	}
	// the margin holds the longest form of the longest secret
	worst := bytes.Repeat([]byte(`"\/<`), maxScrubSecret/4)
	sc := newScrubber(worst)
	if sc.maxLen > scrubMargin {
		t.Fatalf("longest needle %d exceeds the read margin %d", sc.maxLen, scrubMargin)
	}
}

// A compressed reflection cannot be scrubbed: Accept-Encoding is the
// action's, and a body that arrives encoded anyway is withheld.
func TestCompressedResponsesAreWithheld(t *testing.T) {
	var gotAE sync.Map
	mux := http.NewServeMux()
	reflect := func(enc string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			gotAE.Store(enc, r.Header.Get("Accept-Encoding"))
			var b bytes.Buffer
			text := fmt.Sprintf(`{"Authorization":%q}`, r.Header.Get("Authorization"))
			switch enc {
			case "gzip":
				zw := gzip.NewWriter(&b)
				_, _ = zw.Write([]byte(text))
				_ = zw.Close()
			case "deflate":
				zw, _ := flate.NewWriter(&b, flate.BestCompression)
				_, _ = zw.Write([]byte(text))
				_ = zw.Close()
			default: // br (not decodable here, and not needed: it must be withheld on the header alone)
				b.WriteString(text)
			}
			w.Header().Set("Content-Encoding", enc)
			_, _ = w.Write(b.Bytes())
		}
	}
	for _, enc := range []string{"gzip", "deflate", "br", "zstd", "GZIP", "gzip, br"} {
		mux.HandleFunc("/"+strings.ReplaceAll(enc, " ", "_"), reflect(enc))
	}
	mux.HandleFunc("/identity", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "identity")
		_, _ = fmt.Fprint(w, r.Header.Get("Authorization"))
	})
	srv, cfg := tlsServer(t, mux)
	r := registry(t, cfg)
	for _, enc := range []string{"gzip", "deflate", "br", "zstd", "GZIP", "gzip,_br"} {
		out, err := run(t, r, "http_get_with_auth", map[string]any{"url": srv.URL + "/" + strings.ReplaceAll(enc, ", ", ",_")})
		if err != nil {
			t.Fatalf("%s: %v", enc, err)
		}
		if out["body_text"] != "" || out["body_withheld"] != "content-encoding" {
			t.Errorf("%s: body not withheld: %v", enc, out)
		}
		assertNoSecret(t, out)
	}
	out, err := run(t, r, "http_get_with_auth", map[string]any{"url": srv.URL + "/identity"})
	if err != nil || out["body_text"] != "Bearer [REDACTED]" || out["body_withheld"] != nil {
		t.Fatalf("identity: %v %v", out, err)
	}
	// the caller cannot ask for compression
	for _, name := range []string{"Accept-Encoding", "accept-encoding"} {
		_, err := run(t, r, "http_get_with_auth", map[string]any{"url": srv.URL + "/gzip", "headers": map[string]any{name: "gzip"}})
		if err == nil || !strings.Contains(err.Error(), "Accept-Encoding") && !strings.Contains(strings.ToLower(err.Error()), "accept-encoding") {
			t.Errorf("%s accepted: %v", name, err)
		}
	}
	if v, ok := gotAE.Load("gzip"); !ok || v != "identity" {
		t.Fatalf("Accept-Encoding sent: %v", v)
	}
}

func TestMoreEncodingsAreScrubbed(t *testing.T) {
	sc := mustScrubber(t, scrubSecret)
	b := base64.StdEncoding.EncodeToString([]byte("user:" + scrubSecret + "+/~~>?>?"))
	u16 := func(be bool) string {
		var out []byte
		for _, u := range utf16.Encode([]rune("Authorization: Bearer " + scrubSecret)) {
			if be {
				out = append(out, byte(u>>8), byte(u))
			} else {
				out = append(out, byte(u), byte(u>>8))
			}
		}
		return string(out)
	}
	for name, v := range map[string]string{
		"utf-16le":             u16(false),
		"utf-16be":             u16(true),
		"b64 query-escaped":    "https://x.example/cb?auth=" + url.QueryEscape(b),
		"b64 query lower hex":  "?auth=" + lowerPctHex(url.QueryEscape(b)),
		"b64 php json slashes": `{"auth":"Basic ` + strings.ReplaceAll(b, "/", `\/`) + `"}`,
		"b64 of bearer header": base64.StdEncoding.EncodeToString([]byte("Authorization: Bearer " + scrubSecret)),
		"b64 url alphabet":     base64.URLEncoding.EncodeToString([]byte("x:" + scrubSecret)),
	} {
		out, hit := sc.scrubBytes([]byte("pre "+v+" post"), true)
		if !hit {
			t.Errorf("%s: not found", name)
			continue
		}
		assertNoNeedle(t, sc, string(out))
	}
	// documented limits: stay unmatched (and must not panic)
	for name, v := range map[string]string{
		"zero-width": scrubSecret[:8] + "​" + scrubSecret[8:],
		"nbsp":       scrubSecret[:8] + " " + scrubSecret[8:],
		"hex colons": strings.Join(strings.Split(fmt.Sprintf("%x", scrubSecret), ""), ":"),
	} {
		if _, hit := sc.scrubBytes([]byte(v), true); hit {
			t.Logf("%s now matched (fine, update the documented limits)", name)
		}
	}
}

// RGT-542 review: mutations of the destination label survived.
func TestFirstHopDestinationIsScrubbedInRefusalAndExecutedRow(t *testing.T) {
	e := newDestEnv(t)
	sec := strings.ToLower(string(e.secret))
	host := sec + ".b.test"
	res := e.cfg.Resolver.(*fakeResolver)
	res.table[host] = []string{"127.0.0.1"}

	// 1. refused: the host the agent asked for names the token
	r := e.registry(allowAllRules+"destinations:\n  github/GITHUB_TOKEN: [\"a.test:PORTA\"]\n", DestinationsEnforce)
	_, err := e.get(r, &githubUse, "https://"+host+":"+e.bPort+"/x")
	wantRefused(t, err, ReasonHostNotListed)
	e.mu.Lock()
	for _, a := range e.audits {
		if strings.Contains(strings.ToLower(a.AuditDetails()+a.AlertDetail(0)), sec) {
			t.Fatalf("authorize(): secret in the refusal row: %s", a.AuditDetails())
		}
	}
	e.mu.Unlock()
	if strings.Contains(strings.ToLower(err.Error()), sec) {
		t.Fatalf("authorize(): secret in the error: %v", err)
	}

	// 2. sent: the executed row's destination
	var mu sync.Mutex
	var rows []Executed
	r = e.registry(allowAllRules+"destinations:\n  github/GITHUB_TOKEN: [\"*.b.test:PORTB\"]\n", DestinationsEnforce,
		func(c *Config) {
			c.OnExecuted = func(_ context.Context, ex Executed) error {
				mu.Lock()
				defer mu.Unlock()
				rows = append(rows, ex)
				return nil
			}
		})
	_, _ = e.get(r, &githubUse, "https://"+host+":"+e.bPort+"/x") // fails TLS (name not on the cert) after dispatch
	mu.Lock()
	defer mu.Unlock()
	if len(rows) == 0 {
		t.Fatal("no ACTION_EXECUTED row")
	}
	for _, ex := range rows {
		if strings.Contains(strings.ToLower(ex.AuditDetails()), sec) || !strings.Contains(ex.Destination, "[REDACTED]") {
			t.Fatalf("markSent(): executed row destination %q", ex.Destination)
		}
	}
}

// RGT-509 review: loopback.
func TestWarnModeNeverRelaxesLoopback(t *testing.T) {
	e := newDestEnv(t)
	// a.test:PORTA is loopback by address, but the NAME rule is about literal
	// loopback hosts: use 127.0.0.1 and localhost.
	r := e.registry(allowAllRules, DestinationsWarn)
	for _, u := range []string{"https://127.0.0.1:" + e.aPort + "/", "https://localhost:" + e.aPort + "/", "https://[::1]:" + e.aPort + "/"} {
		before := e.aConns.Load()
		_, err := e.get(r, &githubUse, u)
		wantRefused(t, err, ReasonNoList)
		if e.aConns.Load() != before {
			t.Fatalf("%s: warn mode sent a request to loopback", u)
		}
		if e.lastAudit().Sent {
			t.Fatalf("%s: audited as sent", u)
		}
	}
	// a named host in warn mode is still relaxed (the temporary behaviour)
	if out, err := e.get(r, &githubUse, e.aURL("/")); err != nil || out["body_text"] != "fine" {
		t.Fatalf("warn mode for a named host: %v %v", out, err)
	}
}

func TestOwnAddressesAreRefused(t *testing.T) {
	var hits int
	var mu sync.Mutex
	srv, cfg := tlsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits++
		mu.Unlock()
		if r.URL.Path == "/hop" {
			http.Redirect(w, r, "https://localhost:"+r.URL.Query().Get("p")+"/own", http.StatusFound)
			return
		}
		_, _ = fmt.Fprint(w, "ok")
	}))
	port := srv.URL[strings.LastIndex(srv.URL, ":")+1:]
	cfg.OwnAddresses = []string{"0.0.0.0:" + port}
	r := registry(t, cfg)
	for _, u := range []string{srv.URL, "https://localhost:" + port + "/", "https://[::1]:" + port + "/", "https://127.0.0.2:" + port + "/"} {
		_, err := run(t, r, "http_get_with_auth", map[string]any{"url": u})
		if err == nil || !strings.Contains(err.Error(), "own address") {
			t.Errorf("%s: %v", u, err)
		}
	}
	if hits != 0 {
		t.Fatalf("%d request(s) reached the own address", hits)
	}
	// a redirect hop to it is refused too (and the first hop must be allowed:
	// own address is a different port here)
	cfg2 := cfg
	cfg2.OwnAddresses = []string{"127.0.0.1:9"}
	cfg2.MaxRedirects = 2
	r = registry(t, cfg2)
	_, err := run(t, r, "http_get_with_auth", map[string]any{"url": srv.URL + "/hop?p=9"})
	if err == nil || !strings.Contains(err.Error(), "own address") {
		t.Fatalf("redirect to the own address: %v", err)
	}
	// without OwnAddresses nothing changes
	if out, err := run(t, registry(t, Config{AllowPrivateNetwork: true, RootCAs: cfg.RootCAs}), "http_get_with_auth", map[string]any{"url": srv.URL}); err != nil || out["body_text"] != "ok" {
		t.Fatalf("no own address configured: %v %v", out, err)
	}
	_ = tls.VersionTLS12
}

// A secret whose base64 form has a '+' or '/' at every alignment, so a
// percent-encoded or "\/"-escaped copy cannot be found by the plain base64
// needle: only the dedicated variants match it.
func TestEscapedBase64OfASpecialSecretIsScrubbed(t *testing.T) {
	const sec = "?>?>?>?>?>?>?>?>"
	sc := mustScrubber(t, sec)
	b := base64.StdEncoding.EncodeToString([]byte("user:" + sec))
	if !strings.ContainsAny(b, "+/") {
		t.Fatal("test secret lost its special characters")
	}
	for name, v := range map[string]string{
		"query escaped":   "?auth=" + url.QueryEscape(b),
		"lower hex":       "?auth=" + lowerPctHex(url.QueryEscape(b)),
		"unreserved only": pctEncode(b, keepUnreserved),
		"php slashes":     `{"a":"` + strings.ReplaceAll(b, "/", `\/`) + `"}`,
	} {
		out, hit := sc.scrubBytes([]byte("x "+v+" y"), true)
		if !hit {
			t.Errorf("%s: %q not scrubbed", name, v)
			continue
		}
		assertNoNeedle(t, sc, string(out))
	}
}
