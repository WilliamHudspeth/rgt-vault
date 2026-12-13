package actions

import (
	"context"
	"crypto/x509"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

// LOW-2: whitespace counts for nothing, so it must not count toward the floor.
func TestSecretFloorIgnoresWhitespace(t *testing.T) {
	srv, cfg := tlsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = fmt.Fprint(w, "xX body x") }))
	cfg.UnrestrictedDestinations = true
	r, _ := NewBuiltinRegistry(cfg)
	for secret, ok := range map[string]bool{
		"a b c d e f g h ":                    false, // 8 non-space bytes
		"x" + strings.Repeat(" ", 20):         false, // one byte: would rewrite every x
		strings.Repeat("ab ", 5) + "abcdef":   true,  // 16 non-space bytes
		strings.Repeat("k", minScrubSecret-1): false,
		strings.Repeat("k", minScrubSecret):   true,
	} {
		out, err := r.Execute(context.Background(), "http_get_with_auth", []byte(secret), map[string]any{"url": srv.URL})
		if (err == nil) != ok {
			t.Errorf("%q: err=%v", secret, err)
		}
		if err != nil && (strings.Contains(err.Error(), secret) || !strings.Contains(err.Error(), "not supported")) {
			t.Errorf("%q: error text: %v", secret, err)
		}
		if err == nil && out["body_text"] != "xX body x" {
			t.Errorf("clean body rewritten: %v", out["body_text"])
		}
	}
}

// LOW-3: the upstream's Content-Length minus the returned text is the secret's
// length plus a constant, so it is not returned when the text was changed or
// cut; a clean, whole response keeps it.
func TestContentLengthIsDroppedWhenTextChanged(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/reflect", func(w http.ResponseWriter, r *http.Request) {
		b := "token=" + strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		w.Header().Set("Content-Length", fmt.Sprint(len(b)))
		_, _ = fmt.Fprint(w, b)
	})
	mux.HandleFunc("/clean", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "5")
		_, _ = fmt.Fprint(w, "hello")
	})
	mux.HandleFunc("/long", func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, strings.Repeat("z", 500))
	})
	srv, cfg := tlsServer(t, mux)
	cfg.MaxResponseBytes = 100
	r := registry(t, cfg)
	has := func(out map[string]any) bool {
		_, ok := out["headers"].(map[string]any)["Content-Length"]
		return ok
	}
	if out := get(t, r, srv.URL, "/reflect"); has(out) || out["redacted"] != true {
		t.Fatalf("reflect: %v", out)
	}
	if out := get(t, r, srv.URL, "/long"); has(out) || out["truncated"] != true {
		t.Fatalf("cut body keeps Content-Length: %v", out)
	}
	if out := get(t, r, srv.URL, "/clean"); !has(out) {
		t.Fatalf("clean response lost Content-Length: %v", out)
	}
}

// LOW-3: the flag, the text and `truncated` must not tell whether the whole
// secret fits before the read limit. The echoing host puts the reflected
// header at a position the agent chose (padding), around the read limit; two
// secrets of very different lengths must give identical results at every
// padding.
func TestReflectionAtTheReadLimitDoesNotRevealTheLength(t *testing.T) {
	const capBytes = 4096
	secrets := []string{"sk-TEST-SECRET-1234567890", strings.Repeat("Qz7", 14), strings.Repeat("AbCdEfGh", 40)}
	type result struct {
		Redacted any
		Body     string
		Trunc    any
		Headers  int
	}
	results := map[int][]result{}
	for _, sec := range secrets {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := 0
			fmt.Sscan(r.URL.Query().Get("pad"), &n)
			_, _ = w.Write([]byte(strings.Repeat("A", n)))
			_, _ = w.Write([]byte(r.Header.Get("Authorization")))
			_, _ = w.Write([]byte(strings.Repeat("B", 100)))
		}))
		t.Cleanup(srv.Close)
		pool := x509.NewCertPool()
		pool.AddCert(srv.Certificate())
		r := registry(t, Config{AllowPrivateNetwork: true, RootCAs: pool, MaxResponseBytes: capBytes})
		for pad := capBytes + scrubMargin - 600; pad <= capBytes+scrubMargin+20; pad += 7 {
			out, err := r.Execute(context.Background(), "http_get_with_auth", []byte(sec), map[string]any{"url": fmt.Sprintf("%s/?pad=%d", srv.URL, pad)})
			if err != nil {
				t.Fatal(err)
			}
			results[pad] = append(results[pad], result{out["redacted"], out["body_text"].(string), out["truncated"], len(out["headers"].(map[string]any))})
		}
	}
	for pad, rs := range results {
		for i := 1; i < len(rs); i++ {
			if !reflect.DeepEqual(rs[0], rs[i]) {
				t.Fatalf("pad=%d: the result depends on the secret's length (flag %v vs %v, truncated %v vs %v)", pad, rs[0].Redacted, rs[i].Redacted, rs[0].Trunc, rs[i].Trunc)
			}
		}
	}
	// a reflection that starts inside the returned text IS reported
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("A", capBytes-60) + r.Header.Get("Authorization")))
	}))
	t.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	r := registry(t, Config{AllowPrivateNetwork: true, RootCAs: pool, MaxResponseBytes: capBytes})
	out, err := r.Execute(context.Background(), "http_get_with_auth", []byte(secrets[0]), map[string]any{"url": srv.URL})
	if err != nil || out["redacted"] != true {
		t.Fatalf("reflection at the cap: %v %v", out["redacted"], err)
	}
}

// The read margin holds the longest form of the longest secret (RGT-542).
func TestLongestFormFitsTheReadMargin(t *testing.T) {
	sec := strings.Repeat(`"\/<`, maxScrubSecret/4) // every form is at its longest
	sc := newScrubber([]byte(sec))
	body := jsonEscape(jsonEscape(sec, jsonOpts{all: true, upper: true}), jsonOpts{})
	if len(body) > scrubMargin || sc.maxLen > scrubMargin {
		t.Fatalf("longest form %d / needle %d exceeds the read margin %d", len(body), sc.maxLen, scrubMargin)
	}
	if _, hit := sc.scrubBytes([]byte(body), true); !hit {
		t.Fatal("longest form not found")
	}
}

// RGT-542 review: HTML entities from other stacks' escapers.
func TestHTMLEntityFormsAreScrubbed(t *testing.T) {
	const sec = `ab"cd'ef&gh<ij>kl_MNOP`
	sc := mustScrubber(t, sec)
	for name, v := range map[string]string{
		"go":          `ab&#34;cd&#39;ef&amp;gh&lt;ij&gt;kl_MNOP`,
		"python":      `ab&quot;cd&#x27;ef&amp;gh&lt;ij&gt;kl_MNOP`,
		"php":         `ab&quot;cd&#039;ef&amp;gh&lt;ij&gt;kl_MNOP`,
		"xml named":   `ab&quot;cd&apos;ef&amp;gh&lt;ij&gt;kl_MNOP`,
		"decimal":     `ab&#34;cd&#39;ef&#38;gh&#60;ij&#62;kl_MNOP`,
		"hex lower":   `ab&#x22;cd&#x27;ef&#x26;gh&#x3c;ij&#x3e;kl_MNOP`,
		"hex upper":   `ab&#x22;cd&#x27;ef&#x26;gh&#x3C;ij&#x3E;kl_MNOP`,
		"named + hex": `ab&#x22;cd&#x27;ef&amp;gh&lt;ij&gt;kl_MNOP`,
		"all decimal": "&#97;&#98;&#34;&#99;&#100;&#39;&#101;&#102;&#38;&#103;&#104;&#60;&#105;&#106;&#62;&#107;&#108;&#95;&#77;&#78;&#79;&#80;",
		"all hex":     "&#x61;&#x62;&#x22;&#x63;&#x64;&#x27;&#x65;&#x66;&#x26;&#x67;&#x68;&#x3c;&#x69;&#x6a;&#x3e;&#x6b;&#x6c;&#x5f;&#x4d;&#x4e;&#x4f;&#x50;",
	} {
		out, hit := sc.scrubBytes([]byte("<p>"+v+"</p>"), true)
		if !hit || string(out) != "<p>[REDACTED]</p>" {
			t.Errorf("%s: %q", name, out)
		}
	}
	// the needle count stays bounded whatever the secret holds
	worst := newScrubber([]byte(strings.Repeat(`"'&<>`, 100)))
	if len(worst.needles) > 200 {
		t.Fatalf("%d needles", len(worst.needles))
	}
}
