package logging

import (
	"bytes"
	"encoding/base64"
	"log/slog"
	mrand "math/rand/v2"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func newTextLogger(t *testing.T, buf *bytes.Buffer, opts ...Option) *slog.Logger {
	t.Helper()
	l, err := New(append([]Option{WithWriter(buf), WithFormat(FormatText)}, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// FormatText is one readable line per record, scrubbed and encoded like JSON.
func TestFormatTextIsOneScrubbedLine(t *testing.T) {
	var buf bytes.Buffer
	l := newTextLogger(t, &buf)
	l.Warn("login failed\n\x1b[31mFORGED", "agent", "a\r\nlevel=ERROR msg=pwned", "detail", "totp_code=135790 Authorization: Bearer tok_abc123")
	out := buf.String()
	if strings.Count(out, "\n") != 1 || strings.ContainsAny(strings.TrimSuffix(out, "\n"), "\r\x1b\n") {
		t.Errorf("not one clean line: %q", out)
	}
	if strings.Contains(out, "135790") || strings.Contains(out, "tok_abc123") {
		t.Errorf("credential leaked: %q", out)
	}
	if !strings.HasPrefix(out, "time=") || !strings.Contains(out, "level=WARN") {
		t.Errorf("not the text format: %q", out)
	}
}

// AsLogf maps the leading word to a level, honours the logger's level, and its
// formatted line is scrubbed and encoded.
func TestAsLogfLevelsAndScrubbing(t *testing.T) {
	var buf bytes.Buffer
	l := newTextLogger(t, &buf, WithLevel(slog.LevelInfo))
	logf := AsLogf(l)
	logf("ERROR: boom %s", "x")
	logf("WARNING: careful %s", "y")
	logf("plain %s", "z")
	logf("NOTE: secret=%s and %s", "hunter2-planted", "line\nFORGED")
	out := buf.String()
	for want, lvl := range map[string]string{"boom x": "ERROR", "careful y": "WARN", "plain z": "INFO"} {
		found := false
		for _, line := range strings.Split(out, "\n") {
			if strings.Contains(line, want) && strings.Contains(line, "level="+lvl) {
				found = true
			}
		}
		if !found {
			t.Errorf("%q not logged at %s:\n%s", want, lvl, out)
		}
	}
	if strings.Contains(out, "hunter2-planted") || strings.Count(out, "\n") != 4 {
		t.Errorf("secret leaked or line forged:\n%s", out)
	}

	buf.Reset()
	hi := newTextLogger(t, &buf, WithLevel(slog.LevelWarn))
	AsLogf(hi)("plain below the level")
	AsLogf(hi)("WARNING: at the level")
	if strings.Contains(buf.String(), "below the level") || !strings.Contains(buf.String(), "at the level") {
		t.Errorf("level filter ignored:\n%s", buf.String())
	}
}

// AsLogf(nil) follows the process default at call time.
func TestAsLogfNilUsesCurrentDefault(t *testing.T) {
	prev := slog.Default()
	defer slog.SetDefault(prev)
	var buf bytes.Buffer
	logf := AsLogf(nil)
	slog.SetDefault(newTextLogger(t, &buf))
	logf("WARNING: via default password=hunter2-planted")
	if !strings.Contains(buf.String(), "via default") || strings.Contains(buf.String(), "hunter2-planted") {
		t.Errorf("default not used or not scrubbed: %q", buf.String())
	}
}

// Multi writes each record to every sink, each with its own format and level.
func TestMultiFansOutToSinks(t *testing.T) {
	var text, js bytes.Buffer
	tl := newTextLogger(t, &text)
	jl, err := New(WithWriter(&js), WithLevel(slog.LevelError))
	if err != nil {
		t.Fatal(err)
	}
	m := Multi(tl, jl, nil)
	m.Info("hello token=planted-0001")
	m.Error("bad")
	if !strings.Contains(text.String(), "hello") || strings.Contains(text.String(), "planted-0001") {
		t.Errorf("text sink: %q", text.String())
	}
	if strings.Contains(js.String(), "hello") || !strings.Contains(js.String(), `"msg":"bad"`) {
		t.Errorf("json sink must hold only the error: %q", js.String())
	}
}

// For tags records with the component and uses the CURRENT default.
func TestForTagsComponent(t *testing.T) {
	prev := slog.Default()
	defer slog.SetDefault(prev)
	var buf bytes.Buffer
	slog.SetDefault(newTextLogger(t, &buf))
	For("approval").Info("x")
	if !strings.Contains(buf.String(), "component=approval") {
		t.Errorf("no component: %q", buf.String())
	}
}

// Race: loggers built by For/AsLogf used from many goroutines while the default
// is swapped.
func TestBridgeConcurrentUse(t *testing.T) {
	prev := slog.Default()
	defer slog.SetDefault(prev)
	var mu sync.Mutex
	var buf bytes.Buffer
	w := writerFunc(func(p []byte) (int, error) { mu.Lock(); defer mu.Unlock(); return buf.Write(p) })
	l, _ := New(WithWriter(w), WithFormat(FormatText))
	slog.SetDefault(l)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				AsLogf(nil)("WARNING: n=%d", j)
				For("c").Info("m", "k", j)
				if j%25 == 0 {
					slog.SetDefault(l)
				}
			}
		}()
	}
	wg.Wait()
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

// For scrubs by itself: with a PLAIN default logger (nothing hardened was ever
// installed) a credential or a forged line still cannot get through, and a
// default swapped later is honoured by loggers made earlier.
func TestForScrubsEvenWithPlainDefault(t *testing.T) {
	prev := slog.Default()
	defer slog.SetDefault(prev)
	var first, second bytes.Buffer
	l := For("c").With("k", "v").WithGroup("g")
	slog.SetDefault(slog.New(slog.NewTextHandler(&first, nil)))
	l.Warn("x\nlevel=ERROR msg=forged password=hunter2-planted", "note", "Authorization: Bearer tok_PLANTED_0001")
	slog.SetDefault(slog.New(slog.NewTextHandler(&second, nil)))
	l.Info("later")
	if strings.Contains(first.String(), "hunter2-planted") || strings.Contains(first.String(), "tok_PLANTED_0001") || strings.Count(first.String(), "\n") != 1 {
		t.Errorf("plain default leaked or forged: %q", first.String())
	}
	if !strings.Contains(first.String(), "component=c") || !strings.Contains(first.String(), "k=v") || !strings.Contains(first.String(), "g.note=") {
		t.Errorf("attrs/groups lost: %q", first.String())
	}
	if !strings.Contains(second.String(), "later") || strings.Contains(first.String(), "later") {
		t.Errorf("a later default was not honoured: %q / %q", first.String(), second.String())
	}
}

// SanitizeText encodes line breaks on every path (CodeQL go/log-injection).
func TestSanitizeTextEncodesLineBreaksOnCleanAndDirtyInput(t *testing.T) {
	for in, want := range map[string]string{"a\nb": `a\nb`, "a\r\nb\x1b": `a\r\nb\x1b`, "plain": "plain"} {
		if got := SanitizeText(in); got != want {
			t.Errorf("SanitizeText(%q) = %q, want %q", in, got, want)
		}
	}
}

// The fast path of the inline scrubber must never change a result: it is only
// allowed to skip passes that cannot match.
func TestInlineScrubFastPathIsEquivalent(t *testing.T) {
	frags := []string{"/v1/", "a", "b/", "x", "secret", "=", ":", "Bearer ", "bearer", "token", " ", "ghp_", "AKIA", "eyJ", "sk-", "-----BEGIN PRIVATE KEY-----", "otpauth://totp/x?secret=", "%20", "//", "@", "password", "Basic ", "1234567", "QaaK-IzaKbVwSpYfJxKSRmLJRm7epFHqaok-i5-MRGw=", "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopq", "\u212a", "\u017f", ".", "_", "-", "api", "key", "pw", "pin", "session", "://", "u:p@", "dek", "kek", "x-api-key: ", "cookie: ", "totp", "otp=", "id=", "A", "0", "/", "+", "=="}
	seed := uint32(1)
	next := func() uint32 { seed = seed*1664525 + 1013904223; return seed >> 8 }
	cases := 8000 // 60,000 take a minute under -race; RGT_LOGGING_FUZZ_N=... raises it
	if v, err := strconv.Atoi(os.Getenv("RGT_LOGGING_FUZZ_N")); err == nil && v > 0 {
		cases = v * 6
	}
	for n := 0; n < cases; n++ {
		var b strings.Builder
		for k := int(next()%24) + 1; k > 0; k-- {
			b.WriteString(frags[next()%uint32(len(frags))])
		}
		s := b.String()
		if got, want := scrubInlineCredentials(s), scrubInlineCredentialsFull(s); got != want {
			t.Fatalf("fast path differs for %q:\n fast %q\n full %q", s, got, want)
		}
	}
}

func TestTruncateAndSafePath(t *testing.T) {
	long := "/v1/" + strings.Repeat("seg/", 5000)
	got := Truncate(long, 256)
	if len(got) > 256+20 || !strings.Contains(got, "[TRUNCATED ") || !strings.HasPrefix(got, "/v1/seg/") {
		t.Errorf("Truncate: %q", got)
	}
	if got := Truncate("/short", 256); got != "/short" {
		t.Errorf("short value changed: %q", got)
	}
	// Never splits a UTF-8 sequence, and a key=value pair is not cut in half.
	if g := Truncate(strings.Repeat("é", 300), 101); !strings.HasPrefix(g, "é") || strings.ContainsRune(g, '\uFFFD') {
		t.Errorf("utf8 split: %q", g)
	}
	tok := "QaaK-IzaKbVwSpYfJxKSRmLJRm7epFHqaok-i5-MRGw="
	if got := SafePath("/v1/x/" + tok + "/lease"); strings.Contains(got, tok) || got != "/v1/x/[REDACTED]/lease" {
		t.Errorf("token path segment kept: %q", got)
	}
	if got := SafePath("/v1/secrets/ns/name/lease"); got != "/v1/secrets/ns/name/lease" {
		t.Errorf("ordinary path changed: %q", got)
	}
}

// A hostile 16 KB value must be cheap once bounded, and the bound must be
// applied before the scrub (RGT-512 review H1). Relative, so -race and slow CI do
// not matter: the bounded record costs a small fraction of the unbounded one.
func TestBoundedLongValueLogsFast(t *testing.T) {
	var buf bytes.Buffer
	l := newTextLogger(t, &buf)
	path := "/v1/" + strings.Repeat("a:pw/", 3300) // 16 KB; a keyword defeats the scrubber fast path
	timeIt := func(n int, f func(string) string) time.Duration {
		start := time.Now()
		for i := 0; i < n; i++ {
			buf.Reset()
			l.Warn("http_request", "http_path", f(path))
		}
		return time.Since(start) / time.Duration(n)
	}
	bounded := timeIt(20, SafePath)
	unbounded := timeIt(3, func(s string) string { return s })
	if bounded*8 > unbounded {
		t.Errorf("bounded %v vs unbounded %v per record: the value is not bounded before scrubbing", bounded, unbounded)
	}
}

func BenchmarkLogLongPath(b *testing.B) {
	var buf bytes.Buffer
	l, _ := New(WithWriter(&buf), WithFormat(FormatText))
	path := "/v1/" + strings.Repeat("a/", 8000)
	b.Run("bounded", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			buf.Reset()
			l.Warn("http_request", "http_path", SafePath(path))
		}
	})
	b.Run("unbounded", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			buf.Reset()
			l.Warn("http_request", "http_path", path)
		}
	})
}

// safeTempDir is t.TempDir() with mode 0700: with a umask of 002 the default
// 0775 is group-writable and the log directory check (secfile.CheckDir)
// refuses it, by design.
func safeTempDir(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	if err := os.Chmod(d, 0o700); err != nil {
		t.Fatal(err)
	}
	return d
}

// Ordinary secret names that happen to be 43 characters stay readable in a
// logged path; real tokens (44 characters ending in '=', or the unpadded
// 43-character form) are removed (RGT-512 review L-b).
func TestSafePathKeepsSecretNamesAndRemovesTokens(t *testing.T) {
	name := "stripe-live-key-billing-svc-2024-eu-west-1a"
	if len(name) != 43 {
		t.Fatalf("test setup: %d", len(name))
	}
	if got := SafePath("/v1/secrets/prod/" + name + "/lease"); got != "/v1/secrets/prod/"+name+"/lease" {
		t.Errorf("a secret name was redacted: %q", got)
	}
	padded := "QaaK-IzaKbVwSpYfJxKSRmLJRm7epFHqaok-i5-MRGw="
	raw := strings.TrimSuffix(padded, "=")
	for _, tok := range []string{padded, raw} {
		if got := SafePath("/v1/secrets/prod/" + tok + "/lease"); strings.Contains(got, tok) || got != "/v1/secrets/prod/[REDACTED]/lease" {
			t.Errorf("token %q kept: %q", tok, got)
		}
	}
}

// A PEM key cut by the length bound must not leave its body behind (the BEGIN
// line alone is what the Redactor recognises).
func TestTruncateDropsAnUnfinishedPEMBlock(t *testing.T) {
	body := strings.Repeat("MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7\n", 40)
	in := "prefix text -----BEGIN PRIVATE KEY-----\n" + body + "-----END PRIVATE KEY-----"
	got := Truncate(in, 1024)
	if strings.Contains(got, "MIIEvQ") || strings.Contains(got, "BEGIN") || !strings.Contains(got, "[TRUNCATED ") {
		t.Errorf("PEM body survived the cut: %q", got)
	}
	// A block that fits entirely is kept (and scrubbed later).
	small := "x -----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY----- y"
	if got := Truncate(small, 1024); got != small {
		t.Errorf("short value changed: %q", got)
	}
}

// The marker with the dropped byte count survives the second cap of LogSafe.
func TestSafePathMarkerFitsUnder256(t *testing.T) {
	got := SafePath("/v1/" + strings.Repeat("a:pw/", 3000))
	if len(got) >= 256 || !strings.HasSuffix(got, "]") || !strings.Contains(got, "[TRUNCATED 1") {
		t.Errorf("%d bytes, %q", len(got), got[len(got)-30:])
	}
}

// Wherever the length bound cuts a PEM key, no base64 body line survives, in
// particular not when the cut falls INSIDE the END line (review MED-2): through
// Truncate and through the Redactor's own safeTruncationPrefix.
func TestPEMCutAtEveryPositionLeavesNoBody(t *testing.T) {
	line := "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7"
	pem := "-----BEGIN RSA PRIVATE KEY-----\n" + line + "\n" + line[:30] + "\n-----END RSA PRIVATE KEY-----"
	for _, in := range []string{pem, "text before " + pem + " and after"} {
		for max := 1; max <= len(in); max++ {
			if got := Scrub(Truncate(in, max)); strings.Contains(got, "MIIEvQ") || strings.Contains(got, "AAoIBAQC7") {
				t.Fatalf("Truncate(max=%d) leaves the body: %q", max, got)
			}
			if max >= len(in) { // safeTruncationPrefix is only called for a string longer than its limit
				continue
			}
			if got := scrubInlineCredentials(safeTruncationPrefix(in, max)); strings.Contains(got, "MIIEvQ") {
				t.Fatalf("safeTruncationPrefix(limit=%d) leaves the body: %q", max, got)
			}
		}
	}
	// two keys, the second cut: the first (complete) is scrubbed, the second dropped.
	two := pem + "\n" + pem
	got := Scrub(Truncate(two, len(pem)+60))
	if strings.Contains(got, "MIIEvQ") {
		t.Errorf("two keys: %q", got)
	}
}

// A vault token (44 characters ending in '=') is removed from a logged path, and
// from free text, wherever it sits in a segment and whatever surrounds it
// (review LOW-2), and whatever its characters: a random token with seven or more
// underscores used to be taken for a snake_case identifier and logged. The
// random tokens come from a FIXED seed, so a failure reproduces; the count is
// 1,000 (the loop checks 40 embeddings each) and RGT_LOGGING_FUZZ_N raises it
// (200,000 takes a few minutes).
func TestEmbeddedPaddedTokensAreRemoved(t *testing.T) {
	r := NewRedactor()
	shapes := []string{"%s", "tok.%s", "%s.json", "x%s", "%sx", "%s==", "v1-%s-bak", "a_%s.b"}
	check := func(tok string) {
		t.Helper()
		body := tok[:43]
		for _, shape := range shapes {
			seg := strings.Replace(shape, "%s", tok, 1)
			if got := SafePath("/v1/secrets/ns/" + seg + "/lease"); strings.Contains(got, body) {
				t.Fatalf("SafePath leaks %q (shape %q): %q", tok, shape, got)
			}
			for _, text := range []string{"file " + seg + " end", "sid=" + seg, `"` + seg + `"`, seg} {
				if got := r.ScrubString(text); strings.Contains(got, body) {
					t.Fatalf("ScrubString leaks %q in %q: %q", tok, text, got)
				}
			}
		}
	}
	// The token that leaked in CI: seven underscores.
	check("ydM8W0Ay_k_L_x3P3_Ee_C-tTggAO7hv_HhW_mdHYsc=")

	n := 1000
	if v, err := strconv.Atoi(os.Getenv("RGT_LOGGING_FUZZ_N")); err == nil && v > 0 {
		n = v
	}
	rng := mrand.New(mrand.NewChaCha8([32]byte{'r', 'g', 't', '-', 'v', 'a', 'u', 'l', 't', '5', '1', '2'}))
	for i := 0; i < n; i++ {
		var b [32]byte
		for j := range b {
			b[j] = byte(rng.Uint32())
		}
		check(base64.URLEncoding.EncodeToString(b[:]))
	}
	// Shape stress: 43 base64url characters with MANY underscores and hyphens
	// (what makes a token look like an identifier), and the ends of the alphabet.
	const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	for i := 0; i < max(n/10, 300); i++ {
		var sb strings.Builder
		for j := 0; j < 43; j++ {
			switch p := rng.IntN(100); {
			case p < 12: // a random token has about 0.7 of each; this is far beyond its tail
				sb.WriteByte('_')
			case p < 24:
				sb.WriteByte('-')
			default:
				sb.WriteByte(alpha[rng.IntN(62)])
			}
		}
		check(sb.String() + "=")
	}
	// A secret name (it cannot contain '=') is untouched.
	if got := SafePath("/v1/secrets/prod/stripe-live-key-billing-svc-2024-eu-west-1a.json/lease"); strings.Contains(got, "REDACTED") {
		t.Errorf("secret name redacted: %q", got)
	}
	// ... and so is a long snake_case identifier followed by '='.
	if got := r.ScrubString("a_long_configuration_variable_identifier_ok=1"); strings.Contains(got, "REDACTED") && !strings.Contains(got, "identifier") {
		t.Errorf("identifier redacted: %q", got)
	}
}

// PEM keys in every spelling the Redactor knows, cut anywhere: BEGIN in any case,
// an OpenPGP "PRIVATE KEY BLOCK", an END that never arrives, an END of another
// label. Truncate and safeTruncationPrefix must themselves leave no body line
// behind unless the END line of the SAME label made it into the kept part (the
// Redactor, which also covers these, is the second line of defence), and what
// the Redactor sees must not show the body (review: MED-2 follow-ups).
func TestPEMVariantsLeaveNoBodyAtAnyCut(t *testing.T) {
	line := "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7"
	mk := func(begin, end string) string {
		return "x " + begin + "\n" + line + "\n" + line[:20] + "\n" + end + " y"
	}
	cases := []struct{ name, in, endLine string }{
		{"rsa", mk("-----BEGIN RSA PRIVATE KEY-----", "-----END RSA PRIVATE KEY-----"), "-----end rsa private key-----"},
		{"lower case", mk("-----begin private key-----", "-----end private key-----"), "-----end private key-----"},
		{"mixed case", mk("-----Begin Private Key-----", "-----eNd PrIvAtE kEy-----"), "-----end private key-----"},
		{"pgp", mk("-----BEGIN PGP PRIVATE KEY BLOCK-----", "-----END PGP PRIVATE KEY BLOCK-----"), "-----end pgp private key block-----"},
		{"encrypted", mk("-----BEGIN ENCRYPTED PRIVATE KEY-----", "-----END ENCRYPTED PRIVATE KEY-----"), "-----end encrypted private key-----"},
		{"no END", "x -----BEGIN PRIVATE KEY-----\n" + line + "\n" + line, ""},
		{"mismatched END", mk("-----BEGIN PRIVATE KEY-----", "-----END CERTIFICATE-----"), ""},
	}
	leaks := func(got, endLine string) bool {
		return strings.Contains(got, "MIIEvQ") && (endLine == "" || !strings.Contains(strings.ToLower(got), endLine))
	}
	for _, c := range cases {
		got := scrubInlineCredentials(c.in)
		if strings.Contains(got, "MIIEvQ") {
			t.Errorf("%s: the Redactor leaves the body: %q", c.name, got)
		}
		if c.endLine != "" && !strings.HasSuffix(got, " y") {
			t.Errorf("%s: a complete key must be redacted on its own, text after it kept: %q", c.name, got)
		}
		for max := 1; max < len(c.in); max++ {
			if got := Truncate(c.in, max); leaks(got, c.endLine) {
				t.Fatalf("%s: Truncate(max=%d) leaves a body without its END line: %q", c.name, max, got)
			}
			if got := Scrub(Truncate(c.in, max)); strings.Contains(got, "MIIEvQ") {
				t.Fatalf("%s: Scrub(Truncate(max=%d)) leaves the body: %q", c.name, max, got)
			}
			if got := safeTruncationPrefix(c.in, max); leaks(got, c.endLine) {
				t.Fatalf("%s: safeTruncationPrefix(limit=%d) leaves a body without its END line: %q", c.name, max, got)
			}
		}
	}
	// A complete key followed by text: the text is kept.
	full := cases[0].in
	if got := Scrub(Truncate(full, len(full)+10)); strings.Contains(got, "MIIEvQ") || !strings.HasSuffix(got, " y") {
		t.Errorf("complete key: %q", got)
	}
}
