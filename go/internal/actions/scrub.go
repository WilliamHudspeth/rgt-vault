package actions

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/url"
	"sort"
	"strings"
)

// RGT-542: response scrubbing.
//
// The destination allow-list (RGT-523) stops a secret being sent to an
// unlisted host. It does not stop a LISTED host reflecting the request back:
// an echo endpoint, a debug page or an error page that quotes the
// Authorization header. The HTTP actions return the upstream's response
// headers and body_text to the agent, so every response is scrubbed of the
// leased secret before it leaves the action.
//
// What is replaced: every occurrence of the secret, in the forms below, is
// replaced by the fixed marker "[REDACTED]". The marker is the same text
// whatever the secret's length, but the replacement still changes the size of
// the text: anything that reveals the size or the offsets of the original (the
// upstream's Content-Length, which is dropped from the returned headers when
// the text was changed or cut; a body that quotes its own length or lays the
// reflected value at a position the agent chose) reveals the length. The
// result map gains "redacted": true only when a marker is in the returned text
// or headers (a response without the secret is returned exactly as before),
// and the ACTION_EXECUTED audit row gains "redacted=true". Neither says how
// many replacements were made or where.
//
// Forms covered (each also inside a larger value; "Bearer <secret>" is the
// raw form):
//   - raw bytes;
//   - base64, standard and URL alphabets, padded or not, at all three byte
//     alignments (so the secret inside a longer base64 string, such as
//     "user:<secret>" in HTTP Basic, is found);
//   - hex, lower and upper case;
//   - percent-encoding: Go's QueryEscape and PathEscape, encodeURIComponent,
//     RFC 3986 unreserved-only, every byte, upper and lower case hex digits,
//     and one level of double encoding;
//   - JSON string escaping: the plain form, "\/", the HTML-safe \u003c form,
//     every character as \u00XX, and one level of JSON-in-JSON;
//   - HTML entity escaping;
//   - the secret split by whitespace at any point: HTTP header line folding
//     (net/http turns CRLF+space into one space), MIME-style wrapped base64,
//     and a body that wraps long values. Matching ignores space, tab, CR and
//     LF in both the response and the secret.
//
// Not covered, and not coverable by byte matching: encodings or ciphers the
// upstream invents (reversed, rot13, split across two headers, encrypted),
// and a secret deliberately exfiltrated by a hostile host. A host on the
// allow-list is trusted not to do that; the scrub is a net for reflection,
// not a defence against a malicious destination.
//
// Work is bounded: the secret is limited to maxScrubSecret bytes (every form
// of it is then at most scrubMargin bytes), the body is read up to
// MaxResponseBytes plus scrubMargin and matched once per distinct needle (a few
// dozen linear passes over that buffer).
//
// The response body is read whole before it is scrubbed, so a match cannot be
// split by the upstream's chunk boundaries (chunked encoding, flushes, TCP
// segments). The read runs scrubMargin bytes past the size cap, a CONSTANT,
// and the body is scrubbed before it is cut at the cap: every form of the
// secret (each at most scrubMargin bytes long, any whitespace in it
// excluded) that starts before the cap is seen whole, so the cut cannot leave
// the start of a secret behind. The one exception is a form PADDED with
// whitespace: the margin bounds the form's length, not the whitespace inside
// it, so a hostile host that spreads the secret over more than scrubMargin
// bytes of whitespace is not matched and its first part can be returned. That
// is exfiltration by the destination, not reflection, and is a documented
// limit (docs/guides/policies.md). Nothing about the secret decides where the cut falls, whether
// the result is marked truncated or what the result looks like unless a
// complete form of the secret is present: an echoing host that returns an
// agent-chosen body must not become an oracle for a secret's bytes, one probe
// at a time (a "drop a trailing partial match" rule has exactly that flaw and
// was removed).
//
// What an agent can still test is a COMPLETE guess, and it can test a great
// many at once: a body that is a de Bruijn sequence holds every possible
// 8-digit run, the host echoes it, and the position of the marker names the
// match, about a million guesses per request. So it is the secret's entropy
// that decides, not its length. Secrets under minScrubSecret non-whitespace
// bytes are refused with the HTTP actions, and a low-entropy secret (a PIN, a
// short numeric code, a human-chosen password) must not be used with an action
// that returns the response at all.

const (
	// minScrubSecret is the fewest non-whitespace bytes of a secret the HTTP
	// actions send. A shorter one can be guessed whole, in bulk, through a
	// reflecting host, so it is refused instead of being sent with a response
	// the scrub cannot protect. (Whitespace counts for nothing: the match
	// ignores it.)
	minScrubSecret = 16
	// maxScrubSecret is the longest. It bounds the work and the read margin.
	maxScrubSecret = 8192
	// scrubMargin is how far past the size cap the body is read. The longest
	// form of a secret is under 8 bytes per secret byte (JSON in JSON with
	// every byte as \u00XX is 7), so no form is longer than this.
	scrubMargin = 8 * maxScrubSecret
)

// redactedMarker replaces every match.
const redactedMarker = "[REDACTED]"

// minDerived is the shortest derived (non-raw) needle kept, after
// whitespace removal. It stops a one-byte secret's encodings from matching
// everywhere.
const minDerived = 6

// scrubber replaces the forms of one secret. It is immutable after
// newScrubber and safe for concurrent use. A nil *scrubber scrubs nothing.
type scrubber struct {
	needles  [][]byte // whitespace-free, case-sensitive
	lneedles [][]byte // the same, ASCII-lower-cased (for case-folded text such as host names)
	maxLen   int      // longest needle
}

type scrubCtxKey struct{}

func withScrubber(ctx context.Context, s *scrubber) context.Context {
	return context.WithValue(ctx, scrubCtxKey{}, s)
}

func scrubberFrom(ctx context.Context) *scrubber {
	s, _ := ctx.Value(scrubCtxKey{}).(*scrubber)
	return s
}

func isScrubSpace(c byte) bool { return c == ' ' || c == '\t' || c == '\r' || c == '\n' }

func stripSpace(b []byte) []byte {
	out := make([]byte, 0, len(b))
	for _, c := range b {
		if !isScrubSpace(c) {
			out = append(out, c)
		}
	}
	return out
}

func lowerASCII(b []byte) []byte {
	out := make([]byte, len(b))
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		out[i] = c
	}
	return out
}

// newScrubber builds the needle set for secret. It returns nil for a secret
// with no non-whitespace byte (nothing a whitespace-insensitive match could
// key on).
func newScrubber(secret []byte) *scrubber {
	if len(stripSpace(secret)) == 0 {
		return nil
	}
	seen := map[string]struct{}{}
	var needles [][]byte
	add := func(b []byte, derived bool) {
		n := stripSpace(b)
		if len(n) == 0 || (derived && len(n) < minDerived) {
			return
		}
		if _, dup := seen[string(n)]; dup {
			return
		}
		seen[string(n)] = struct{}{}
		needles = append(needles, n)
	}
	addS := func(s string) { add([]byte(s), true) }

	add(secret, false)
	str := string(secret)

	// base64: the characters fully determined by the secret's bytes, at each
	// of the three alignments within a longer stream, also percent-encoded
	// (+ / = in a query string) and with PHP-style "\/" escaping.
	for _, enc := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
		for k := 0; k < 3; k++ {
			e := enc.EncodeToString(append(make([]byte, k), secret...))
			lo := (8*k + 5) / 6
			hi := 8 * (k + len(secret)) / 6
			if hi > len(e) {
				hi = len(e)
			}
			if lo >= hi {
				continue
			}
			b := e[lo:hi]
			addS(b)
			addS(strings.ReplaceAll(b, "/", `\/`))
			for _, p := range []string{url.QueryEscape(b), pctEncode(b, keepUnreserved)} {
				addS(p)
				addS(lowerPctHex(p))
			}
		}
	}

	// UTF-16 (a response with charset=utf-16le/be): the secret's text.
	le, be := make([]byte, 0, 2*len(secret)), make([]byte, 0, 2*len(secret))
	for _, c := range secret {
		le = append(le, c, 0)
		be = append(be, 0, c)
	}
	add(le, true)
	add(be, true)

	h := hex.EncodeToString(secret)
	addS(h)
	addS(strings.ToUpper(h))

	// percent-encoding.
	pcts := []string{url.QueryEscape(str), url.PathEscape(str)}
	for _, keep := range []func(byte) bool{keepNone, keepUnreserved, keepURIComponent} {
		pcts = append(pcts, pctEncode(str, keep))
	}
	for _, p := range pcts {
		addS(p)
		addS(lowerPctHex(p))
		dp := pctEncode(p, keepUnreserved)
		addS(dp)
		addS(lowerPctHex(dp))
	}

	// JSON string escaping, one nesting level deeper for each variant.
	for _, o := range []jsonOpts{
		{}, {slash: true}, {html: true}, {html: true, slash: true},
		{all: true}, {all: true, upper: true}, {html: true, upper: true},
	} {
		j := jsonEscape(str, o)
		addS(j)
		addS(jsonEscape(j, jsonOpts{}))
	}

	// HTML/XML entities: the escaper profiles of Go, Python, PHP and the
	// all-named, all-decimal and all-hex styles, plus every character as a
	// numeric entity. A fixed list, so the needle count stays bounded.
	for _, f := range htmlEscapers {
		addS(f(str))
	}

	s := &scrubber{needles: needles}
	seenL := map[string]struct{}{}
	for _, n := range needles {
		l := lowerASCII(n)
		if _, dup := seenL[string(l)]; dup {
			continue
		}
		seenL[string(l)] = struct{}{}
		s.lneedles = append(s.lneedles, l)
		if len(n) > s.maxLen {
			s.maxLen = len(n)
		}
	}
	// Longest first so the merge below sees the widest span of a nest.
	sort.SliceStable(s.needles, func(i, j int) bool { return len(s.needles[i]) > len(s.needles[j]) })
	sort.SliceStable(s.lneedles, func(i, j int) bool { return len(s.lneedles[i]) > len(s.lneedles[j]) })
	return s
}

// htmlEscapers build the entity forms of a string. Each maps the five
// characters that escapers touch (& < > " ') by one style.
var htmlEscapers = func() []func(string) string {
	type style struct{ amp, lt, gt, quot, apos string }
	styles := []style{
		{"&amp;", "&lt;", "&gt;", "&#34;", "&#39;"},        // Go html.EscapeString
		{"&amp;", "&lt;", "&gt;", "&quot;", "&#x27;"},      // Python html.escape
		{"&amp;", "&lt;", "&gt;", "&quot;", "&#039;"},      // PHP htmlspecialchars
		{"&amp;", "&lt;", "&gt;", "&quot;", "&apos;"},      // all named (XML)
		{"&#38;", "&#60;", "&#62;", "&#34;", "&#39;"},      // all decimal
		{"&#x26;", "&#x3c;", "&#x3e;", "&#x22;", "&#x27;"}, // all hex, lower case
		{"&#x26;", "&#x3C;", "&#x3E;", "&#x22;", "&#x27;"}, // all hex, upper case
		{"&amp;", "&lt;", "&gt;", "&#x22;", "&#x27;"},      // named + hex
	}
	var out []func(string) string
	for _, st := range styles {
		st := st
		out = append(out, func(s string) string {
			var b strings.Builder
			for i := 0; i < len(s); i++ {
				switch s[i] {
				case '&':
					b.WriteString(st.amp)
				case '<':
					b.WriteString(st.lt)
				case '>':
					b.WriteString(st.gt)
				case '"':
					b.WriteString(st.quot)
				case '\'':
					b.WriteString(st.apos)
				default:
					b.WriteByte(s[i])
				}
			}
			return b.String()
		})
	}
	// every byte as a numeric entity, decimal and hex
	out = append(out,
		func(s string) string {
			var b strings.Builder
			for i := 0; i < len(s); i++ {
				fmt.Fprintf(&b, "&#%d;", s[i])
			}
			return b.String()
		},
		func(s string) string {
			var b strings.Builder
			for i := 0; i < len(s); i++ {
				fmt.Fprintf(&b, "&#x%02x;", s[i])
			}
			return b.String()
		})
	return out
}()

func keepNone(byte) bool { return false }

func keepUnreserved(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_' || c == '~'
}

func keepURIComponent(c byte) bool {
	return keepUnreserved(c) || c == '!' || c == '*' || c == '\'' || c == '(' || c == ')'
}

func pctEncode(s string, keep func(byte) bool) string {
	const upper = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if keep(c) {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(upper[c>>4])
		b.WriteByte(upper[c&15])
	}
	return b.String()
}

// lowerPctHex lower-cases the two hex digits after every '%'.
func lowerPctHex(s string) string {
	b := []byte(s)
	for i := 0; i+2 < len(b); i++ {
		if b[i] == '%' {
			b[i+1], b[i+2] = lowerHexDigit(b[i+1]), lowerHexDigit(b[i+2])
			i += 2
		}
	}
	return string(b)
}

func lowerHexDigit(c byte) byte {
	if c >= 'A' && c <= 'F' {
		return c + 'a' - 'A'
	}
	return c
}

type jsonOpts struct {
	slash bool // "/" as "\/"
	html  bool // < > & as \u003c \u003e \u0026 &
	all   bool // every byte as \u00XX
	upper bool // upper-case hex digits in \u escapes
}

func jsonEscape(s string, o jsonOpts) string {
	hexd := func(c byte) string {
		if o.upper {
			return fmt.Sprintf(`\u%04X`, c)
		}
		return fmt.Sprintf(`\u%04x`, c)
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case o.all:
			b.WriteString(hexd(c))
		case c == '"':
			b.WriteString(`\"`)
		case c == '\\':
			b.WriteString(`\\`)
		case c == '/' && o.slash:
			b.WriteString(`\/`)
		case o.html && (c == '<' || c == '>' || c == '&'):
			b.WriteString(hexd(c))
		case c < 0x20:
			b.WriteString(hexd(c))
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// spans returns the merged [start,end) ranges of data that hold a needle,
// matching with whitespace ignored. fold matches ASCII case-insensitively.
func (s *scrubber) spans(data []byte, fold bool) [][2]int {
	if s == nil || len(data) == 0 {
		return nil
	}
	st := make([]byte, 0, len(data))
	// int32 offsets: the buffer is at most MaxResponseBytesLimit+scrubMargin (MaxResponseBytesLimit in builtin.go).
	pos := make([]int32, 0, len(data))
	for i, c := range data {
		if isScrubSpace(c) {
			continue
		}
		if fold && c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		st = append(st, c)
		pos = append(pos, int32(i))
	}
	needles := s.needles
	if fold {
		needles = s.lneedles
	}
	var raw [][2]int
	for _, n := range needles {
		from := 0
		for from+len(n) <= len(st) {
			i := bytes.Index(st[from:], n)
			if i < 0 {
				break
			}
			i += from
			raw = append(raw, [2]int{int(pos[i]), int(pos[i+len(n)-1]) + 1})
			from = i + 1 // overlapping matches are merged below
		}
	}
	if len(raw) == 0 {
		return nil
	}
	sort.Slice(raw, func(i, j int) bool { return raw[i][0] < raw[j][0] })
	out := raw[:1]
	for _, r := range raw[1:] {
		last := &out[len(out)-1]
		if r[0] <= last[1] {
			if r[1] > last[1] {
				last[1] = r[1]
			}
			continue
		}
		out = append(out, r)
	}
	return out
}

// scrub returns data with every match replaced, and the offsets in the
// returned text where a marker starts. A nil scrubber returns data unchanged.
func (s *scrubber) scrub(data []byte, fold bool) ([]byte, []int) {
	sp := s.spans(data, fold)
	if len(sp) == 0 {
		return data, nil
	}
	var out bytes.Buffer
	var marks []int
	last := 0
	for _, r := range sp {
		out.Write(data[last:r[0]])
		marks = append(marks, out.Len())
		out.WriteString(redactedMarker)
		last = r[1]
	}
	out.Write(data[last:])
	return out.Bytes(), marks
}

// scrubBytes is scrub for callers that only need to know whether anything was
// replaced.
func (s *scrubber) scrubBytes(data []byte, fold bool) ([]byte, bool) {
	out, marks := s.scrub(data, fold)
	return out, len(marks) > 0
}

func (s *scrubber) scrubString(v string, fold bool) (string, bool) {
	if s == nil || v == "" {
		return v, false
	}
	out, hit := s.scrubBytes([]byte(v), fold)
	if !hit {
		return v, false
	}
	return string(out), true
}

// scrubErr returns err with the secret removed from its text, and whether
// it changed. Errors are built from fixed strings and caller-supplied names,
// but a refused redirect names the host the upstream chose, and that can be
// the secret (https://<secret>.example/). The kind of the error is kept.
func (s *scrubber) scrubErr(err error) (error, bool) {
	if s == nil || err == nil {
		return err, false
	}
	msg, hit := s.scrubString(err.Error(), true)
	if !hit {
		return err, false
	}
	if ae, ok := err.(*Error); ok {
		c := *ae
		c.msg = msg
		return &c, true
	}
	return &Error{kind: ErrActionExecution, msg: msg}, true
}

// label scrubs a short text such as host:port (host names are lower-cased by
// the guard, so match case-insensitively).
func (s *scrubber) label(v string) string {
	out, _ := s.scrubString(v, true)
	return out
}
