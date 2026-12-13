package logging

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// MaxPathLog is how much of a request path is logged.
const MaxPathLog = 256

// Truncate bounds an attacker-sized value BEFORE it is scrubbed: scrubbing
// costs about a microsecond per byte, so a 16 KB URL path would otherwise burn
// ~25 ms of CPU per log record. s longer than max is cut at the last delimiter
// ('/', space, quote, ',', ';', '=', '&') in the final 64 bytes of the window
// (so a key=value pair or token is not left half inside), on a UTF-8 boundary,
// and "[TRUNCATED n]" (n = bytes dropped) is appended.
func Truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	if i := strings.LastIndexAny(s[max-min(64, max):cut], "/ \t\"',;=&"); i >= 0 {
		cut = max - min(64, max) + i + 1
	}
	return s[:cut] + fmt.Sprintf("[TRUNCATED %d]", len(s)-cut)
}

// SafePath prepares a request path for a log record: it is bounded
// (MaxPathLog), and a 43/44-character base64-looking segment (a bearer token
// pasted into the path) is replaced by [REDACTED]; the Redactor leaves a bare
// path segment alone so that ordinary paths stay readable. Control characters
// are encoded by the handler (and by LogSafe at the call sites).
func SafePath(p string) string {
	p = Truncate(p, MaxPathLog)
	if len(p) < 43 {
		return p
	}
	segs := strings.Split(p, "/")
	changed := false
	for i, seg := range segs {
		if (len(seg) == 43 || len(seg) == 44) && looksLikeBareVaultToken(seg) {
			segs[i] = RedactedPlaceholder
			changed = true
		}
	}
	if !changed {
		return p
	}
	return strings.Join(segs, "/")
}
