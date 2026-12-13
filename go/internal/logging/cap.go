package logging

import (
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"
)

// MaxPathLog is how much of a request path is logged. With the
// "[TRUNCATED n]" marker the result stays below 256 bytes (the cap of
// handlers.LogSafe), so the marker is never cut off again.
const MaxPathLog = 200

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
	cut = dropUnfinishedPEM(s, cut)
	return s[:cut] + fmt.Sprintf("[TRUNCATED %d]", len(s)-cut)
}

// SafePath prepares a request path for a log record: it is bounded
// (MaxPathLog), and a segment that is a vault token pasted into the path is
// replaced by [REDACTED] (the Redactor leaves a bare path segment alone so that
// ordinary paths stay readable). Vault tokens are base64.URLEncoding of 32
// random bytes: 44 characters ending in '=' (a secret name cannot contain
// '='). A 43-character segment (the unpadded form) is only taken for a token if
// it looks random: upper case, lower case and digits, and high entropy, so a
// secret name such as "stripe-live-key-billing-svc-2024-eu-west-1a" is kept. (The
// unpadded form is not what the vault issues, and about one random 43-character
// string in twenty falls under the entropy bar: this is a best effort next to
// the Redactor, which scrubs tokens after '=', ':' and "Bearer".) Control characters
// are encoded by the handler (and by LogSafe at the call sites).
func SafePath(p string) string {
	p = Truncate(p, MaxPathLog)
	if len(p) < 43 {
		return p
	}
	p = scrubPaddedTokens(p) // a token anywhere in a segment: "tok.<token>", "<token>.json", "x<token>=="
	segs := strings.Split(p, "/")
	changed := false
	for i, seg := range segs {
		if isTokenSegment(seg) {
			segs[i] = RedactedPlaceholder
			changed = true
		}
	}
	if !changed {
		return p
	}
	return strings.Join(segs, "/")
}

func isTokenSegment(seg string) bool {
	switch len(seg) {
	case 44:
		return seg[43] == '=' && looksLikeBareVaultToken(seg)
	case 43:
		return looksRandom43(seg) && looksLikeBareVaultToken(seg)
	}
	return false
}

// looksRandom43 is the strict shape of an unpadded token: all three character
// classes and an entropy a human-chosen name does not reach (a random 43
// character base64 string has about 5.1 bits per character).
func looksRandom43(s string) bool {
	var upper, lower, digit bool
	var freq [128]int
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 128 {
			return false
		}
		freq[c]++
		switch {
		case c >= 'A' && c <= 'Z':
			upper = true
		case c >= 'a' && c <= 'z':
			lower = true
		case c >= '0' && c <= '9':
			digit = true
		}
	}
	return upper && lower && digit && shannonEntropyASCII(s, &freq) >= 4.6
}

// rePEMBegin finds PEM BEGIN lines in any letter case (the Redactor's PEM pattern
// is case-insensitive too).
var rePEMBegin = regexp.MustCompile(`(?i)-----BEGIN `)

// pemBlockComplete reports whether t, which starts at "-----BEGIN ", holds the
// COMPLETE END line of the same label ("-----END <label>-----", any case). A cut
// inside the END line does not count: the Redactor needs the whole line, so a
// body followed by half an END line would be logged. A BEGIN line that is itself
// cut has no label and is never complete.
func pemBlockComplete(t string) bool {
	rest := t[len("-----BEGIN "):]
	j := strings.Index(rest, "-----")
	if j < 0 {
		return false
	}
	end := "-----end " + strings.ToLower(rest[:j]) + "-----"
	return strings.Contains(strings.ToLower(rest[j:]), end)
}

// dropUnfinishedPEM moves cut back to the first BEGIN line of any PEM block in
// s[:cut] that has no complete END line (same label) before cut, so that no key
// body is left without the lines the Redactor recognises it by.
func dropUnfinishedPEM(s string, cut int) int {
	for {
		locs := rePEMBegin.FindAllStringIndex(s[:cut], -1)
		moved := false
		for k := len(locs) - 1; k >= 0; k-- {
			if i := locs[k][0]; !pemBlockComplete(s[i:cut]) {
				cut, moved = i, true
				break
			}
		}
		if !moved {
			return cut
		}
	}
}
