package totp

import "testing"

// RFC 6238 appendix B (SHA-1), last six digits.
func TestAtRFC6238(t *testing.T) {
	for at, want := range map[int64]string{59: "287082", 1111111109: "081804", 20000000000: "353130"} {
		got, err := At("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", at)
		if err != nil || got != want {
			t.Errorf("At(%d) = %q, %v; want %q", at, got, err, want)
		}
	}
}
