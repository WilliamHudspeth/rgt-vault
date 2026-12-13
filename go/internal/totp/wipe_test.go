package totp

import (
	"bytes"
	"testing"
	"time"
)

// RGT-515: the []byte API decodes exactly like the string API and wipes its
// working copies.

func TestDecodeSecretBytesMatchesString(t *testing.T) {
	cases := []string{
		"JBSWY3DPEHPK3PXP",
		"jbsw y3dp ehpk 3pxp",
		"  JBSWY3DPEHPK3PXP\n",
		"MFRGG",           // needs padding
		"MFRGG===",        // already padded
		"MFRGG\nZDF",      // embedded newline: error
		"",                // empty: error
		"1111111",         // outside the alphabet: error
		"ſBSWY3DPEHPK3PX", // U+017F uppercases to S, as in strings.ToUpper
	}
	for _, c := range cases {
		want, werr := DecodeSecret(c)
		got, gerr := DecodeSecretBytes([]byte(c))
		if (werr == nil) != (gerr == nil) || !bytes.Equal(want, got) {
			t.Errorf("%q: string (%x, %v) != bytes (%x, %v)", c, want, werr, got, gerr)
		}
	}
}

func TestDecodeSecretBytesWipesWorkingCopies(t *testing.T) {
	var seen [][]byte
	observeDecodeScratch = func(bufs ...[]byte) { seen = bufs }
	t.Cleanup(func() { observeDecodeScratch = nil })

	in := []byte("  jbsw y3dp ehpk 3pxp\n") // 16 chars after squeeze: no padding
	inCopy := bytes.Clone(in)
	key, err := DecodeSecretBytes(in)
	if err != nil || len(key) == 0 {
		t.Fatalf("decode: %x %v", key, err)
	}
	if !bytes.Equal(in, inCopy) {
		t.Fatal("DecodeSecretBytes modified its input")
	}
	check := func(name string, got [][]byte) {
		t.Helper()
		if len(got) != 3 {
			t.Fatalf("%s: observer saw %d buffers, want 3", name, len(got))
		}
		for i, b := range got {
			if len(b) == 0 {
				t.Errorf("%s: buffer %d is empty: nothing was checked", name, i)
			}
			if !bytes.Equal(b, make([]byte, len(b))) {
				t.Errorf("%s: buffer %d not wiped: %q", name, i, b)
			}
		}
	}
	check("unpadded input", seen)

	// A secret that needs padding moves to a bigger buffer: both are wiped.
	seen = nil
	if _, err := DecodeSecretBytes([]byte("MFRGG")); err != nil {
		t.Fatal(err)
	}
	check("padded input", seen)

	// The error path wipes too.
	seen = nil
	if _, err := DecodeSecretBytes([]byte("11111111")); err == nil {
		t.Fatal("want error")
	}
	check("invalid input", seen)
}

func TestNewReplayGuardedVerifierBytesDoesNotAliasInput(t *testing.T) {
	secret := []byte(b32Secret("12345678901234567890"))
	v, err := NewReplayGuardedVerifierBytes(secret)
	if err != nil {
		t.Fatal(err)
	}
	for i := range secret { // the caller wipes its file buffer
		secret[i] = 0
	}
	now := time.Unix(59, 0)
	code, err := Generate(b32Secret("12345678901234567890"), now)
	if err != nil {
		t.Fatal(err)
	}
	if got := v.VerifyResultAt(code, now); got != ResultOK {
		t.Fatalf("verifier broke after the caller wiped its buffer: %v", got)
	}
}
