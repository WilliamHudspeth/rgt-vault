package hooks

import (
	"bytes"
	"strings"
	"testing"
)

// RGT-515 / review L5: the []byte made from the configured two_factor secret
// is wiped once the hook has taken its own copy, and the hook still works.
func TestTwoFactorConfigWipesConversionBuffer(t *testing.T) {
	secret := strings.Repeat("s3cr3t-", 6) // 42 bytes
	var seen []byte
	observeTwoFactorSecret = func(b []byte) { seen = b }
	t.Cleanup(func() { observeTwoFactorSecret = nil })

	h, err := fromConfig(Config{Mode: "two_factor", TwoFactor: &TwoFactorConfig{SharedSecret: secret}}, func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	if len(seen) != len(secret) {
		t.Fatalf("observer saw %d bytes, want %d", len(seen), len(secret))
	}
	if !bytes.Equal(seen, make([]byte, len(seen))) {
		t.Fatalf("conversion buffer not wiped: %q", seen)
	}
	th, ok := h.(*TwoFactorHook)
	if !ok {
		t.Fatalf("hook is %T", h)
	}
	if !bytes.Equal(th.secret, []byte(secret)) {
		t.Fatal("the hook must keep its own intact copy of the secret")
	}
}
