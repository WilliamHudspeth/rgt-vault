package handlers

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/vault"
)

// RGT-555: whatever route a honeytoken refusal reaches classify through, the
// client never sees the vault's "Honeytoken access detected: ns/name".
func TestClassifyNeverNamesAHoneytoken(t *testing.T) {
	err := fmt.Errorf("Honeytoken access detected: prod/decoy: %w", vault.ErrHoneytoken)
	before := HoneytokenBackstopHits()
	ae, ok := classify(err)
	if HoneytokenBackstopHits() != before+1 {
		t.Fatal("the backstop did not count itself")
	}
	if !ok || ae.Code != http.StatusForbidden || ae.Type != "PolicyDeniedError" {
		t.Fatalf("classify = %+v, %v", ae, ok)
	}
	if strings.Contains(strings.ToLower(ae.Message), "honeytoken") || strings.Contains(ae.Message, "decoy") {
		t.Fatalf("message leaks the decoy: %q", ae.Message)
	}
}

func TestMaskHoneytoken(t *testing.T) {
	denied := vault.ReadDenied("bot", "n", "ns", "p")
	if got := maskHoneytoken(fmt.Errorf("x: %w", vault.ErrHoneytoken), func() error { return denied }); got != denied {
		t.Fatalf("honeytoken not masked: %v", got)
	}
	other := errors.New("boom")
	if got := maskHoneytoken(other, func() error { return denied }); got != other {
		t.Fatalf("another error was replaced: %v", got)
	}
	if got := maskHoneytoken(nil, func() error { return denied }); got != nil {
		t.Fatalf("nil became %v", got)
	}
}
