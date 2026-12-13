package hooks

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/captoken"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/vault"
)

// RGT-546: docs and comments said the 2FA hook and the vault's replay guard
// "would see the other's use as a replay". They keep separate caches (the
// hook's seen map, the guard's seen map), so they do not: a v2 token is
// accepted once by each, and each refuses its own second use. This pins the
// real behaviour so the docs cannot drift again.
func TestHookAndVaultReplayGuardKeepSeparateCaches(t *testing.T) {
	now := time.Unix(1_900_000_000, 0)
	clock := func() time.Time { return now }
	h, err := NewTwoFactorHook(testKey, WithClock(clock))
	if err != nil {
		t.Fatal(err)
	}
	guard := captoken.NewReplayGuard(h.Verifier(), captoken.WithReplayClock(clock))
	tok, err := h.IssueV2("a", "cap.x", 1, nil, 60)
	if err != nil {
		t.Fatal(err)
	}
	consult := func() vault.HookResponse {
		resp, _ := h.Consult(context.Background(), vault.HookRequest{Operation: vault.OpCapability, Agent: "a",
			Capability: "cap.x", CapabilityVersion: 1, CapabilityToken: tok})
		return resp
	}

	if r := consult(); r.Decision != vault.HookAllow {
		t.Fatalf("hook, first use: %+v", r)
	}
	// The hook's use is not a replay for the guard...
	if _, err := guard.Verify(tok); err != nil {
		t.Fatalf("guard after the hook accepted the token: %v", err)
	}
	// ...and each refuses its own second use.
	if r := consult(); r.Reason != "capability_token replay detected" {
		t.Fatalf("hook, second use: %+v", r)
	}
	if _, err := guard.Verify(tok); !errors.Is(err, captoken.ErrReplay) {
		t.Fatalf("guard, second use: %v", err)
	}
}
