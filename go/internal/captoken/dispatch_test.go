package captoken

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
)

// spyVerifier records whether it was asked to verify anything.
type spyVerifier struct {
	TokenVerifier
	calls int
}

func (s *spyVerifier) Verify(tok string) (*CapabilityV2Token, error) {
	s.calls++
	return s.TokenVerifier.Verify(tok)
}

func dispatchFixture(t *testing.T) (*HMACTokenVerifier, *Ed25519Signer, *Ed25519Verifier) {
	t.Helper()
	h, err := NewHMACTokenVerifier(bytes.Repeat([]byte{7}, 32), WithClock(v3Clock))
	if err != nil {
		t.Fatal(err)
	}
	s, ed := newPair(t, "dispatch")
	return h, s, ed
}

func TestVersionDispatcherAcceptsBoth(t *testing.T) {
	h, s, ed := dispatchFixture(t)
	d, err := NewVersionDispatcher(h, ed)
	if err != nil {
		t.Fatal(err)
	}
	v2tok := mustSign(t, h, nil)
	got, err := d.Verify(v2tok)
	if err != nil || got.KeyID != "" {
		t.Fatalf("v2 via dispatcher: %+v, %v", got, err)
	}
	got, err = d.Verify(mustSign(t, s, nil))
	if err != nil || got.KeyID != s.KeyID() {
		t.Fatalf("v3 via dispatcher: %+v, %v", got, err)
	}
}

// TestVersionDispatcherNoCrossRouting is the algorithm-confusion guard in
// both directions: a token labelled v3 reaches only the Ed25519 verifier
// and one labelled v2 only the HMAC verifier, whatever it is signed with;
// a failure on the route is never retried on the other verifier.
func TestVersionDispatcherNoCrossRouting(t *testing.T) {
	h, s, ed := dispatchFixture(t)
	v2spy, v3spy := &spyVerifier{TokenVerifier: h}, &spyVerifier{TokenVerifier: ed}
	d := &VersionDispatcher{v2: v2spy, v3: v3spy}
	reset := func() { v2spy.calls, v3spy.calls = 0, 0 }

	// A genuine v3 token: Ed25519 only.
	if _, err := d.Verify(mustSign(t, s, nil)); err != nil {
		t.Fatal(err)
	}
	if v2spy.calls != 0 || v3spy.calls != 1 {
		t.Fatalf("v3 token: hmac calls=%d ed25519 calls=%d", v2spy.calls, v3spy.calls)
	}
	reset()

	// A v3 payload MAC'd with the server's own HMAC key (a holder of the
	// shared secret trying to pass as an Ed25519 issuer): routed to
	// Ed25519, refused there, not retried under HMAC.
	payload, _ := split(t, mustSign(t, s, nil))
	if _, err := d.Verify(reseal(payload, h.mac(payload))); !errors.Is(err, ErrMalformed) {
		t.Fatalf("HMAC'd v3 payload: %v", err)
	}
	mac := h.mac(payload)
	if _, err := d.Verify(reseal(payload, append(mac, mac...))); !errors.Is(err, ErrSignature) {
		t.Fatalf("64-byte HMAC'd v3 payload: %v", err)
	}
	// ...or with the public key as the HMAC key (RS256->HS256 style).
	pm := hmac.New(sha256.New, s.PublicKey())
	pm.Write(payload)
	if _, err := d.Verify(reseal(payload, pm.Sum(nil))); !errors.Is(err, ErrMalformed) {
		t.Fatalf("public-key HMAC'd v3 payload: %v", err)
	}
	if v2spy.calls != 0 || v3spy.calls != 3 {
		t.Fatalf("forged v3: hmac calls=%d ed25519 calls=%d", v2spy.calls, v3spy.calls)
	}
	reset()

	// A genuine v2 token: HMAC only.
	if _, err := d.Verify(mustSign(t, h, nil)); err != nil {
		t.Fatal(err)
	}
	if v2spy.calls != 1 || v3spy.calls != 0 {
		t.Fatalf("v2 token: hmac calls=%d ed25519 calls=%d", v2spy.calls, v3spy.calls)
	}
	reset()

	// A v2 payload (with a trusted kid) signed with the trusted Ed25519 key
	// in the v3 signing context: routed to HMAC, refused there.
	v2payload, _ := canonicalJSON(map[string]any{
		"v": 2, "kid": s.KeyID(), "agent_id": "agent-1", "capability": "secrets.echo",
		"capability_version": 1, "context_bindings": map[string]any{}, "exp": v3Now.Unix() + 60,
	})
	sig := ed25519.Sign(testSeed("dispatch"), signingInputV3(v2payload))
	if _, err := d.Verify(reseal(v2payload, sig)); !errors.Is(err, ErrSignature) {
		t.Fatalf("Ed25519-signed v2 payload: %v", err)
	}
	if v2spy.calls != 1 || v3spy.calls != 0 {
		t.Fatalf("forged v2: hmac calls=%d ed25519 calls=%d", v2spy.calls, v3spy.calls)
	}
}

func TestVersionDispatcherRefusals(t *testing.T) {
	h, s, ed := dispatchFixture(t)
	v2spy, v3spy := &spyVerifier{TokenVerifier: h}, &spyVerifier{TokenVerifier: ed}
	d := &VersionDispatcher{v2: v2spy, v3: v3spy}
	body := func(v any) string {
		m := map[string]any{"agent_id": "a", "capability": "c", "capability_version": 1, "exp": v3Now.Unix() + 60}
		if v != nil {
			m["v"] = v
		}
		p, err := canonicalJSON(m)
		if err != nil {
			t.Fatal(err)
		}
		return reseal(p, bytes.Repeat([]byte{1}, 64))
	}
	for name, tc := range map[string]struct {
		tok  string
		want error
	}{
		"missing v":     {body(nil), ErrVersion},
		"v0":            {body(0), ErrVersion},
		"v1":            {body(1), ErrVersion},
		"v4":            {body(4), ErrVersion},
		"v negative":    {body(-3), ErrVersion},
		"v string":      {body("3"), ErrMalformed},
		"v float":       {body(3.5), ErrMalformed},
		"no dot":        {"abc", ErrMalformed},
		"three parts":   {"a.b.c", ErrMalformed},
		"padding":       {mustSign(t, s, nil) + "=", ErrMalformed},
		"not JSON":      {reseal([]byte("not json"), []byte{1}), ErrMalformed},
		"JSON array":    {reseal([]byte("[3]"), []byte{1}), ErrMalformed},
		"oversized":     {strings.Repeat("A", MaxDispatchTokenLen+1), ErrMalformed},
		"v1 namespace":  {"eyJhIjoxfQ.c2ln", ErrVersion},
		"empty":         {"", ErrMalformed},
		"empty payload": {"." + "c2ln", ErrMalformed},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := d.Verify(tc.tok); !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
	if v2spy.calls != 0 || v3spy.calls != 0 {
		t.Fatalf("a refused version reached a verifier: hmac=%d ed25519=%d", v2spy.calls, v3spy.calls)
	}
}

func TestVersionDispatcherCannotSign(t *testing.T) {
	h, _, ed := dispatchFixture(t)
	d, _ := NewVersionDispatcher(h, ed)
	if _, err := d.Sign("a", "c", 1, nil, 60); !errors.Is(err, ErrNoSigningKey) {
		t.Fatalf("dispatcher Sign: %v", err)
	}
	if _, err := NewReplayGuard(d).Sign("a", "c", 1, nil, 60); !errors.Is(err, ErrNoSigningKey) {
		t.Fatalf("guarded dispatcher Sign: %v", err)
	}
}

func TestVersionDispatcherConstructor(t *testing.T) {
	h, _, ed := dispatchFixture(t)
	if _, err := NewVersionDispatcher(nil, ed); !errors.Is(err, ErrValidation) {
		t.Fatalf("nil hmac: %v", err)
	}
	if _, err := NewVersionDispatcher(h, nil); !errors.Is(err, ErrValidation) {
		t.Fatalf("nil ed25519: %v", err)
	}
}

func TestVersionDispatcherReplay(t *testing.T) {
	h, s, ed := dispatchFixture(t)
	d, _ := NewVersionDispatcher(h, ed)
	g := NewReplayGuard(d, WithReplayClock(v3Clock))
	for _, tok := range []string{mustSign(t, h, nil), mustSign(t, s, nil)} {
		if _, err := g.Verify(tok); err != nil {
			t.Fatal(err)
		}
		if _, err := g.Verify(tok); !errors.Is(err, ErrReplay) {
			t.Fatalf("replay: %v", err)
		}
	}
}

func TestPayloadVersion(t *testing.T) {
	h, s, _ := dispatchFixture(t)
	if v, err := PayloadVersion(mustSign(t, h, nil)); err != nil || v != 2 {
		t.Fatalf("v2: %d %v", v, err)
	}
	if v, err := PayloadVersion(mustSign(t, s, nil)); err != nil || v != 3 {
		t.Fatalf("v3: %d %v", v, err)
	}
}

// RGT-546: the dispatcher's own size cap is what refuses a huge token BEFORE
// its unauthenticated payload is decoded. The "oversized" row above has no
// dot, so the envelope parser refuses it as malformed whether or not the cap
// exists: this token is a well-formed envelope around a valid JSON object
// with a routable (here unsupported) version, so without the cap it would
// be decoded and answered with ErrVersion, and a supported one would reach a
// verifier.
func TestVersionDispatcherSizeCapIsEnforced(t *testing.T) {
	h, _, ed := dispatchFixture(t)
	v2spy, v3spy := &spyVerifier{TokenVerifier: h}, &spyVerifier{TokenVerifier: ed}
	d := &VersionDispatcher{v2: v2spy, v3: v3spy}
	mk := func(v int, padTo int) string {
		t.Helper()
		pad := strings.Repeat("a", padTo)
		payload := []byte(`{"pad":"` + pad + `","v":` + string(rune('0'+v)) + `}`)
		return reseal(payload, bytes.Repeat([]byte{1}, 64))
	}
	// Just under the cap: decoded and routed (v9 is refused by version).
	under := mk(9, MaxDispatchTokenLen/2)
	if len(under) >= MaxDispatchTokenLen {
		t.Fatalf("test token is %d bytes", len(under))
	}
	if _, err := d.Verify(under); !errors.Is(err, ErrVersion) {
		t.Fatalf("a token under the cap: %v, want ErrVersion (decoded)", err)
	}
	// Over the cap: refused for its size, whatever the version says.
	for _, v := range []int{9, 2, 3} {
		over := mk(v, MaxDispatchTokenLen)
		if len(over) <= MaxDispatchTokenLen {
			t.Fatalf("test token is %d bytes", len(over))
		}
		_, err := d.Verify(over)
		if !errors.Is(err, ErrMalformed) || !strings.Contains(err.Error(), "exceeds") {
			t.Fatalf("oversized v%d token: %v", v, err)
		}
	}
	if v2spy.calls != 0 || v3spy.calls != 0 {
		t.Fatalf("an oversized token reached a verifier: hmac=%d ed25519=%d", v2spy.calls, v3spy.calls)
	}
}
