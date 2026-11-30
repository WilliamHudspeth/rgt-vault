package captoken

// VersionDispatcher lets one server accept both v2 (HMAC-SHA256) and v3
// (Ed25519) capability tokens without algorithm confusion (RGT-519).
//
// The route is chosen by the payload's "v" field and nothing else:
//
//	v == 2  -> the HMAC verifier only
//	v == 3  -> the Ed25519 verifier only
//	other   -> ErrVersion (TokenVersionError), no crypto at all
//
// A v3 token is therefore never checked with the HMAC key and a v2 token
// never with an Ed25519 key. "v" is read before the signature is checked,
// but it only picks which of OUR verifiers runs: each verifier is bound to
// one algorithm and checks the version again itself (the HMAC verifier
// after its MAC, the Ed25519 verifier before and inside its signature), so
// lying about "v" can only send a token to a verifier that refuses it.
// There is no fallback: a token that fails on its route is not retried on
// the other one.
//
// The peek uses the same strict envelope parser (no padding, no CR/LF,
// exactly two parts) and the same JSON decoder as the verifiers, so the
// dispatcher and the verifier cannot disagree about "v" (a payload with two
// "v" keys is read the same way by both; v3 then refuses duplicates after
// the signature check).
//
// The dispatcher is a verifier only: Sign returns ErrNoSigningKey, even
// though the HMAC verifier behind it could mint. The server never mints.
// Wrap it in a ReplayGuard; token ids are a hash of the signed payload, so
// one replay cache covers both versions.
type VersionDispatcher struct {
	v2 TokenVerifier // always an *HMACTokenVerifier outside tests
	v3 TokenVerifier // always an *Ed25519Verifier outside tests
}

var _ TokenVerifier = (*VersionDispatcher)(nil)

// NewVersionDispatcher returns a dispatcher over both verifiers. Both are
// required: with only one key type configured, use that verifier directly
// (each already refuses the other version).
func NewVersionDispatcher(hmacV *HMACTokenVerifier, edV *Ed25519Verifier) (*VersionDispatcher, error) {
	if hmacV == nil || edV == nil {
		return nil, newErr(kindValidation, "a version dispatcher needs both an HMAC (v2) and an Ed25519 (v3) verifier")
	}
	return &VersionDispatcher{v2: hmacV, v3: edV}, nil
}

// PayloadVersion returns the UNVERIFIED "v" field of a v2/v3 token (0 when
// it is absent). It selects a verifier and is never a trust decision. A
// token that is not a strict "payload.signature" envelope holding a JSON
// object, or whose "v" is not an integer, is ErrMalformed.
func PayloadVersion(token string) (int64, error) {
	payload, _, err := openEnvelope(token)
	if err != nil {
		return 0, err
	}
	data, err := decodeObject(payload)
	if err != nil {
		return 0, newErr(kindMalformed, "token payload not valid JSON object")
	}
	v, ok := intField(data, "v", true)
	if !ok {
		return 0, newErr(kindMalformed, "token payload field v is not an integer")
	}
	return v, nil
}

// Sign implements TokenVerifier: always ErrNoSigningKey.
func (d *VersionDispatcher) Sign(string, string, int, map[string]any, int) (string, error) {
	return "", newErr(kindNoSigningKey, "the server verifies capability tokens only; tokens are minted by the issuer (rgt-vault captoken mint)")
}

// Verify implements TokenVerifier (see the type documentation).
func (d *VersionDispatcher) Verify(token string) (*CapabilityV2Token, error) {
	if len(token) > MaxDispatchTokenLen {
		return nil, newErr(kindMalformed, "token exceeds %d bytes", MaxDispatchTokenLen)
	}
	v, err := PayloadVersion(token)
	if err != nil {
		return nil, err
	}
	switch v {
	case TokenFormatVersion:
		return d.v2.Verify(token)
	case TokenFormatVersionEd25519:
		return d.v3.Verify(token)
	}
	return nil, newErr(kindVersion, "token format version %d not supported; this server handles v%d (HMAC) and v%d (Ed25519)",
		v, TokenFormatVersion, TokenFormatVersionEd25519)
}

// MaxDispatchTokenLen bounds a token before the dispatcher decodes its
// unauthenticated payload. It is larger than MaxTokenLen (v3) because v2
// never had a limit of its own (the HTTP body limit applied); the Ed25519
// verifier still applies MaxTokenLen to v3.
const MaxDispatchTokenLen = 256 * 1024
