// Package actions is the Go port of python/server/actions.py: the server-side
// "named actions" a caller can run against a leased secret without ever being
// handed the plaintext.
//
// The four built-ins are echo, http_get_with_auth, http_post_with_auth and
// openai_chat. An action receives the leased secret as a []byte (the vault's
// Lease callback owns it and wipes it afterwards), the caller's params, and
// returns a JSON-serialisable map. Wire it into the vault like this:
//
//	dest, _ := actions.NewDestinationPolicy(actions.DestinationOptions{PolicyYAML: policyYAML})
//	reg, _ := actions.NewBuiltinRegistry(actions.Config{Destinations: dest})
//	err := v.Lease(ctx, req, func(secret []byte) error {
//		ctx := actions.WithSecretUse(ctx, actions.SecretUse{Agent: req.Agent,
//			Namespace: req.Namespace, Name: req.Name, Purpose: req.Purpose})
//		out, err = reg.Execute(ctx, "http_get_with_auth", secret, params)
//		return err
//	})
//
// # Destination allow-list (RGT-523)
//
// Each secret is bound to the hosts it may be sent to by the policy file's
// "destinations:" section (see destinations.go and
// docs/design/destinations.md). The HTTP actions refuse any other
// destination before a DNS lookup or connection, and re-check the dial and
// every redirect hop. A Config without a DestinationPolicy refuses every
// HTTP action; Config.UnrestrictedDestinations must be set explicitly to get
// the old, address-policy-only behaviour.
//
// # Hardening relative to Python (each is pinned by a test)
//
//   - One resolution per connection: the address that passed the range check
//     is the address that is dialled (netguard.Guard.DialContext), closing the
//     validate-then-urlopen DNS-rebinding gap.
//   - Redirects are refused by default; Config.MaxRedirects > 0 follows a
//     bounded number, re-validating every hop and dropping the bearer token
//     when a hop leaves the original origin. Python's urlopen follows
//     redirects unchecked and re-sends the Authorization header.
//   - https only, plus http:// to a loopback host (RGT-509, the client
//     transport's rule); http:// to any other host needs the explicit
//     override Config.AllowInsecureHTTP because every built-in action carries
//     the secret in a header.
//   - The response is scrubbed of the secret (RGT-542, scrub.go): headers,
//     body_text, content_type and error text, in raw, base64, hex,
//     percent-encoded, JSON-escaped, HTML-escaped, UTF-16 and whitespace-split
//     forms, replaced by "[REDACTED]". Nothing about the secret decides where
//     a body is cut. Secrets with under 16 non-whitespace or over 8192 bytes are refused;
//     Accept-Encoding is identity and an encoded body is withheld. The result then has "redacted": true and the
//     ACTION_EXECUTED row ends with " redacted=true".
//   - No userinfo, no IDN (punycode only), no ambiguous numeric IPv4 forms,
//     no IPv6 zones, no percent-encoded hosts.
//   - Optional per-action host:port allow-list (Config.HostAllowlist).
//   - Link-local/metadata (169.254.0.0/16, fe80::/10), multicast and
//     unspecified addresses are refused even with AllowPrivateNetwork.
//   - The per-request "allow_private_network" param is NOT accepted (it was
//     already outside Python's params_schema, so the HTTP path rejected it);
//     only the operator-level Config.AllowPrivateNetwork lifts the block, and
//     it applies to openai_chat's base_url too (Python always re-checked
//     base_url as if it were false).
//   - Header names must be RFC 7230 tokens; values are printable ASCII;
//     CR/LF/NUL are refused; hop-by-hop, framing, proxy and forwarding headers
//     and Authorization cannot be set by the caller; count and size are
//     capped; duplicate names (case-insensitively) are refused.
//   - Error text never contains a response body, the secret, the query string,
//     or a resolved IP; log lines carry only action, host and status class.
//   - TLS verification cannot be switched off; Config.RootCAs only changes
//     the trust pool.
//
// The secret must be printable ASCII (it becomes a bearer token). Go strings
// are immutable, so the header copy of the secret cannot be wiped; it lives
// until the request is garbage collected. The []byte the vault owns is wiped
// by the vault as before.
package actions
