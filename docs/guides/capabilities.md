# Capability tokens

`POST /v1/capabilities/execute` runs a capability (for example `secrets.echo` or `secrets.use`) only with a
capability token: a short-lived, single-use grant for one agent, one capability and version, and optional
context bindings, minted by the harness that orchestrates the agents. The CLI side is in
[cli.md](cli.md#capability-tokens-rgt-519); the token format is in
[docs/design/asymmetric-tokens.md](../design/asymmetric-tokens.md).

## Which format

| | v3 Ed25519 | v2 HMAC-SHA256 |
|---|---|---|
| server flag | `--harness-pubkey-file` (repeatable) | `--harness-key-file` |
| the server can mint tokens | **no** (public keys only) | yes (shared key) |
| several issuers | one key pair each | one shared key for all |
| Python line | not supported | supported |

Use v3 unless a Python harness still mints v2 tokens. A server that holds only public keys cannot be turned
into a token issuer if it is compromised: `serve` never loads a private key (`LoadEd25519PublicKeyFile`
refuses a private-key file), and its verifier answers a signing request with `ErrNoSigningKey`.

## Running both (migration)

With both flags the server dispatches on the token's `"v"` field (`captoken.VersionDispatcher`):

- `"v": 2` goes to the HMAC verifier only, `"v": 3` to the Ed25519 verifier only;
- any other value, or none, is refused as `TokenVersionError` before any signature is checked;
- a token that fails on its route is **not** retried on the other verifier.

`"v"` is read before the signature is checked, but it only chooses which of the server's own verifiers runs.
Each verifier is bound to one algorithm and checks the version again itself, so a false `"v"` can only send a
token to a verifier that refuses it. The peek uses the same strict envelope parser and JSON decoder as the
verifiers, so the two cannot read `"v"` differently. This is why the dispatch is on the version and not on
"try one, then the other": a fallback would check a v3 token with the HMAC key, the shape of the classic
algorithm-confusion attack.

Both versions share one replay cache (a token id is a hash of the signed payload).

## Keys and rotation

- Make a pair with `rgt-vault captoken keygen`, keep the private key on the issuer (0600; on Windows every
  allow entry of its ACL must name only you, SYSTEM or Administrators: `keygen` writes you and SYSTEM, and
  `mint --key` refuses any other account), and give the
  public key to every server.
- The key id is `hex(sha256(public key))[:16]`, printed by `keygen` and in the server's start-up log
  (`Capability tokens: v3 (Ed25519, key ids ...)`).
- Rotate: add the new public key as a second `--harness-pubkey-file` and restart, switch the issuer to the
  new private key, then remove the old public key once its last token has expired (at most the issuer's
  `--ttl`).
- A public key file must not be writable by group or others (whoever can replace it can mint accepted
  tokens), must be a PEM `PUBLIC KEY` (raw bytes are refused), and no folder it is reached through may be
  writable by group or others: the folder of the file, the folder of every symlink on the way (a link, a
  directory link in the middle of the path, each hop of a chain) and their ancestors, since whoever can write
  there can swap the file or re-point the link. World-readable is fine. A root-owned sticky folder (the root of
  a Kubernetes/Docker secret mount) is accepted for links and files owned by root or you. An empty path in `--harness-pubkey-file` or
  `RGT_VAULT_HARNESS_PUBKEY_FILE` is refused at start-up.

## The 2FA hook

`hooks.TwoFactorHook` verifies only v1 and v2 HMAC tokens. A v3 token presented to it is refused with
`v3 (Ed25519) capability tokens are not supported by the 2FA hook; the vault verifies them (serve
--harness-pubkey-file)`. Use the vault's verifier for v3 tokens. The hook and the vault's replay guard keep
separate caches (neither sees the other's use as a replay), so a v2 token that passes both is accepted once
by each and refused on a second use by each; the hook's cache never protects the vault's path.
