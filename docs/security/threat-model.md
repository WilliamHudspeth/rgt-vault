# Threat Model

This document states, in concrete terms, what `rgt-vault` defends against and
what it does not. It complements [SECURITY.md](../../.github/SECURITY.md), which holds the
formal guarantees and the disclosure process. When the two disagree, SECURITY.md
governs.

## Assets

1. **Secret plaintext** (API keys, tokens, passwords) — highest value.
2. **Data Encryption Key (DEK)** — decrypts all secrets; in memory only.
3. **Master secret** — root of trust; held by the OS-native store.
4. **Audit log integrity** — evidence of access. Tamper-*evident* only, not tamper-proof: see the
   audit rows in [Attacker scenarios](#attacker-scenarios-considered).

## Trust boundaries

```
                 untrusted                 |            trusted
   ┌───────────────────────────────┐       |   ┌───────────────────────────┐
   │ backups, stolen disk, git repo │       |   │ live process memory        │
   │ vault.db + keychain.json       │  ───► |   │ DEK, leased plaintext      │
   └───────────────────────────────┘       |   └───────────────────────────┘
                                            |   ┌───────────────────────────┐
                                            |   │ OS secret store (master)   │
                                            |   └───────────────────────────┘
```

The line moves the moment an attacker gains code execution in the process or
root on the host — everything to the right then becomes readable.

## Protects against

- **Git leaks / committed databases.** Committing `vault.db` exposes only
  AES-256-GCM ciphertext; without the master secret it is not decryptable.
  `.gitignore` also excludes vault runtime files by default.
- **Stolen backups / lost disks.** Same as above: ciphertext at rest is bound
  to a DEK that is itself wrapped under an Argon2id-stretched master key.
- **Ciphertext tampering / swapping.** AAD (`vault_id:namespace:name`) makes
  edited or swapped ciphertext fail authentication.
- **Prompt injection that tries to exfiltrate a specific secret.** ABAC limits
  which agent/purpose can read which namespace; honeytokens turn probing into a
  loud, logged `HONEYTOKEN_TRIGGERED` event; rate limits cap mass extraction.
- **Rogue or buggy agents.** Default-deny authorization; explicit `deny` wins;
  every access is recorded in a hash-chained audit log that shows edits made without
  rewriting the chain (it does not stop, or detect, a rewritten chain; see below).
- **Accidental disclosure.** Secrets are leased in a buffer the vault wipes;
  the API never returns plaintext to general callers, and the DB stores only
  ciphertext.
- **Wrapped-key / metadata rollback mismatch.** A stale `keychain.json` paired
  with a current DB (or vice versa) fails closed via the key epoch.

### Credential exfiltration through the HTTP actions (destination allow-list, RGT-523)

An agent allowed to *use* a secret chooses the URL of `http_get_with_auth`,
`http_post_with_auth` and `openai_chat` (`base_url`). The Go server binds each
secret to the hosts it may be sent to (`destinations:` in the policy file, see
[policies](../guides/policies.md#destinations-where-a-secret-may-be-sent-go-server-v040)
and [the design](../design/destinations.md)). A destination that is not listed
is refused (403) before any DNS lookup or connection, and the dial is
re-checked. The server does not follow redirects. A secret
with no entry is refused by default. Each refusal is audited
(`DESTINATION_REFUSED`) and raised as a security event. netguard's https-only
rule (https, or http to loopback; RGT-509), address-range policy and resolve-once
dialling (the DNS rebinding defence) still apply to listed hosts.

A listed host can reflect the request back (an echo or debug endpoint, an error
page quoting `Authorization`). The actions scrub the leased secret, in the raw,
base64, hex, percent-encoded, JSON-escaped and whitespace-split forms, from the
response headers, `body_text` and error text before the agent sees them, and say
so (`redacted: true`, `redacted=true` in the audit row; RGT-542, see
[policies](../guides/policies.md#responses-are-scrubbed-of-the-secret-rgt-542)).
That catches reflection. It does not stop a hostile listed host that encrypts or
splits the secret: list only hosts you trust.

The claim "an agent allowed to use the token cannot make the vault send it
elsewhere" holds only when all of these are true:

- the agent has a per-agent token **without** `lease` or `operator` scope
  (with `lease` it can read the plaintext, and with `operator` it can change
  the policy);
- the legacy shared token is off;
- `serve` runs with `--destinations=enforce` (the default).

What it does not cover:

- **Misuse on a listed host.** A GitHub token sent to `api.github.com` can
  still act on any repository its scopes allow. Keep credential scopes narrow.
- **Listed hosts that forward or reflect.** An open proxy, a webhook relay or
  an endpoint that echoes request headers on a listed origin is trusted. A
  listed host can also reflect the secret back to the agent in response
  headers or `body_text`, which the action returns.
- **Wide lists written by the operator.** For example `*.example.com` on a
  domain where others can register subdomains. Obvious public and
  shared-hosting suffixes are refused at load; anything else is the
  operator's call.
- **Secrets without an entry in `--destinations=warn` mode.** They are sent to
  any host (logged and audited). The mode is temporary, for migration.
- **Approval prompts show the action and the validated `host:port`** of an HTTP action (RGT-543), not the
  path, query or body: an operator can still approve a plausible host that the policy lists and that is wrong
  for this secret. The destination list, not the operator, is the control.
- **The Python line** does not enforce destinations at all.

## Partially protects against

- **Local malware / compromised user account.** If the attacker can run code as
  the user, they can ask the OS store for the master secret and read secrets in
  use. Honeytokens, rate limits, and the audit log raise the odds of detection
  but do not prevent access.
- **Memory disclosure of *copies*.** The vault wipes its own buffer; plaintext
  the caller copies out of it (a Go `string`, such as the `Authorization` header an HTTP
  action builds, or a Python `str`/`bytes`) is not wiped and may be recoverable from a dump
  until it is collected.
- **Full-backup rollback.** Restoring a matched old `vault.db` + `keychain.json`
  pair is not detected (the epoch lives in the rolled-back DB).

## Does not protect against

- **Root / Administrator compromise** of the host.
- **Kernel or hypervisor compromise.**
- **Memory scraping by a privileged attacker** (debugger, core dump, ptrace). On Linux the Go server since RGT-514 is not dumpable and refuses same-user
  `/proc/PID/mem` and ptrace (root is still out of scope); see
  [security-hardening](../guides/security-hardening.md).
- **TPM/DPAPI/Keychain extraction attacks** against the OS store itself.
- **A malicious operator** who controls the policy file, the master secret, or
  the audit database.
- **Side channels** (timing, power, cache) against the underlying primitives.

## Attacker scenarios considered

| Scenario | Outcome |
|---|---|
| Attacker clones the repo with a committed `vault.db` | Sees ciphertext only; cannot decrypt |
| Attacker restores only an old `keychain.json` | Fails closed (epoch mismatch) |
| Attacker restores matched old DB + keychain | **Not detected** (documented gap) |
| Compromised agent reads a honeytoken | Blocked + critical audit event |
| Compromised agent mass-reads secrets | Throttled by rate limiter + logged |
| Attacker edits a ciphertext row | GCM auth fails on read |
| Attacker edits, inserts or removes an audit row **without** rewriting the chain | Detected: `rgt-vault verify-audit` (the Python line's `verify_audit_chain()`) reports `TAMPERED` (exit 2) |
| Attacker who can write the database (the vault's own account, root) rewrites the chain, replaces `audit_logs` with a new valid chain, or drops the newest rows | **Not detected:** `verify-audit` still says `OK`. The hashes are not keyed or signed and the chain head is not recorded outside the database (external anchoring is only planned, [ADR-0003](../adr/ADR-0003-audit-chain-design.md)). Copy the last row's `entry_hash` somewhere that account cannot write if you need more |
| Attacker brute-forces capability tokens | Per-agent failed-verification cap (100/hr) locks the agent out; `CAPABILITY_DENIED` audit event (RGT-277) |
| Attacker points a provider/client at a cloud-metadata URL | SSRF guard rejects link-local/metadata IPs (169.254.0.0/16, fe80::/10); non-loopback needs explicit opt-in (RGT-109 Python, RGT-197 Go) |
| Attacker with root on the host | Game over (out of scope) |

## Operational cryptographic limits

- **DEK auto-rotation (RGT-219).** The Data Encryption Key rotates
  automatically once it has performed `DEK_MAX_ENCRYPTIONS` (100M) encryptions
  or covered `DEK_MAX_BYTES` (512 GiB), both set far below the AES-256-GCM
  safety bounds in NIST SP 800-38D (2^32 encryptions / 2^39−256 bytes under a
  random-96-bit-nonce key). Counters are durable (persisted in the `metadata`
  table) and survive process restarts. They are tallied on the ongoing write
  path (`set_secret`) only; the one-time legacy-migration bulk rewrite is
  deliberately **not** tallied, because it runs inside its own open SQLite
  transaction and calling back into the counter store from there would
  contend for the write lock. See the comments in `python/vault.py`
  (`_record_dek_usage_and_maybe_rotate`, `rotate_dek`, `_migrate_legacy_secrets`).

- **SSRF guard (RGT-109 / RGT-197).** Outbound HTTP (Ollama provider in
  Python, the Go server/MCP/TUI clients) rejects link-local and
  cloud-metadata addresses unconditionally, and any non-loopback address
  unless remote access is explicitly opted in (`allow_remote` / `allowRemote`).
  The Go guard enforces this at the dialer (`net.Dialer.Control`, post-DNS,
  per-connection) and so also closes the DNS-rebinding window; the Python
  guard is a resolve-then-connect check with a documented residual TOCTOU gap
  accepted for its threat model (a locally-configured host, not per-request
  user URLs).
