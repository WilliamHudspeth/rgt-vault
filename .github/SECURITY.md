# Security Policy

`rgt-vault` is a local, encrypted secrets manager for AI agents. This document
states what it protects, what it explicitly does **not** protect, and how to
report a vulnerability. Please read the guarantees carefully — they are
deliberately conservative. The longer, current statements are
["What RGT Vault does and does not guarantee"](../docs/concepts/guarantees.md),
the [threat model](../docs/security/threat-model.md) and the
[trust boundary](../docs/concepts/trust-boundary.md); when this page and one of
them disagree, tell us, and read the stricter one.

## Supported versions

Status: **security preview.** Not yet recommended for production secret storage
or high-assurance environments.

- **The Go line (`go/`, the `rgt-vault` binary) is the only supported line.**
  The first Go release, **v0.4.0**, is a pre-release and is **not published
  yet**; until it is, security fixes land on `master` and you build from source
  (see the [installation guide](../docs/getting-started/installation.md)). After
  it is published, only the latest release receives security fixes. The project
  is pre-1.0: APIs and on-disk formats may change between `0.x` releases.
- **The Python implementation is end-of-life as of 2026-11-26.** It is frozen
  and receives **no changes, including security fixes**, and it will be removed
  after Go parity is verified. Do not start new deployments on it. A report
  about the Python code is still welcome, in particular if the same flaw is in the
  Go line, but expect no patch for the Python code. To move an
  existing vault, see
  [migrating from Python to Go](../docs/guides/migration-python-to-go.md).
- There is **no v0.3.0 Go release**; "v0.3.0" in older documents is the last
  Python line.

## Threat assumptions

The security model assumes:

- The host operating system and the running `rgt-vault` process are **trusted**
  at the moment of use. A compromised OS, a root/Administrator attacker, or a
  memory scraper running in the same process can read secrets while they are
  in use.
- The master secret is protected by the provider you chose (OS keyring, a
  `0600` key file, a sealed systemd credential, TPM, DPAPI or the macOS
  keychain; see the [providers guide](../docs/guides/providers.md)).
- An attacker may obtain **offline copies** of the SQLite database
  (`vault.db`) and the wrapped-key file (`keychain.json`), e.g. from a backup
  or a stolen disk, but **not** the master secret.
- If the agent runs as the same OS user on the same machine as the vault, the
  API boundary does not stop an agent that can run arbitrary code (the "soft"
  posture; see the [trust boundary](../docs/concepts/trust-boundary.md)).

## Security guarantees

Under the assumptions above:

- **Confidentiality at rest.** Secret values are encrypted with AES-256-GCM
  under a per-vault Data Encryption Key (DEK). The DEK is wrapped with a Key
  Encryption Key derived from the master secret via Argon2id + HKDF-SHA512. An
  attacker with `vault.db` + `keychain.json` but without the master secret
  cannot recover plaintext.
- **Integrity / anti-tampering.** Each secret is bound by AES-GCM Associated
  Data (`vault_id:namespace:name`). Editing the database, swapping ciphertexts
  between entries, or moving a `keychain.json` to a different vault causes
  authenticated decryption to fail.
- **Authorization.** A default-deny ABAC engine gates every read/write; an
  explicit `deny` rule always overrides any `allow`.
- **Tamper-evident audit — against edits made without rewriting the chain.**
  Operations are recorded in a SHA-256 hash-chained audit log, and
  `rgt-vault verify-audit` (the Python line's `verify_audit_chain()`) reports
  `TAMPERED` when a row was edited, inserted, or removed from the middle. It
  does **not** detect a rewritten chain or dropped newest rows: see
  [Audit chain limitations](#audit-chain-limitations).
- **Forward protection on master-key rotation.** Rotating the master key
  re-wraps the DEK under a new key and increments the key epoch, invalidating
  the previously wrapped key.

## Non-goals / what is NOT protected

- **Not an HSM.** Keys exist in process memory during use. A live-process
  compromise, debugger, or core dump can expose them.
- **Zeroization is best-effort and partial.** The vault wipes the `[]byte` it
  hands to a lease callback. A copy the callback makes (for example the
  `Authorization` header value an HTTP action builds, which is a Go string and
  cannot be wiped) is **outside** the vault's control and lives until it is
  garbage collected. The Go runtime does not guarantee that secrets are
  unrecoverable from memory.
- **Backup rollback is only partially mitigated.** The key epoch is stored in
  the database. Restoring a *matched* old pair of `vault.db` **and**
  `keychain.json` (the realistic backup-rollback scenario) is **not** detected,
  because their epochs agree. Epoch checking only prevents mixing a current
  database with a stale keychain (or vice versa). For true rollback resistance,
  anchor the epoch in an append-only/monotonic store outside the database.
- **No protection against a malicious operator** who controls the policy file,
  the master secret, or the audit database.
- **The destination allow-list limits where the vault sends a credential, not
  what the receiving service does with it** (see the threat model).
- **Cross-host portability of backups is constrained.** Exports are bound to a
  `vault_id` and DEK; they can only be restored into the same vault (same
  `keychain.json`). Import refuses payloads from a different vault.

## Audit chain limitations

- **What the chain verifies.** Every audit record includes a SHA-256 hash that
  incorporates the previous record's hash, timestamp, action, secret name,
  detail payload, and policy hash. This makes it detectable if any row is
  inserted, deleted from the middle, or modified after the fact **by someone who
  did not also rewrite the chain.**

- **A rewritten chain, or dropped newest rows, is not detected.** The hashes are
  not keyed or signed, and the chain head is not recorded anywhere outside the
  database (external anchoring is only planned, see
  [ADR-0003](../docs/adr/ADR-0003-audit-chain-design.md)). Anyone who can write
  the vault's database or its files (the vault's own account, root) can edit
  rows and recompute the chain, truncate `audit_logs` and write a fresh,
  internally consistent chain, or cut off the newest rows, and `verify-audit`
  will still say `OK`. A clean verify means "no one without that access edited
  it", not "nothing was removed".

- **Why this is acceptable for personal deployments.** rgt-vault is designed
  for single-user, personal-machine use. An attacker with root access already
  has full control of the secrets themselves; the audit log is not the
  meaningful security boundary in that threat model.

- **What a hardened deployment should do.** `rgt-vault` does not anchor the
  chain for you today. Copy the head (the last row's `entry_hash`) to a
  second, independent location that the vault's account cannot write, such as
  an append-only remote syslog sink, a TPM NV counter or another host, and
  compare it with the chain before trusting it.

- **No cryptographic signing.** The chain provides tamper-evidence, not
  non-repudiation. It does not prove who performed an action, only that the
  recorded sequence has not been altered since it was written by a process
  with write access to the DB.

## Reporting a vulnerability

Please report security issues **privately**. Do not open a public issue for
undisclosed vulnerabilities.

- **GitHub (preferred):** [report a vulnerability](https://github.com/WilliamHudspeth/rgt-vault/security/advisories/new)
- **Email:** williamhudspethblackburn@gmail.com
- Include: affected version/commit (`rgt-vault version`), a description,
  reproduction steps or a proof-of-concept, and impact.
- **Response targets:** acknowledgement within 5 business days; a remediation
  plan or assessment within 30 days. Coordinated disclosure is preferred —
  please allow a fix to ship before public discussion.

Thank you for helping keep `rgt-vault` users safe.
