# CLI Guide

`rgt-vault` is one binary with two kinds of subcommand:

- **Client commands** talk to a running `rgt-vault serve` over HTTP (`--host`, default
  `http://127.0.0.1:8765`): `set`, `get`, `list`, `revoke`, `simulate`, `fingerprint`, `rotate`,
  `audit`, `verify-audit`, `status`, plus `mcp` and `tui`. The bearer token comes from `--token`,
  `$RGT_VAULT_TOKEN` or `$RGT_VAULT_TOKEN_FILE`. There are only two file fallbacks:
  - `tui`, `audit`, `verify-audit` and `rotate` fall back to `~/.config/rgt-vault/operator.token`.
  - The agent commands fall back to it only with `--as-operator`.
  - `mcp` never uses a file fallback.
  - All but `mcp` finally try the legacy `~/.config/rgt-vault/server.token`.
- **Token commands** manage the per-agent token store: `token mint|list|revoke|rotate|import`.

**Identity (breaking change, batch H1):** every token belongs to one agent and carries scopes
(`agent`, `lease`, `audit`, `operator`); the server takes the ABAC subject from the token and
refuses a request that names another agent. See [agent-identity-migration.md](agent-identity-migration.md).
- **Vault commands** open the vault files themselves and need no server: `serve`, `init`,
  `enroll-2fa`, `export`, `import`, `migrate check`, `provider seal`, and the offline forms of
  `get`, `verify-audit` and `status`.

The vault is selected by three global flags (or environment variables), placed before or after
the subcommand: `--db` / `RGT_VAULT_DB` (default `~/.secure-vault/vault.db`; `keychain.json` lives next
to it), `--policy` / `RGT_VAULT_POLICY` (ABAC YAML; **without one every request is denied**) and
`--provider` / `RGT_VAULT_PROVIDER` (`keyring`, the default, or `platform`: DPAPI on Windows, the
Keychain on macOS, the TPM on Linux).

Exit codes: `0` ok, `1` error, `2` the audit chain does not verify.

## Set up

```bash
# Creates the vault (vault.db + keychain.json, master secret in the OS keyring), the per-agent
# token store (~/.config/rgt-vault/tokens.json, hashes only) and an operator token whose
# plaintext goes to ~/.config/rgt-vault/operator.token (0600). Safe to repeat.
rgt-vault init

# One token per agent, least privilege (shown once, or written 0600 with --out):
rgt-vault token mint --agent research_agent --out research.token            # scope agent
rgt-vault token mint --agent deploy_bot --scope agent,lease --expires 720h  # may read plaintext

# A minimal development policy (see policies.md for real ones):
cat > policy.yaml <<'YAML'
rules:
  - effect: allow
    agent: "*"
    namespace: "*"
    purpose: "*"
    action: "*"
YAML

rgt-vault serve --policy policy.yaml     # 127.0.0.1:8765, data persists across restarts
```

`init` never prints a token and never resets an existing vault. It mints the operator token with
the scopes `agent,audit,operator` (no `lease`: read plaintext with `get --offline`). An existing
operator token file that is not in the store yet is imported with the `operator` scope only. A file
that other users can read is refused unless you pass `--force-import`. `--force` mints a new operator token and revokes the
old one (never touching the vault); `--tokens-only` skips the vault; `--operator-agent` names the
operator token's agent (default `operator`); `--harness-key-file PATH` also creates the HMAC key for
v2 capability tokens. `--legacy-shared-token` creates the pre-H1 shared `--token-file` and operator
file instead. A token file below 32 random bytes, or an obviously degenerate one, is refused.

## `token`

```text
rgt-vault token mint   --agent NAME [--scope agent[,lease,audit,operator]] [--expires 24h] [--out FILE]
rgt-vault token list   [--json]        # id, agent, scopes, created, expiry; never hashes or tokens
rgt-vault token revoke ID
rgt-vault token rotate ID [--expires D] [--out FILE]   # same agent and scopes; the old token dies
rgt-vault token import --file FILE --agent NAME [--scope ...] [--expires D]   # migrate a token file
```

All take `--store` (env `RGT_VAULT_TOKEN_STORE`, default `~/.config/rgt-vault/tokens.json`).
Writes are atomic (temp + rename, 0600) under a lock file, and a running server sees them at its
next request.

## `serve`

```text
rgt-vault serve [--db PATH] [--policy FILE] [--provider keyring|platform]
                [--host 127.0.0.1] [--port 8765]
                [--tls-cert FILE --tls-key FILE [--tls-client-ca FILE [--tls-client-auth require|verify-if-given]]]
                [--allow-insecure-non-loopback]
                [--token-store PATH | --legacy-shared-token [--token-file PATH] [--operator-token-file PATH]]
                [--require-approval [--totp-secret-file PATH] [--approval-timeout 120s]]
                [--harness-key-file PATH] [--allow-private-network]
```

- Loopback plain HTTP is the default. A non-loopback `--host` is refused unless the daemon serves
  TLS (`--tls-cert`/`--tls-key`: TLS 1.2+, AEAD suites, certificate hot-reload on SIGHUP, optional
  mTLS with `--tls-client-ca`) or you pass `--allow-insecure-non-loopback` (plain HTTP, logged and
  audited; the old `--allow-non-loopback` is a deprecated alias). Clients use `https://` with
  `--cacert`. See [TLS and transport security](tls.md).
- Authentication is the per-agent token store (`--token-store`). `serve` refuses an empty or
  corrupt store.
- `--legacy-shared-token` (deprecated, logs a warning) restores the single shared `--token-file`
  with a self-asserted agent and no scope enforcement. `--operator-token-file` then separates the
  approve/deny token. The lease route, `/v1/rotate` and the audit log are refused in that mode
  unless you add `--legacy-allow-privileged-routes`.
- `--require-approval` holds every unseal until a token with the `operator` scope approves it
  (`--totp-secret-file` adds a TOTP code for `require_2fa` secrets; create one with
  `enroll-2fa`). An agent cannot approve its own request unless its token carries `operator`.
  In legacy mode it **requires** `--operator-token-file`. `--approval-timeout` is at most 24h.
- `--harness-key-file` wires the HMAC verifier for `/v1/capabilities/execute`; without it that
  endpoint fails closed. The key file is checked like a master key file: a 0644 key, or one in a
  group-writable directory, is refused (Windows: a file with a loose ACL).
- Also read from the environment: `RGT_VAULT_HOST`, `RGT_VAULT_PORT`, `RGT_VAULT_TOKEN_STORE`,
  (legacy only) `RGT_VAULT_TOKEN_FILE` and `RGT_VAULT_OPERATOR_TOKEN_FILE`, `RGT_VAULT_TOTP_SECRET_FILE`, `RGT_VAULT_HARNESS_KEY_FILE`,
  `CORS_ALLOWED_ORIGINS`, `RGT_VAULT_MAX_BODY_BYTES`.
- `rgt-vault-server` is a deprecated alias of this command.

## Secrets (against a server)

```bash
# The plaintext is read from stdin (or --value-file PATH); it is never an argv positional,
# because argv is visible to other local users.
echo "sk-..." | rgt-vault set OPENAI_API_KEY --namespace openai --purpose setup   # as the token's agent
rgt-vault list --namespace openai          # names and timestamps, never values
rgt-vault get OPENAI_API_KEY --namespace openai
rgt-vault fingerprint OPENAI_API_KEY --namespace openai
rgt-vault revoke OPENAI_API_KEY --namespace openai
rgt-vault rotate --target dek              # or master
rgt-vault simulate --namespace openai --purpose inference --action read   # --agent X needs operator
rgt-vault audit --limit 20
rgt-vault verify-audit                     # OK, or TAMPERED and exit 2
```

`get` over HTTP asks the server to lease the secret as the token's agent
(`POST /v1/secrets/{ns}/{name}/lease`); the token needs the `agent` and `lease` scopes. The
offline form opens the vault locally, operator-only, with the same policy and the same audit
rows, and needs no server:

```bash
rgt-vault --db ~/.secure-vault/vault.db --policy policy.yaml \
    get OPENAI_API_KEY --namespace openai --purpose inference --offline
```

## Audit

```bash
rgt-vault audit                                   # table on a terminal, JSON when piped
rgt-vault audit --no-noise --since 1h             # last hour without request rows and allowed HOOK_* rows
rgt-vault audit --action ACTION_EXECUTED --agent coder
rgt-vault audit --action 'LEASE_*' --action DESTINATION_REFUSED --secret GITHUB_TOKEN
rgt-vault audit --follow --no-noise               # keep printing new rows (Ctrl-C to stop)
rgt-vault audit --json | jq .                     # the server's JSON, unchanged
```

On a terminal `audit` prints an aligned table, oldest row first and the newest last:
`ID  TIME (UTC)  ACTION  AGENT  SECRET  DETAIL`. The detail is shortened to 100 characters
(`--wide` shows all of it), and control characters in it are shown as `?`. When stdout is not a
terminal, or with `--json`, the output is exactly what it was before: the server's
`{"entries": [...]}`, newest first, byte for byte. `--table` forces the table when piped.

| Flag | Meaning |
|---|---|
| `--limit N` | Rows to fetch, newest first (default 100, server maximum 1000). |
| `--action GLOB` | Action name or glob, case-insensitive; repeat for several (`'LEASE_*'`). |
| `--agent NAME` | One agent: the row's `agent_id`, or the `Agent: NAME` in the vault's lease rows (they leave `agent_id` empty). |
| `--secret NAME` | One secret, by name (rows do not store the namespace). |
| `--since WHEN` | A duration back from now (`90m`, `36h`, `7d`) or an RFC3339 time or date. |
| `--no-noise` | Hide `HTTP_API` and `HTTP_OPERATOR` rows, and `HOOK_*` rows whose hook decision is `allow`. A hook `deny` or `freeze` is recorded only as a `HOOK_<OP>` row, so it stays visible. |
| `--follow` | Poll every 2 seconds and print rows with a higher id; with `--json` one object per line. |

The filters run in the client over the newest `--limit` rows, so a filter finds rows only inside
that window; raise `--limit` to look further back. When the window was full (the server returned
`--limit` rows) a filtered read prints `note: searched only the newest N rows; …` on stderr (at the
1000-row maximum the note says older rows cannot be reached: the server has no paging), and
`--json` adds `"truncated": true, "scanned": N` (the shape the server uses for its own filtered
reads), so an empty answer is never mistaken for "no such event". With a filter, `--json` prints
`{"entries": [...]}` holding only the matching entries. `--since` leaves out a row whose timestamp
cannot be read and says so on stderr.

### What a `use` writes

One `use` of `http_get_with_auth` produces these rows, oldest first:

| Action | Agent column | Details |
|---|---|---|
| `LEASE_GRANTED` | empty (`Agent: coder` in the details) | the vault's own lease row |
| `ACTION_EXECUTED` | `coder` | `namespace=github agent=coder action=http_get_with_auth destination=api.github.com:443 status=2xx` |
| `LEASE_RETURNED` | empty | |

`ACTION_EXECUTED` (RGT-527) is written once for every HTTP action (`http_get_with_auth`,
`http_post_with_auth`, `openai_chat`) that was **sent**, on both `POST /v1/secrets/{ns}/{name}/use`
and the `secrets.use` capability. `secret_name` is the secret; `destination` is `host:port`
(443 when the URL has none, IPv6 literals in brackets); `status` is the response class
(`2xx`, `3xx`, `4xx`, `5xx`) or `error` when the request was attempted but no response was read
(a refused connection also writes `error`). The agent is in the `agent_id` column and, because that
column is not part of the audit hash, also as `agent=` in the hashed details; `audit` shows the
hashed value, so a forged `agent_id` is visible and a forged `agent=` breaks `verify-audit`. The row
never holds the URL path, the query, a header, a body or the secret. When the upstream reflected the
secret and the server replaced it in the response (RGT-542), the details end with ` redacted=true`. It is written after the
response status is known, so a `4xx`/`5xx` answer that makes the action fail has its row too.

Not written: a request refused before it was sent (a destination that is not on the secret's list
writes `DESTINATION_REFUSED` instead, see below; a bad URL or parameter, a blocked address, an
unusable secret), and `echo`, which sends nothing. A dial that the destination backstop refuses
writes `DESTINATION_REFUSED` only, because nothing was sent. `serve` follows no redirects, so there a 302 produces only an `ACTION_EXECUTED` row with `status=3xx`.
Where redirects are enabled (embedders of the library), a redirect the backstop refuses writes
`DESTINATION_REFUSED` and also an `ACTION_EXECUTED` row (class `3xx`) for the first request, which
did reach the allowed host with the credential. If the row cannot be written the action's result
is withheld and the caller gets HTTP 500 with the class `AuditFailureAfterSendError` and a text that
says the request **was** sent and must **not** be retried (a retry would send it again). The audit
record is the point of the row. The chain stays compatible with the Python line: the new action is
an ordinary additive row and no existing row or hash input changes.

The TUI audit stream (`a`) shows `ACTION_EXECUTED` as `host:port status action`. The TUI and the raw
`--json` output show the `agent_id` column as stored; only the table (and `--agent`) use the hashed
`agent=`. A forgery of the `agent_id` column alone still passes `verify-audit`, by design: that column
is outside the hash input, which cannot change while the Python line reads the same chain.

## Offline commands

```bash
rgt-vault verify-audit --offline --db ~/.secure-vault/vault.db   # read-only; no server, no master secret
rgt-vault status --offline --db ~/.secure-vault/vault.db         # vault id, epoch, secrets per namespace, chain
rgt-vault status                                                 # without --offline: is the server up?
```

An explicit `--db` implies `--offline` for `get`, `verify-audit` and `status`.

## Backup and restore

```bash
rgt-vault export --out backup.b64          # ciphertext + audit log + honeytokens, 0600
rgt-vault import --in backup.b64 --yes     # REPLACES the vault's contents; same vault_id only
```

The format is Python's export v1: either line can import the other's export. Secrets are bound to
the vault id and key, so an export restores only into the same vault.

## Honeytokens

A honeytoken is a decoy `(namespace, name)` path. Any agent that leases, uses, fingerprints, writes
(`set`) or revokes one is refused, and the attempt is written to the audit log as
`HONEYTOKEN_TRIGGERED`; register names an agent should never touch. The refusal looks like an
ordinary one (see below), so it does not tell the agent the name is a decoy. Which operations trip
the wire is in [security-model.md](../concepts/security-model.md#honeytokens-what-trips-the-wire).

```bash
rgt-vault honeytoken add AWS_ROOT_PRODUCTION --namespace aws   # register a decoy
rgt-vault honeytoken list                                     # print every decoy as namespace/name
rgt-vault honeytoken remove AWS_ROOT_PRODUCTION --namespace aws
```

These commands open the vault files directly, like `export`/`import`: only someone with the
database, the keychain and the master key can run them. They can run while `serve` is up (SQLite
WAL; writes wait up to 5 s for the lock), and a change takes effect on the next request. Each add
and remove writes `HONEYTOKEN_ADDED` / `HONEYTOKEN_REMOVED` to the audit log.

- `add` refuses a name that already holds a secret (any version or status): a decoy would make that
  secret unreadable. Registering the same decoy twice is harmless.
- A write under a decoy's name is refused as a hit and stores nothing (RGT-548; before, the secret
  was stored and then unreadable). `import` is an operator action and replaces the decoy list with
  the payload's.
- No route returns a decoy's name to an agent. The audit log does carry it (the
  `HONEYTOKEN_*` rows), and that is readable only with the `audit` or `operator` scope.
- A hit never says "honeytoken" (RGT-555; the Python line answered
  `403 PermissionError: Honeytoken access detected: NS/NAME`, which named the decoy). The vault trips
  the wire (audit row and alert), then answers exactly what the route would answer if the decoy did
  not exist, with the same status, error class, message and headers (only the incident id differs):
  - the agent's policy **denies** the namespace: the route's own denial (`403 PolicyDeniedError`,
    `Agent 'a' denied read access to 'N' (NS/purpose)` on `lease`/`use`, `Unauthorized to revoke
    secret.` on `revoke`; the `404` every refused name gets on the fingerprint route);
  - the policy **allows** it: what a missing name gets: `404 SecretNotFoundError` on `lease`, `use`,
    fingerprint and the `secrets.use` capability, and the same `200` no-op on `revoke` (nothing is
    revoked). A 403 here would single the decoy out, because a policy decision never depends on the
    name of the secret;
  - **`set` is the one route that cannot hide a decoy** (it would have to store it): it stays
    `403 PolicyDeniedError` with the text of a denied write, so an agent the policy allows to write
    can tell a decoy by that 403. It stores nothing.
  The audit log and the offline CLI (`get --offline`, which has no remote caller to protect) keep the
  explicit `Honeytoken access detected` text. Under approval (`--require-approval`, or
  `--require-approval-for set|revoke`) a decoy is parked for the operator like any other name (an
  instant answer would single it out), but the wire trips first, and `requests list` and the TUI flag
  the entry `DECOY` (or `DECOY?` when the lookup failed) for the operator; after approval a decoy `set` is refused and a decoy `revoke` is
  a no-op. Besides the audit row, a touch raises a `HONEYTOKEN_TRIGGERED` security event (serve log and
  `--security-webhook`), at most one per agent and decoy per 10 seconds.

## Two-factor approval

```bash
rgt-vault enroll-2fa --out ~/.config/rgt-vault/totp.secret --account alice
rgt-vault serve --policy policy.yaml --require-approval \
    --totp-secret-file ~/.config/rgt-vault/totp.secret     # approve with an operator-scoped token
```

The secret file is created 0600 and never overwritten without `--force`; a forced replacement is
written to the audit log first (`TOTP_SECRET_REPLACED`). The provisioning URI and secret are shown
once, on the terminal; when stdout is redirected they are not printed unless you pass
`--show-secret`, so they do not end up in logs.

## `use` and `actions`: run an action with a secret

```bash
rgt-vault actions                          # name, description and the parameters each action accepts
rgt-vault use GITHUB_TOKEN --namespace ci --action http_get_with_auth \
    --purpose ci-build --param url=https://api.github.com/user
echo '{"model":"gpt-4o-mini","messages":[{"role":"user","content":"hi"}]}' | \
    rgt-vault use OPENAI_API_KEY --namespace openai --action openai_chat --purpose inference --params-json -
```

`use` is the product's main action: the server unseals the secret, runs the named action
(`POST /v1/secrets/{ns}/{name}/use`) and prints only the action's result as JSON. The secret value never
reaches the CLI. The built-in actions are `http_get_with_auth`, `http_post_with_auth`, `openai_chat` and
`echo` (a safe end-to-end check: it returns the secret's length, never the value).

- `--param key=value` is repeatable and always a string. `--params-json FILE` (or `-` for stdin) takes a
  JSON object for values that are not strings (a `messages` list, a `body` object). The two combine; a key
  given twice is an error.
- `--action` and `--purpose` are required (the server refuses an empty purpose, and the policy decides on it).
- The token needs the `agent` scope. A policy denial prints the server's reason and incident id (see
  "Errors" below).
- On a server started with `--require-approval`, `use` waits until an operator decides (see below), up to
  `--timeout` (env `RGT_VAULT_TIMEOUT`; default 2m10s, the server's default approval timeout plus a margin;
  set it higher if you start `serve` with a longer `--approval-timeout`). `get`, `set`, `revoke` and `rotate`
  take the same flag; every other command keeps a 30 s limit. On a terminal, a call that takes more than 3 s
  prints a `still waiting` line.

## `requests`: the approval queue

```bash
rgt-vault requests list                    # id, agent, namespace/secret, action, purpose, 2fa, created[, action -> host:port]
rgt-vault requests approve REQUEST_ID      # asks for the TOTP code when the secret needs one
rgt-vault requests deny REQUEST_ID --reason "not during the freeze"
rgt-vault requests approve --latest        # terminal only: shows the one pending request, asks y/N; refuses unless exactly one is pending
```

These commands need an operator token (`--token`, `$RGT_VAULT_TOKEN`, `$RGT_VAULT_TOKEN_FILE`, or the
`operator.token` that `init` wrote), like `audit`. They send no operator name: the server takes the approver
from the token.

**What the operator sees (RGT-543).** For a request made through an HTTP action (`http_get_with_auth`,
`http_post_with_auth`, `openai_chat`; by `use` or `secrets.use`) the prompt, the list and the TUI show the action
and the destination the server validated from the URL the agent asked for: host and port only, never the path,
query or body. `requests approve --latest` prints, for example:

```text
Request 6f0c...
  agent:        coder
  secret:       github/GITHUB_TOKEN
  action:       read
  runs:         http_get_with_auth
  destination:  api.github.com:443 (host and port only; the path and query are not shown)
  purpose:      list repos
  2FA:          no
  waiting:      2s
Approve this request? [y/N]
```

`destination: <invalid>` means the URL cannot be used (plain `http://` to a non-loopback host, credentials in the URL, the vault's own address, a host the address
rules refuse): the action will be refused whatever you answer. `destination: <unknown>` is an action that does not say where it sends the secret (none of the built-ins):
treat it with suspicion. An action that sends nothing (`echo`) shows
`runs:` only, and a plain `lease`, a `set`, a `rotate` and a `revoke` show the action only. In `requests list` the
destination is an extra tab-separated column (`http_get_with_auth -> api.github.com:443`) before any `DECOY` marker;
`GET /v1/requests` carries `use_action` and `destination`. The agent sees none of it, and a decoy secret and a missing
name give the same entry apart from the operator-only decoy flag.

For a secret stored with `--require-2fa`, `requests approve` asks for the code on the terminal **without
echo**. When stdin is not a terminal and no code was given, it refuses. For scripts, `--totp-code CODE` is
accepted, but the code is then visible to other local users in the process list and in shell history; use it
only where that is acceptable. A code is single use, and a wrong one prints the server's message.

To store a secret that needs a second factor, and a note:

```bash
echo "sk-..." | rgt-vault set SIGNING_KEY --namespace prod --purpose setup --require-2fa --note "prod signing key"
```

## Errors

Every command that talks to the server prints the server's reason, error class, HTTP status and incident id:

```
Error: use failed: Agent 'rogue' denied read access to 'GITHUB_TOKEN' (github/ci-build) (HTTP 403 PolicyDeniedError, incident 77cb31cd4a6983ea)
```

The incident id finds the matching line in the server log. When the answer is not the server's standard error
body (a proxy's page, for example) only the status is shown (`use failed: HTTP 502`). Text from the server is
shown with control characters replaced by `?`, so it cannot change what the terminal displays. Exit codes are
unchanged: 1 for an error, 2 for a broken audit chain. `get` with a token that lacks the `lease` scope says
so and points to a token with `--scope agent,lease` or to `--offline`. A 429 answer adds the server's
`Retry-After` to the line (`..., retry after 30`). The action result printed by `use` is upstream data, so
control characters and bidirectional overrides in it are shown as `\uXXXX` escapes (the output stays valid JSON).

## Coming from the Python line

```bash
rgt-vault migrate check --db ~/.secure-vault/vault.db
```

Opens the database read-only and reports the vault id, key epoch, schema migrations, `keychain.json`,
the secrets' `dek_version` and the audit chain. A vault with `dek_version=0` (legacy Fernet) rows is
refused: open it once with the last Python release, which upgrades them, then check again. The files
are shared as they are; nothing is exported or converted.

## Master-secret providers for `--provider platform`

```bash
rgt-vault provider seal tpm   --generate --out-dir /var/lib/rgt-vault/sealed        # Linux, needs tpm2-tools
rgt-vault provider seal dpapi --generate --out C:\ProgramData\vault\sealed.bin      # Windows
rgt-vault provider seal macos --generate                                            # macOS Keychain
```

Choose one secret source: `--generate` (a new vault), `--master-file` (move an existing vault's
secret) or `--from-keyring` (re-home the keyring secret). The secret is never printed, and an
existing sealed blob is not replaced without `--force`/`--update`. At run time the platform
provider reads `VAULT_DPAPI_BLOB`, `VAULT_KEYCHAIN_SERVICE` / `VAULT_KEYCHAIN_ACCOUNT` and
`VAULT_TPM_PRIV` / `VAULT_TPM_PUB`, as in Python. TPM sealing and DPAPI need the real hardware or OS
and are not exercised by the automated tests.

## Providers

`--provider` / `RGT_VAULT_PROVIDER` chooses where the vault's master key lives: `keyring` (the default),
`file` or `platform`. On a headless server, a container or any host without a desktop keyring, use `file`:

```bash
rgt-vault init --provider file                     # key at ~/.config/rgt-vault/keys/<vault-id>.key (0600)
rgt-vault serve --provider file --policy policy.yaml
rgt-vault --provider file --master-key-file /srv/keys/master.key init   # or RGT_VAULT_MASTER_KEY_FILE
```

Under systemd the `file` provider reads `$CREDENTIALS_DIRECTORY/rgt-vault-master`
(`LoadCredentialEncrypted=`), so the key can be sealed at rest with `systemd-creds` (TPM2 or host key).
To move an existing keyring vault to a key file, or to provision a key before `init`:

```bash
rgt-vault provider seal file --from-keyring --out ~/keys/master.key   # or --generate / --master-file F
rgt-vault provider seal file --generate --out - | systemd-creds encrypt --name=rgt-vault-master - OUT
```

With the default `keyring` provider, each vault created by v0.4.0 or later has its own keyring entry
(`rgt_vault`/`master_key:<vault-id>`), so several vaults of one OS user no longer share a master secret.
Vaults created by the Python line or by an older Go release keep using the shared entry
`rgt_vault`/`master_key` and print a warning when opened. Run `rgt-vault --db PATH provider keyring migrate`
to give such a vault its own entry. After an interrupted master rotation,
`rgt-vault --db PATH provider keyring restore-previous` goes back to the previous secret. See
[providers.md](providers.md#the-keyring-provider-one-entry-per-vault).

The key file is refused when other users could read or replace it (mode, owner, hard links, a writable
directory on its path; on Windows any ACE beyond you, SYSTEM and Administrators). When the keyring is
unreachable, `init` stops before creating anything and lists these options. A plain key file is weaker than
the TPM or DPAPI at rest. Read [providers.md](providers.md) for the checks, the systemd recipe and the threat
model.

## Destinations: where `use` may send a secret (RGT-523)

The server sends a secret with `http_get_with_auth`, `http_post_with_auth` or `openai_chat` only to the hosts
listed for it under `destinations:` in the policy file. The `use` examples above need, for instance:

```yaml
destinations:
  ci/GITHUB_TOKEN: [api.github.com]
  openai/*: [api.openai.com]
```

Without an entry, `use` fails with `HTTP 403 DestinationRefusedError` (`no destination is allowed for secret
ci/GITHUB_TOKEN: add it under "destinations:" in the policy file`). `echo` needs no entry.
`serve --destinations=warn` (env `RGT_VAULT_DESTINATIONS`) sends requests for secrets without an entry while
logging and auditing them. It is temporary, and a secret that has an entry is always enforced. Details:
[Destinations](policies.md#destinations-where-a-secret-may-be-sent-go-server-v040).

## Capability tokens (RGT-519)

`POST /v1/capabilities/execute` needs a capability token minted by the harness (the issuer). Two formats:

| Format | Server flag | Issuer holds | Server holds |
|---|---|---|---|
| v3, Ed25519 (recommended) | `--harness-pubkey-file PUB` (repeatable; env `RGT_VAULT_HARNESS_PUBKEY_FILE`, a path list) | the private key | public keys only: it **cannot mint** |
| v2, HMAC-SHA256 | `--harness-key-file KEY` (env `RGT_VAULT_HARNESS_KEY_FILE`) | the shared key | the same shared key: anyone who can read it can mint |

Every token is single use: the server remembers its id until the token expires, at most 1024 live ids per agent (4096 in all). The quota is therefore calls per token lifetime: with 60 s tokens an agent can make about 17 calls a second, with 1 h tokens about 0.3 a second. A busier agent gets `replay quota exceeded` (not a replay: the token is not used up and may be retried once entries expire); raise the quota with `--capability-replay-agent-quota N` (env `RGT_VAULT_CAPABILITY_REPLAY_AGENT_QUOTA`, 1 to 4096) or mint shorter-lived tokens. A `CAPABILITY_REPLAY_PRESSURE` security event reports a quota hit.

```bash
rgt-vault captoken keygen --out-private ~/.config/rgt-harness/harness.key --out-public harness.pub
rgt-vault serve --policy policy.yaml --harness-pubkey-file harness.pub
# The caller's own bearer token (the agent "bot"), written 0600 and read back:
rgt-vault token mint --agent bot --out bot.token
BOT_TOKEN=$(cat bot.token)
# The capability token the harness mints for that agent:
TOKEN=$(rgt-vault captoken mint --key ~/.config/rgt-harness/harness.key --agent bot --capability secrets.echo)
curl -s -H "Authorization: Bearer $BOT_TOKEN" -H 'Content-Type: application/json' \
  -d "{\"capability\":\"secrets.echo\",\"capability_token\":\"$TOKEN\",\"payload\":{\"message\":\"hi\"}}" \
  http://127.0.0.1:8765/v1/capabilities/execute
```

- `captoken keygen` writes the private key as PKCS #8 PEM with mode 0600 (Windows: owner and SYSTEM only)
  in a directory nobody else can write to, and the public key as PKIX PEM (0644). It never overwrites a file.
  If it fails writing the public key it removes the private key it just made. If it was killed between the two
  writes only the private key exists: run it again with `--resume` to write the public key from it.
- `captoken mint --key FILE` mints a v3 token; `--hmac-key-file FILE` mints a v2 token with the key given to
  `serve --harness-key-file` (they are mutually exclusive). Other flags: `--agent`, `--capability`,
  `--capability-version` (default 1), `--ttl` (default 5m, whole seconds, at most 24h), and `--params-json FILE`
  (`-` = stdin), a JSON object of context bindings the request's `payload` must match (duplicate keys refused).
- The token goes to stdout and nowhere else. A summary with the token id (a hash prefix, safe to log) goes to
  stderr.
- A key file that other users could read is refused. The private key (`mint --key`), the v2 HMAC key
  (`mint --hmac-key-file` **and** `serve --harness-key-file`) are read like a master key file: owned by you or
  root, 0600 or stricter, one hard link, in a directory chain only you or root can write to; on Windows every
  allow entry of the file's ACL must name only you, SYSTEM or Administrators (`icacls FILE /inheritance:r /grant:r "%USERNAME%:F"
  /grant:r SYSTEM:F` fixes it). A public key file (`--harness-pubkey-file`) may be world-readable but not
  writable by group or others, and no folder it is reached through (the folder of the file, and the folder of
  every symlink on the way, ancestors included) may be one anyone else can write to. A root-owned sticky
  folder, such as the root of a Kubernetes/Docker secret mount, is accepted for a link or file owned by root
  or you. On Windows only "a real directory, not a reparse point" is checked for it.
- In a container a mounted HMAC or private key is often group-readable and therefore refused: run as root with
  `defaultMode: 0400`, or copy it into a 0700 `emptyDir` with an init container (details:
  [providers.md](providers.md#containers-kubernetesdocker-secrets)). A systemd `LoadCredential=` key is
  accepted as it is.
- `init --harness-key-file` and `captoken keygen --out-public` check the target folder first and create nothing
  if `serve` or `mint` would refuse the key there (for example a group-writable folder under `umask 002`).
- An empty `--harness-pubkey-file ""` or an empty entry in `RGT_VAULT_HARNESS_PUBKEY_FILE` (a stray `:`, `;;`)
  is refused at start-up, not skipped; the variable is checked even when `--harness-pubkey-file` flags are
  given and take precedence over it.
- Tokens are single-use: the server remembers each token id until it expires, so mint one per call. A restart
  forgets the ids, which is one more reason to keep `--ttl` short.
- With both `--harness-key-file` and `--harness-pubkey-file`, each token goes to exactly one verifier by its
  `"v"` field: 2 to HMAC, 3 to Ed25519, anything else is refused. A v3 token is never checked with the HMAC key
  and the reverse. Details: [Capability tokens](capabilities.md).
- Several `--harness-pubkey-file` flags trust several issuers, or the old and the new key during a rotation.

## Logging (RGT-512)

```bash
rgt-vault serve --log-level warn                                   # env RGT_VAULT_LOG_LEVEL: debug, info (default), warn, error
rgt-vault serve --log-file /var/log/rgt-vault/rgt-vault.log        # env RGT_VAULT_LOG_FILE: also write JSON lines to a 0600 file
kill -HUP "$(pidof rgt-vault)"                                     # reopen the log file after rotation (also reloads TLS)
```

The log goes to stderr as readable `key=value` lines; `--log-file` adds a JSON copy. Every line passes the
credential scrubber and control characters are encoded. Rotation, the systemd directory and the tamper-evidence
caveat are in [Logging (operations)](logging.md).

## Kill switch: freeze the vault (RGT-540)

```bash
sudo install -d -o root -g root -m 0755 /etc/rgt-vault/freeze   # once: a persistent, root-owned directory
rgt-vault serve --freeze-file /etc/rgt-vault/freeze/frozen      # env RGT_VAULT_FREEZE_FILE
sudo touch /etc/rgt-vault/freeze/frozen                # freeze: every vault operation and agent call -> 503 VaultFrozen
sudo rm /etc/rgt-vault/freeze/frozen                   # unfreeze
kill -USR1 "$(pidof rgt-vault)"                        # freeze by signal (Unix)
kill -USR2 "$(pidof rgt-vault)"                        # lift the signal freeze; never lifts the file's freeze
rgt-vault status                                       # with an operator token: "Frozen: true|false"
```

- The freeze applies on the next request. Requests waiting for approval are denied when it starts. Each
  transition is audited (`VAULT_FROZEN`, `VAULT_UNFROZEN`, `VAULT_UNFREEZE_REFUSED`) and sent as a security event.
- While frozen the operator can still read and verify the audit log and deny requests.
- The signal freeze is in memory: a restart lifts it. The file is the durable freeze (`serve` starts frozen when
  it exists), but only if its directory is: never use a systemd `RuntimeDirectory=` such as `/run/rgt-vault`, which
  systemd deletes on every restart (and `/run` empties on reboot).
- The directory must exist. Symlinks in it are resolved once at start-up and the resolved path is watched (and
  logged). On Unix the directory (and any symlink's directory) must not be writable by other users, or `serve`
  refuses to start (`--allow-writable-freeze-dir` overrides with a warning). On Windows the directory and every
  ancestor must be owned by you, SYSTEM, Administrators or TrustedInstaller and must not be a reparse point, and
  the directory's ACL must not let any other account add files, delete files, delete or rename it, or change its
  ACL (an account that only reads, such as `Users:(RX)`, is fine). An inherit-only entry that the freeze file made later
  would inherit (for example `Users:(OI)(IO)(M)`) and a drive root are refused, and so is an existing freeze file whose own ACL
  lets another account delete it.
- The offline commands (`get --offline`, `export`, `import`, `honeytoken`) ignore the freeze: they need the master
  secret and no server. In a gateway cutover the Python backend is not frozen.
- `GET /healthz` shows the freeze file's path to every audit-scope token.
- In `rgt-vault tui`, `P` then `y` creates the server's freeze file (the TUI must run on the server's host);
  "clear screen & quit" moved to `X`.
- `--hook off|log` (env `RGT_VAULT_HOOK`, default `off`) picks the vault hook: `log` allows everything and keeps an
  in-memory record of each consultation; the `HOOK_*` audit rows then name `log`.
- Details and precedence: [Security model](../concepts/security-model.md#kill-switch-freeze).
