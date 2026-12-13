# RGT Vault

A local vault that lets an AI agent **use** a secret without ever **receiving** it.

The agent asks the vault to run an action (for example, call an HTTP API) with a stored secret. A policy
decides whether that is allowed, a human can be asked to approve it, and the vault makes the call from its
own side. The agent gets the result, not the credential. Everything is one Go binary, `rgt-vault`, with an
encrypted SQLite store, an HTTP server on loopback, a CLI, an MCP bridge and a terminal UI.

> **Status: security preview.** Good for evaluation, prototyping and security research. Not yet recommended
> for production secret storage or high-assurance environments. The first Go release (v0.4.0, a
> pre-release) is not published yet: build from source (below).
>
> **Python end-of-life.** The Python implementation is end-of-life as of 2026-11-26. It is frozen, receives
> no changes, and will be removed after Go parity is verified. Start with the Go binary; the Python pages
> that remain are labelled end-of-life.

## Contents

- [Quick start](#quick-start)
- [What an agent can do today](#what-an-agent-can-do-today)
- [What is and is not guaranteed](#what-is-and-is-not-guaranteed)
- [Demo kit](#demo-kit)
- [Platform support](#platform-support)
- [Documentation](#documentation)

## Quick start

You need Go 1.26+ (the version in [`go/go.mod`](go/go.mod)), a bash shell (the one CI tests), and port 8765
free on `127.0.0.1`. Build the binary:

```bash
git clone https://github.com/WilliamHudspeth/rgt-vault.git
cd rgt-vault/go && go build -o rgt-vault ./cmd/rgt-vault && cd ..
export PATH="$PWD/go:$PATH"
rgt-vault version
```

Paste the blocks below, in order, into **one** shell session. They create a vault (the master key in a
`0600` file, so this works with no desktop keyring), write a policy, start the server, mint a token for an
agent called `coder`, store a secret, and let the agent use it:

```bash quickstart
export RGT_VAULT_PROVIDER=file
mkdir -p ~/rgt-quickstart && cd ~/rgt-quickstart
rgt-vault init
```

With no policy every request is denied. This one lets any agent use secrets in the `demo` namespace, and
says where the secret `demo/GITHUB_TOKEN` may be sent: only to `api.github.com`.

```bash quickstart
cat > policy.yaml <<'YAML'
rules:
  - effect: allow
    agent: "*"
    namespace: demo
    purpose: "*"
    action: "*"
destinations:
  demo/GITHUB_TOKEN: [api.github.com]
YAML
```

```bash quickstart
start_server() {
  if rgt-vault status >/dev/null 2>&1; then
    echo "something already answers on 127.0.0.1:8765: stop it, or see Troubleshooting" >&2
    return 1
  fi
  rgt-vault serve --policy policy.yaml "$@" > serve.log 2>&1 &
  SERVER_PID=$!
  for _ in $(seq 50); do
    kill -0 "$SERVER_PID" 2>/dev/null || { cat serve.log; echo "serve exited: see above" >&2; return 1; }
    grep -q "Starting HTTP server" serve.log && return 0
    sleep 0.2
  done
  echo "serve did not start within 10 s: see serve.log" >&2
  return 1
}
start_server
rgt-vault status
```

```text expect
Server OK: http://127.0.0.1:8765
Frozen: false
```

Every token belongs to one agent and carries scopes. The `agent` function runs one command as `coder`; plain
`rgt-vault` stays the operator.

```bash quickstart
rgt-vault token mint --agent coder --out "$HOME/coder.token"
agent() { RGT_VAULT_TOKEN_FILE="$HOME/coder.token" rgt-vault "$@"; }
```

```bash quickstart
printf '%s' 'ghp_EXAMPLE_not_a_real_token' | agent set GITHUB_TOKEN --namespace demo
agent list --namespace demo
agent actions
agent use GITHUB_TOKEN --namespace demo --action echo --purpose quickstart --param message=hello
```

```text expect
Secret stored.
GITHUB_TOKEN	2026-11-30T12:08:07.176522+00:00
echo	Diagnostic. Returns a fixed object confirming the lease worked; the secret is NEVER included in the response.	params: message
http_get_with_auth	GET a URL with the leased secret as a Bearer token.	params: url, headers
http_post_with_auth	POST to a URL with the leased secret as a Bearer token.	params: url, body, headers
openai_chat	POST to an OpenAI-compatible /v1/chat/completions endpoint. The leased secret is sent as a Bearer token. Returns the upstream response (status, headers, body_text).	params: model, messages, base_url, max_tokens, temperature
{
  "leaked_secret": false,
  "message": "hello",
  "ok": true,
  "secret_len": 28
}
```

The server unsealed the secret, ran the action and returned only the result.
Now ask the vault to send the secret somewhere it is not allowed to go. Both requests are refused before
any connection is made: a host that is not on the secret's list, and a secret that has no list at all.

```bash quickstart
agent use GITHUB_TOKEN --namespace demo --action http_get_with_auth --purpose quickstart \
  --param url=https://example.org/ || true
printf '%s' 'another-demo-value' | agent set OTHER_KEY --namespace demo
agent use OTHER_KEY --namespace demo --action http_get_with_auth --purpose quickstart \
  --param url=https://api.github.com/zen || true
```

```text expect
Error: use failed: destination example.org:443 is not allowed for secret demo/GITHUB_TOKEN (HOST_NOT_LISTED) (HTTP 403 DestinationRefusedError, incident a13447b7aa8a9a07)
Secret stored.
Error: use failed: no destination is allowed for secret demo/OTHER_KEY: add it under "destinations:" in the policy file (HTTP 403 DestinationRefusedError, incident 3de7e598d01f7e2c)
```

Both refusals are in the hash-chained audit log, which the server can verify:

```bash quickstart
rgt-vault verify-audit
```

```text expect
OK
```

```bash quickstart
kill "$SERVER_PID"; wait "$SERVER_PID" 2>/dev/null || true
```

Agent commands (`set`, `list`, `use`, `get`, ...) need a token (`RGT_VAULT_TOKEN_FILE`, `--token`, or
`--as-operator`); nothing picks one up silently. The commands above are the first steps of the full
[quickstart](docs/getting-started/quickstart.md), which continues with a real HTTP call, reading a value
back (`get` needs the `lease` scope), approvals with a TOTP second factor, the audit log, backup,
honeytokens and the MCP bridge, and has a Troubleshooting section. CI runs the quickstart blocks of this
page and of that page literally on every pull request ([`scripts/quickstart-check.sh`](scripts/quickstart-check.sh)),
and requires the blocks above to be a verbatim part of the full quickstart.

## What an agent can do today

An agent holds a **vault token** (never the secret) and asks the server to act. With the default `agent`
scope it can:

| Call | What happens |
|---|---|
| `rgt-vault actions` | Lists the registered actions. |
| `rgt-vault use SECRET --namespace NS --action echo --purpose WHY` | Diagnostic: confirms the lease worked; never returns the secret. (`use` always needs `--purpose`, which is audited.) |
| `use ... --action http_get_with_auth --purpose WHY --param url=...` | The vault `GET`s the URL with the secret as a Bearer token and returns status, headers and body. |
| `use ... --action http_post_with_auth --purpose WHY --param url=... --param body=...` | The same with `POST` (`url`, `body`, `headers`). |
| `use ... --action openai_chat --purpose WHY --params-json FILE` | `POST`s to an OpenAI-compatible `/v1/chat/completions` endpoint with the secret as the Bearer token. `messages` is not a string, so it goes in a JSON file (`--param` values are always strings). |
| `set` (overwrites an existing secret), `revoke` (soft-delete), `list`, `fingerprint`, `simulate` | Any secret in a namespace the policy allows. Writes and deletes need no approval unless the server runs with `--require-approval-for` (below). |
| `lease` scope (separate, opt-in) | `rgt-vault get` and the MCP tool `lease_secret` **return the plaintext**. Give it to a human or a trusted tool, not to an agent you want to keep away from the secret. |

That is four built-in actions: three HTTP actions and the diagnostic `echo`. The HTTP actions require an
`https` URL whose host is on the secret's `destinations:` list. There are no other actions yet.

An agent can also reach the vault through `rgt-vault mcp`, a stdio MCP server that talks to the running
vault with the agent's token. It exposes `list_secrets`, `execute_secret`, `lease_secret`, `revoke_secret`,
`execute_capability` and `list_capabilities` (see the [MCP guide](docs/guides/mcp.md)). Only
`execute_secret` and `execute_capability` keep the secret inside the vault; `lease_secret` returns it and is
refused unless the token has the `lease` scope.

The operator side: `rgt-vault requests list|approve|deny` (with an optional TOTP code per secret),
`rgt-vault audit` and `verify-audit`, `token mint|list|revoke|rotate`, `rotate`, `export` / `import`,
`honeytoken`, `simulate`, `crypto-audit` and `rgt-vault tui`. Every command and flag is in the
[CLI reference](docs/guides/cli.md).

## What is and is not guaranteed

The honest version, in full, is [Trust boundary](docs/concepts/trust-boundary.md) and the
[threat model](docs/security/threat-model.md). In short:

**What the vault enforces**

- **The agent never receives the secret through `use`.** The server unseals it in the vault's own buffer,
  which it wipes (copies made for the HTTP header are not wiped), runs the action and returns only the result. A token without the `lease` scope cannot read plaintext over HTTP
  or MCP.
- **Where a secret may be sent is default-closed.** `destinations:` in the policy file binds each secret to
  the hosts it may go to. A host that is not listed, and a secret with no entry at all, are refused (HTTP
  403 `DestinationRefusedError`) before any DNS lookup or connection, and the dial is re-checked. The server
  does not follow redirects. This holds only for a per-agent token without the `lease` or `operator` scope,
  with `--legacy-shared-token` off and `--destinations=enforce` (the default); `serve --destinations=warn` is
  a temporary migration mode that sends secrets with no entry anywhere. Details:
  [policies](docs/guides/policies.md).
- **Policy is default-deny** (agent, namespace, purpose, action); an explicit `deny` wins. The policy is
  read at start-up. The server's `ttl` rule key is ignored.
- **Approval can be required**, per server (`serve --require-approval`, which gates unseals only; add
  `--require-approval-for set,revoke,rotate` to gate writes and deletes) and with a TOTP second factor per
  secret (`set --require-2fa`). The approver must be a different token than the requester. If nobody
  answers, the request is denied when the timeout ends.
- **A kill switch.** `serve --freeze-file PATH` (or `SIGUSR1`) makes every vault operation and agent call
  answer `503 VaultFrozen` on the next request, and pending approvals are denied; the operator can still read
  and verify the audit log. There is no HTTP or MCP endpoint that unfreezes, so an agent cannot lift it through
  the vault. The freeze is lifted only when neither the signal state nor the freeze file asserts it:
  `SIGUSR2` clears the signal state, deleting the file clears the file. Run agents as a different OS user so
  they cannot delete the file. Signals are Unix-only and a restart clears the signal state; use the file for
  a durable freeze.
  [How it works](docs/concepts/security-model.md#kill-switch-freeze).
- **Honeytokens and honey capabilities.** Decoy names nobody legitimate asks for; touching one is refused and
  raises a critical audit row and security event.

**What it does not guarantee**

- **The audit log is tamper-evident, not tamper-proof.** Each row's SHA-256 hash includes the previous row's,
  and `verify-audit` reports `TAMPERED` (exit 2) when a row was edited, inserted or removed from the middle
  by someone who did not also rewrite the chain. The hashes are not keyed or signed and the chain head is
  not recorded anywhere outside the database (external anchoring is only planned, see
  [ADR-0003](docs/adr/ADR-0003-audit-chain-design.md)). So anyone who can write the vault's database or
  its files (the vault's own account, root) can rewrite history with a new, valid chain or cut off the
  newest rows, and `verify-audit` will still say `OK`. Treat a clean verify as "no one without that access
  edited it", and copy the head (the last row's `entry_hash`) somewhere that account cannot write if you
  need more.
- **Same user, same machine is the soft posture.** If the agent can run a shell as the OS user that owns the
  vault, it can read `vault.db` and the master key and bypass the API entirely. The API boundary protects
  against a prompt-injected or well-behaved agent; against arbitrary local code you need OS isolation (the
  vault under another account, a container, or a TPM-sealed key). The repo ships hardened systemd units and
  `deploy/setup-daemon.sh` for Linux.
- **It limits where the vault sends the credential, not what the receiving service does with it.** A token
  sent to a listed host can do whatever its scopes allow there, and a listed host that reflects headers can
  hand the secret back in the response. An allowed agent, purpose and host is allowed: the vault does not
  judge intent.
- **The approval prompt shows who, which secret, why, and for an HTTP action the action and the host:port
  the secret would be sent to** (never the path or query; the server works it out from the validated URL).
  A human can still approve a destination that looks fine and is wrong, so the destination list, not the
  human, is what stops a bad URL.
- **Rollback of a matched pair is not detected.** A mismatched pair fails closed in both directions (a stale
  `keychain.json` with a current database, or the reverse). But restoring a matched old `vault.db` **and**
  `keychain.json` (a backup) is not noticed: their key epochs agree.
- **The `file` master-key provider is weaker than the TPM or the OS keyring at rest**: anyone who can read the
  key file and the vault can open it. Use it for CI, containers and demos, or deliver it as an encrypted
  systemd credential.
- **Out of scope:** root or Administrator on the host, kernel or hypervisor compromise, physical access,
  memory scraping by a privileged attacker, and a malicious operator.
- **No third-party security audit** is recorded in this repository. Read the threat model before you rely on
  it.

## Demo kit

[`examples/demo/`](examples/demo/README.md) stages a throw-away vault, a mock upstream API on loopback, a
policy and three identities, and tells one story: an AI coding agent gets the result of an API call after a
human says yes, and never holds the token. A second agent that goes looking for more is caught and cut off,
a host that is not on the allow-list gets nothing, and the audit log shows all of it, including a detected
edit. There is a five-minute and a fifteen-minute script, an optional run with Claude Code as the agent (with
only the vault's tools), and a `run-all.sh` that checks every step and runs in CI on Linux.

```bash
cd examples/demo && ./run-all.sh      # about 5 to 15 s; needs bash, Go, and sqlite3 or python3
./stage.sh && ./live.sh               # the same story, presented, with a person approving
```

The demo is the **soft posture**: agent, operator and vault run as the same OS user. It shows what the
protocol guarantees to an agent that only has the vault's tools, not a hardened deployment. Its README says
what not to claim.

## Platform support

The Go binary builds for Linux, macOS and Windows on amd64 and arm64
([`go/.goreleaser.yaml`](go/.goreleaser.yaml)). Release signing is not set up yet (the `signs:` block of that
file is commented out), so Windows SmartScreen or Smart App Control may block a downloaded binary: unblock the
file or build from source. Where the master key can live,
and what has actually been run (copied from the [providers guide](docs/guides/providers.md#platform-support),
which has the dates, hosts and caveats):

| Platform | `keyring` (OS keyring) | `file` (key file, `0600`) | `platform` (hardware or OS sealing) |
|---|---|---|---|
| **Linux desktop** | CI only (real gnome-keyring on ubuntu-24.04) | CI only | not applicable |
| **Linux server** (systemd) | does not work: no Secret Service | **verified** only as a systemd encrypted credential (host key, and sealed to a TPM 2.0 on one host); a plain `0600` key file is CI only | **TPM 2.0 verified** on one host (`deploy/verify-linux-service.sh`) |
| **Windows desktop** | reported working (Credential Manager); CI only | CI only | **DPAPI verified** on a Windows 11 VM |
| **Windows service** (SYSTEM task) | does not work: no logon session | CI only | **DPAPI verified**, survives a reboot ([guide](docs/guides/windows-service.md)) |
| **macOS** | **unverified** (live Keychain tests hang on hosted runners, RGT-507) | CI only | **unverified** (`provider seal macos` has never run on a Mac) |

"Verified" means someone ran the product by hand on that platform; "CI only" means the automated tests pass
on that OS's GitHub runner; "unverified" means neither. The quickstart and the demo kit are run in CI on Linux
only. If `init` says there is no OS keyring, set `RGT_VAULT_PROVIDER=file` as in the quick start. The file provider
refuses a key directory (or home directory) that other users can write to; `init` prints the `chmod 700 ...`
to run (for your home directory: `chmod go-w "$HOME"`), then run it again.

## Documentation

| Section | Description |
|---|---|
| [Installation](docs/getting-started/installation.md) | Build from source; release downloads once v0.4.0 is published |
| [Quickstart](docs/getting-started/quickstart.md) | From `init` to approvals, audit, backup, honeytokens and MCP; run in CI |
| [Demo kit](examples/demo/README.md) | A five- and fifteen-minute demo you can run |
| [Concepts](docs/concepts/trust-boundary.md) | [Trust boundary](docs/concepts/trust-boundary.md), [security model](docs/concepts/security-model.md), [capabilities](docs/concepts/capabilities.md) |
| [Threat model](docs/security/threat-model.md) | What is and is not protected |
| [Guides](docs/guides/cli.md) | [CLI](docs/guides/cli.md), [policies](docs/guides/policies.md), [providers](docs/guides/providers.md), [MCP](docs/guides/mcp.md), [TLS](docs/guides/tls.md), [Windows service](docs/guides/windows-service.md) |
| [Architecture](docs/architecture/overview.md) | Execution flow, cryptography, decisions ([ADRs](docs/adr/README.md)) |
| [Docs index](docs/README.md) | Everything else, including design notes and the roadmap |
| [Changelog](CHANGELOG.md) | What changed |

Developing the Go code: see [`go/README.md`](go/README.md). Reporting a vulnerability: see
[`.github/SECURITY.md`](.github/SECURITY.md). Licensed under [Apache 2.0](LICENSE).
