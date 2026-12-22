# RGT Vault

[![CI](https://github.com/WilliamHudspeth/rgt-vault/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/WilliamHudspeth/rgt-vault/actions/workflows/ci.yml)
[![Demo](https://github.com/WilliamHudspeth/rgt-vault/actions/workflows/demo.yml/badge.svg?branch=master)](https://github.com/WilliamHudspeth/rgt-vault/actions/workflows/demo.yml)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache_2.0-blue.svg)](LICENSE)

**Let AI agents use your credentials without handing them over.**

An AI agent that holds an API token can be tricked, by one malicious email or web page, into giving that token
away. RGT Vault is a credential broker that sits between the agent and your services, and keeps the token. The agent
asks for an action, the vault checks the rules, a person approves if you require it, and the vault makes the call
itself. The agent gets the result, not the credential.

> **Status: security preview, for evaluation and prototyping.** Not recommended for production secrets, not independently
> audited, and [maintained by one person](docs/governance/GOVERNANCE.md). Read the
> [threat model](docs/security/threat-model.md) first if you plan to rely on it.

![The demo: the same malicious email steals a token without the vault and gets nothing with it, and the audit log records every attempt](docs/assets/demo.png)

## How it works

```mermaid
sequenceDiagram
    participant A as AI agent
    participant V as RGT Vault
    participant P as Person
    participant S as API (mail, GitHub, ...)
    A->>V: Use MAIL_READ to fetch this message
    V->>V: Check identity, policy and destination list
    V->>P: Approve? (optional, with a 2FA code)
    P-->>V: Yes
    V->>S: Call the API with the real credential
    S-->>V: Response
    V-->>A: The result, never the credential
    V->>V: Record it in the audit log
```

| Control | What it does |
|---|---|
| **Policy** | Denies by default. Rules name the agent, the secret's namespace, the purpose and the action. |
| **Destination list** | The vault sends each credential only to hosts you list. A person's approval cannot override the list. |
| **Approval and 2FA** | A person can confirm each use. Sensitive secrets can also need a code from their phone. |
| **Decoys** | Touching a fake secret is refused and raises a critical alert. |
| **Kill switch and revoke** | Stop every agent at once, or cut off one and leave the rest working. |
| **Audit log** | Requests, approvals and refusals are recorded in a hash chain. Editing a row breaks the chain. Someone who can rebuild all of it can hide a change, so keep a copy of its head elsewhere. |

Everything is one Go binary: an encrypted SQLite store, a local HTTP server, a command line, a terminal console and
an [MCP bridge](docs/guides/mcp.md) for AI assistants.
Today it can make HTTPS `GET` and `POST` calls with a bearer token, and OpenAI-compatible chat calls.

## Try the demo

Six steps, about six minutes. An email assistant is fooled by a malicious message, first holding its own token,
then behind the vault. You play the person who approves. In the first run the attacker gets the token. Behind the
vault, the same scripted attack gets nothing, and the audit log shows each attempt.

It runs entirely on your machine and needs no accounts or API keys. The first start downloads and builds everything,
which can take a few minutes.

**macOS or Linux**, with [Docker](https://docs.docker.com/get-started/get-docker/) running. On Linux the same script uses Go and Python 3
instead if you have both:

```bash
git clone https://github.com/WilliamHudspeth/rgt-vault.git
cd rgt-vault
./examples/demo/console/run.sh
```

**Windows**, with Docker Desktop running:

```powershell
git clone https://github.com/WilliamHudspeth/rgt-vault.git
cd rgt-vault
docker build -t rgt-vault-demo -f examples/demo/Dockerfile .
docker run --rm --init -p 127.0.0.1:8770:8770 rgt-vault-demo
```

Then open <http://127.0.0.1:8770>. Click the button at the top of each step. Ctrl+C stops it and deletes the demo vault.
If something goes wrong, see [troubleshooting](examples/demo/README.md#troubleshooting).

The vault is the real program. The agent is a fixed script, not a language model, and the email service and the
attacker are mock servers on your machine. More ways to run it, including a terminal version and one with Claude
Code as the agent, are in the [demo guide](examples/demo/README.md).

## What is and is not guaranteed

**The vault enforces**

- An agent with the default `agent` scope never receives a secret's value through the vault.
- A credential goes only to hosts on its list. Anything else is refused before a connection is made.
- No matching policy rule means no. No answer to an approval request means no.

**It does not**

- **Stop prompt injection or data leaks.** A fooled agent can still misuse data it was allowed to read, or an action
  the policy allows.
- **Protect against code running as the vault's own user.** Run the vault under a separate account, or in a container.
- **Make the audit log tamper-proof.** Someone who can write to the database can rebuild the whole chain. Copy the
  chain head elsewhere if you need more.
- **Refresh OAuth tokens**, or require approval for only some secrets: approval for using secrets is on or off for the
  whole server.

These are summaries. The exact conditions, limits and tested platforms are in
[Guarantees](docs/concepts/guarantees.md), the [trust boundary](docs/concepts/trust-boundary.md) and the
[threat model](docs/security/threat-model.md).

## Quick start

Set up a vault of your own from the command line. CI runs these exact commands on Linux for every pull request.

<details>
<summary><b>Build it, store a secret, and let an agent use it</b></summary>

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

</details>

## Documentation

| Start here | |
|---|---|
| [Installation](docs/getting-started/installation.md) | Build from source. The first Go release (v0.4.0) is not published yet. |
| [Quickstart](docs/getting-started/quickstart.md) | From an empty vault to approvals, audit, backup and MCP |
| [Demo guide](examples/demo/README.md) | Browser and terminal demos, with a presenter script |

| Go deeper | |
|---|---|
| [Architecture](docs/architecture/overview.md) | Execution flow, cryptography and [design decisions](docs/adr/README.md) |
| [Security model](docs/concepts/security-model.md) | How policy, freeze, decoys and approvals behave |
| [Guides](docs/README.md) | Policies, CLI, key storage, MCP, TLS, Windows service |
| [Roadmap](docs/ROADMAP.md) and [changelog](CHANGELOG.md) | Known gaps, and what changed |

## Repository layout

| Path | Contents |
|---|---|
| [`go/`](go/README.md) | The product: the `rgt-vault` binary and its tests |
| [`examples/demo/`](examples/demo/README.md) | The demos |
| [`docs/`](docs/README.md) | Documentation |
| [`deploy/`](deploy) | Hardened Linux services and Windows setup |
| `python/`, `tests/`, `rgt_vault`, `bootstrap.py`, `examples/*.py` | The original Python version: end-of-life, kept for migration and [removed later](docs/ROADMAP.md#retiring-python) |
| `internal/`, `scripts/`, `benchmarks/` | Project tooling |

## Contributing and security

See [CONTRIBUTING](.github/CONTRIBUTING.md). Report vulnerabilities privately, as described in
[SECURITY](.github/SECURITY.md). Licensed under [Apache 2.0](LICENSE).
