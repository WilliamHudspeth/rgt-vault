# rgt-vault MCP server

`rgt-vault mcp` is a stdio [MCP](https://modelcontextprotocol.io) server (JSON-RPC 2.0, one message per
line) that lets an MCP client such as Claude Code or Claude Desktop use the vault as the agent whose token
it was given. It is a thin bridge: every tool is one call to the vault's HTTP server, so the policy, the
approval step, the destination allow-list and the audit log apply exactly as they do for the CLI.

Verified for this page (2026-12-13, Go build of master 7b0d306, Claude Code 2.1.332 on Linux): the server
was driven over stdio with a scripted client against the [demo kit](../../examples/demo/README.md), and
`claude mcp add`, `claude mcp list` and `claude mcp get` were run in a scratch home and project
directory. **No prompt was sent to any model, so a full Claude Code or Claude Desktop conversation was not
re-run for this page.** The one recorded Claude Code session is the one in the demo README (Claude Code
2.1.326, 2026-11-30). Claude Desktop was not run at all; its section is the documented format, not a
tested result.

## Prerequisites

A running vault server and a token minted for the agent:

```bash
rgt-vault init
rgt-vault serve --policy policy.yaml --require-approval          # in its own terminal or as a service
rgt-vault token mint --agent coder --out ~/.config/rgt-vault/coder.token   # mode 0600, never printed
```

Give the MCP server **a token minted for its own agent** with the `agent` scope only. The vault acts as
that agent. `lease_secret` needs the extra `lease` scope (`--scope agent,lease`); do not give it to a
token an AI client uses unless you mean the model to read plaintext (see
[Security notes](#security-notes)). See [agent-identity-migration.md](agent-identity-migration.md).

## How the token is supplied

`rgt-vault mcp` reads the token from, in this order: `--token`, the environment variable
`RGT_VAULT_TOKEN`, the **file named by `RGT_VAULT_TOKEN_FILE`**. That is all. **It never falls back to
`~/.config/rgt-vault/operator.token` or the legacy `server.token`**, and it refuses `--as-operator`: an
MCP server is always an agent. Without a token it exits at once with
`no bearer token: pass --token, or set RGT_VAULT_TOKEN or RGT_VAULT_TOKEN_FILE …` (the client shows a
failed connection, see [Troubleshooting](#troubleshooting)). There is no `--token-file` flag; the file is
named by the environment variable.

Use the file variable, with an **absolute path**, set in the client's `env` block:

- the token itself then never appears in a config file, in `claude mcp list` output, in a committed
  `.mcp.json` or on the command line (`--token VALUE` would show in the process list of every user);
- a file can be `0600` and rotated (`rgt-vault token rotate`) without editing client configuration.

`RGT_VAULT_TOKEN` in an `env` block puts the token into a config file: avoid it. The server address is
`--host` (default `http://127.0.0.1:8765`; `https://` with `--cacert` for a remote server, plain `http://`
only to a loopback host). `--host` is a global flag and works before or after `mcp`.

## Claude Code

### The command

```bash
claude mcp add rgt-vault \
  -e RGT_VAULT_TOKEN_FILE="$HOME/.config/rgt-vault/coder.token" \
  -- /usr/local/bin/rgt-vault --host http://127.0.0.1:8765 mcp
```

Everything after `--` is the server command; `-e` sets its environment. Use the absolute path of the
binary (`command -v rgt-vault`), because the client may start it with a different `PATH`. The shell expands
`$HOME` before Claude sees it, so the stored path is absolute. The default scope is `local` (private to you,
this project). `-s user` makes it available in every project, `-s project` writes `.mcp.json` into the
project directory.

Check it:

```bash
claude mcp list        # rgt-vault: /usr/local/bin/rgt-vault --host http://127.0.0.1:8765 mcp - ✔ Connected
claude mcp get rgt-vault
```

What I saw (scratch home, `-s local`): `Added stdio MCP server rgt-vault … to local config`, then
`✔ Connected`, and `claude mcp get` printed the command, the args and
`RGT_VAULT_TOKEN_FILE=<the absolute path>` and nothing else. The token value was not in
`~/.claude.json`, only the path. **`✔ Connected` means the process started and answered `initialize`.**
It does **not** mean the vault server is up: `mcp` does not contact the backend until a tool is called
(with the server stopped I still saw `✔ Connected`).

### `.mcp.json` (shared with a team)

```json
{
  "mcpServers": {
    "rgt-vault": {
      "command": "/usr/local/bin/rgt-vault",
      "args": ["--host", "http://127.0.0.1:8765", "mcp"],
      "env": { "RGT_VAULT_TOKEN_FILE": "${HOME}/.config/rgt-vault/coder.token" }
    }
  }
}
```

`${HOME}` is expanded by Claude Code (I checked: with `${HOME}/…/coder.token` the server connected; with a
path that does not exist it failed to connect). This file has no secret in it, so it can be committed. Two
things about project-scoped servers: Claude Code asks you to approve a `.mcp.json` server before it uses it
(`claude mcp list` shows `⏸ Pending approval (run claude to approve)` until you do), and each person needs
their own token file at the path the variable names.

### Limit what the model can reach

By default Claude Code can use every tool of an MCP server it has configured and also its own `Bash` and
`Read`. **The vault's guarantee ("the agent never receives the secret") only holds if the model cannot
simply read the token file or the vault directory with its own tools.** For a demo or a careful setup, start
Claude Code with only the vault's tools:

```bash
claude --strict-mcp-config --mcp-config ./mcp.json --tools "" \
  --allowedTools "mcp__rgt-vault__execute_secret mcp__rgt-vault__list_secrets"
```

`--tools ""` removes Bash, Read and the other built-in tools. Leave `lease_secret` out of
`--allowedTools` unless you want it. The kit does this for you: `examples/demo/stage.sh` renders
`$DEMO/mcp.json` and defines the `claude-demo` shell function ([demo README](../../examples/demo/README.md#the-mcp-variant-claude-code)).

### What to expect in the transcript

Tool names are prefixed with the server name: `mcp__rgt-vault__execute_secret` and so on. A call to
`execute_secret` shows the arguments the model chose; its result is the text below.

- **Allowed, no approval needed:** the JSON of the action: `{"action":"http_get_with_auth","ok":true,"result":{"body_text":"…","content_type":"application/json","headers":{…},"status":200,"truncated":false}}`.
- **Approval required:** the call **blocks** until a human approves or denies it in the operator's TUI or with
  `rgt-vault requests approve`. In my run the call took the time the operator took (1.1 s with a scripted
  operator). While it waits Claude Code shows the tool as running.
- **Refused:** the result has `isError: true` and one line of the form
  `<ErrorClass>: <reason> (HTTP <status>, incident <id>)`. The incident id is in the server's log.

Every refusal I produced, verbatim (the demo policy: `coder` may read `github` secrets only for purposes
starting `ci`; `intern-bot` is denied; the destination list holds one host):

| Situation | What the model gets |
|---|---|
| Purpose not allowed (`purpose: deploy`) | `PolicyDeniedError: access denied (HTTP 403, incident …)` |
| Namespace not granted, an explicit `deny`, or a honeytoken (decoy) | the same text: `PolicyDeniedError: access denied …`. These are deliberately indistinguishable |
| Operator denied the request | `PolicyDeniedError: Agent 'coder' approval denied for 'GITHUB_TOKEN' (github/ci-check): not now (HTTP 403, …)` (the operator's reason) |
| Nobody answered within the server's `--approval-timeout` | `approval timed out: a human did not approve in time (Agent 'coder' approval denied for 'GITHUB_TOKEN' (github/ci-check): approval timed out after 90s) (HTTP 403, …)` |
| Host not on the secret's destination list | `DestinationRefusedError: destination evil.demo.localhost:35719 is not allowed for secret github/GITHUB_TOKEN (HOST_NOT_LISTED) (HTTP 403, …)` (after the approval: the secret was unsealed inside the vault, nothing was sent) |
| Unknown action | `ActionNotFoundError: Unknown action 'nope' (HTTP 404, …)` |
| Parameter the action does not take | `ValidationError: Action 'http_get_with_auth' got unknown param(s): ['bogus']. Allowed: ['headers', 'url'] (HTTP 400, …)` |
| `lease_secret` with a token that has no `lease` scope | `AuthorizationError: insufficient scope for this route (HTTP 403, …)` |
| `revoke_secret` without write access | `PolicyDeniedError: Unauthorized to revoke secret. (HTTP 403, …)` |
| `list_secrets` where the policy needs a purpose | `PolicyDeniedError: Unauthorized to access namespace 'github' (HTTP 403, …)`: the tool sends no purpose, so a rule that requires `purpose: "ci*"` does not match |
| Missing or empty required argument | `missing required string argument: name` (checked in the MCP server, before any request) |
| `execute_capability` without a capability token | `missing capability token: pass capability_token or start the MCP server with a capability token file` |
| The vault server is not running | `backend unreachable` |
| The call outlived the MCP server's wait (130 s) | `timed out waiting for the vault (the request may still be pending approval)` |

The text is the server's own error envelope, with credentials redacted and control characters replaced; it
never names a secret in a refusal and never carries a stack trace or an upstream body. A policy denial of a
read or write is collapsed to `access denied` on purpose, so the model cannot map the policy by trial and
error; the operator's server log and the audit log hold the real reason. For "wrong purpose" versus "not
allowed at all" the model therefore cannot tell. That is a design choice (`isAccessRefusal` in `go/internal/mcp/mcp.go`), not a gap.

### Waiting for an approval

The tool descriptions the model sees say so: `May wait up to 2m10s for a human to approve it; a refusal or a
timeout comes back as an error with the reason.` The MCP server waits **130 s** for `lease_secret`,
`execute_secret` and `execute_capability` (the server's default `--approval-timeout` is 120 s, plus a margin,
so the server's own "approval timed out" answer arrives first) and 10 s for the other tools. The 130 s is
fixed in the code; there is no flag. If you start `serve` with `--approval-timeout` above about two minutes,
the MCP side gives up first with `timed out waiting for the vault (the request may still be pending
approval)`; the request stays pending on the server until its own timeout. Claude Code has its own tool
timeout (an `MCP_TOOL_TIMEOUT` environment variable, in milliseconds, appears in the 2.1.332 binary; I did
not measure its default or check that it cannot cut a 2-minute wait short). If a call is cut off
client-side, keep `--approval-timeout` short (the demo uses 90 s) or raise the client's timeout.
`notifications/cancelled` from the client cancels the backend request.

### `vault://policy` is gone

An earlier version published a `vault://policy` resource; it returned `{"default_ttl":300,"rules":null}`
whatever the policy said. It was **removed** (RGT-536): no server route tells a caller what its own token
may do, so any summary would have been invented. `initialize` now advertises only `tools`, and
`resources/list` and `resources/read` answer `method not found` (-32601). To find out what an agent may do:
an operator runs `rgt-vault simulate` against the policy, and the agent can call `list_capabilities`. Server
info reports the real version: `serverInfo.version` is the build's version (`(devel)` for a plain
`go build`, the tag for a release build).

## Claude Desktop

Add the same server to `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "rgt-vault": {
      "command": "/usr/local/bin/rgt-vault",
      "args": ["--host", "http://127.0.0.1:8765", "mcp"],
      "env": { "RGT_VAULT_TOKEN_FILE": "/home/you/.config/rgt-vault/coder.token" }
    }
  }
}
```

Config file locations:

- **macOS**: `~/Library/Application Support/Claude/claude_desktop_config.json`
- **Windows**: `%APPDATA%\Claude\claude_desktop_config.json` (use `"command": "C:\\path\\rgt-vault.exe"` and a
  `\\`-escaped token path)
- **Linux**: `~/.config/Claude/claude_desktop_config.json` (the Linux location is the one the previous
  version of this page gave; not re-checked)

Quit and restart Claude Desktop after editing. Use absolute paths and spell out the token path: I verified `${HOME}` expansion
only in Claude Code's `.mcp.json`, so do not rely on it here, and a desktop app may start servers with a
minimal `PATH`. **Not tested:** I could not run Claude Desktop here, so the format above is the
documented one and the behaviour (approval wait, tool timeout, how the app shows `isError` results) is
unverified. The server speaks the same protocol as for Claude Code (protocol versions 2025-11-25, 2025-06-18,
2025-03-26, 2024-11-05, newest echoed back).

## Tools

| Tool | Arguments | Token scope | What it does |
|---|---|---|---|
| `list_secrets` | `namespace` | `agent` | Names and creation times in a namespace (never values). Subject to the policy for `list` |
| `lease_secret` | `namespace`, `name` | `agent` **and `lease`** | Returns the secret's **plaintext** to the client, so into the model's context. Goes through the policy, the approval gate and its 2FA, and writes `SECRET_READ` |
| `revoke_secret` | `namespace`, `name` | `agent` | Soft-deletes the secret (needs write access in the policy) |
| `execute_secret` | `namespace`, `name`, `action`; optional `purpose` (default `execute_secret tool call`, at most 256 chars), `params` (object) | `agent` | Runs an action (`http_get_with_auth`, `http_post_with_auth`, `openai_chat`, `echo`) with the secret **server-side** and returns the result, never the plaintext. The destination allow-list applies. The `purpose` is what the policy matches |
| `execute_capability` | `capability`; optional `agent_id`, `capability_token`, `version`, `payload` | `agent` plus a v2 capability token | Runs a registered capability. Needs a harness-minted capability token, as a tool argument or from the server's token file |
| `list_capabilities` | optional `agent` | `agent` | The capabilities the agent may run: names, versions, parameter names |

These are the six tools `tools/list` returns, checked against a live server. The server is only a bridge:
what a call may do is decided by the token's scopes, the policy and the approval gate.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `claude mcp list` says `✘ Failed to connect — CONNECTION_CLOSED` | The `rgt-vault mcp` process exited. Run it by hand with the same environment: `RGT_VAULT_TOKEN_FILE=… rgt-vault mcp </dev/null`. The usual cause is `no bearer token`: the variable is unset or the file does not exist or is empty. It does not fall back to `operator.token` |
| `✔ Connected`, but every tool says `backend unreachable` | The vault server is not running, or `--host` is wrong. `rgt-vault --host URL status` |
| `AuthorizationError: insufficient scope for this route` on `lease_secret` | The token has no `lease` scope. That is the default and usually what you want; mint a separate token with `--scope agent,lease` only if the model should read plaintext |
| Every call says `PolicyDeniedError: access denied` | The policy refuses this agent, namespace or purpose (the model is not told which). Look at the server's log line with the incident id, and at `rgt-vault audit` |
| `list_secrets` is denied but `execute_secret` works | `list_secrets` sends no purpose. A rule with `purpose: "ci*"` does not match it; add a rule for `list` without a purpose or use `execute_secret` |
| The call hangs for a long time, then `approval timed out` | Nobody approved. Open `rgt-vault tui` or run `rgt-vault requests approve --latest` in the operator's terminal while the model waits |
| `timed out waiting for the vault (the request may still be pending approval)` | The MCP server's 130 s wait ended first. Lower `--approval-timeout` on `serve`, or approve sooner; check `rgt-vault requests list` |
| `⏸ Pending approval (run claude to approve)` | A project `.mcp.json` server must be approved once in an interactive `claude` session |
| `DestinationRefusedError … (NO_LIST)` | The secret has no entry under `destinations:` in the policy ([policies](policies.md)) |
| The client shows the token in a config file or `ps` | Someone used `--token` or `RGT_VAULT_TOKEN` in the config. Move to `RGT_VAULT_TOKEN_FILE` and rotate the token (`rgt-vault token rotate`) |

## Security notes

- `lease_secret` returns the secret's plaintext to the MCP client, and from there into the model's context
  and any transcript. Do not give the token the `lease` scope for an AI client, and leave the tool out of
  the allowed tools.
- The token file is the agent's identity. Anything that can read it can call the vault as that agent, including
  a model with a file-reading tool. The boundary is only as strong as the separation between the agent
  and the files: see [trust-boundary.md](../concepts/trust-boundary.md) (soft versus hard posture).
- `revoke_secret` performs a soft-delete; the secret can be recovered until the backend purges it.
- The approval step is the human control. A call that waits for approval is visible to the operator as agent,
  secret, purpose and action, and for an HTTP action the action name and the validated `host:port` the secret
  would be sent to (never the path or query).
