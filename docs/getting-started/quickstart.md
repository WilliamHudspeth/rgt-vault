# Quickstart (Go)

This page takes you from nothing to an agent using a secret it never sees, then through the
approval flow, the audit log, backup, honeytokens and the MCP bridge. Every command below was run
against the `rgt-vault` binary built from `master`, and CI runs them again on every pull request
that touches the docs, the Go code or the scripts
([`scripts/quickstart-check.sh`](../../scripts/quickstart-check.sh)). CI also compares the sample
outputs shown here with what the commands print, so if a command, a message or the default port
stops matching, the build fails.

The first success is the `use` call in step 5. Measured from a cold start it takes **about 30
seconds** of machine time, almost all of it the one-off `go build`; the commands from `init` to
that first `use` take **2 seconds**. See [How long this takes](#how-long-this-takes).

> The Python line is end-of-life. Its quickstart is kept at [quickstart-python.md](quickstart-python.md).

## What you need

- The `rgt-vault` binary on your `PATH`: build it from source (below) or see
  [installation.md](installation.md).
- A POSIX shell (bash or zsh). Paste the blocks in order into **one** shell session: later steps
  use variables and functions (`start_server`, `agent`) that earlier steps define. On Windows use
  Git Bash or WSL; CI covers Linux only.
- Go 1.26+ to build from source (the version in [`go/go.mod`](../../go/go.mod)).
- Port 8765 free on `127.0.0.1` (the server's default; see [Troubleshooting](#troubleshooting)
  if something else uses it).

```bash
git clone https://github.com/WilliamHudspeth/rgt-vault.git
cd rgt-vault/go && go build -o rgt-vault ./cmd/rgt-vault && cd ..
export PATH="$PWD/go:$PATH"
rgt-vault version
```

## 1. Create the vault

`--provider file` keeps the master key in a `0600` file, so this works on a server or in a
container with no desktop keyring, and it is what this page uses. On a desktop you can leave
`RGT_VAULT_PROVIDER` unset: `init` then puts the master secret in the OS keyring, under its own
entry `master_key:<vault-id>` (one entry per vault; see [providers](../guides/providers.md)).
Everything else lives under your home directory (`~/.secure-vault/` for the vault,
`~/.config/rgt-vault/` for the keys and tokens). If `init` fails, see
[Troubleshooting](#troubleshooting).

```bash quickstart
export RGT_VAULT_PROVIDER=file
mkdir -p ~/rgt-quickstart && cd ~/rgt-quickstart
rgt-vault init
```

```text expect
rgt-vault initialised.
  vault:           /home/you/.secure-vault/vault.db  created  id d937bcf1-901b-4112-abe2-149633f52d00  epoch 1
  master key:      /home/you/.config/rgt-vault/keys/d937bcf1-901b-4112-abe2-149633f52d00.key (file)
  token store:     /home/you/.config/rgt-vault/tokens.json (0600, hashes only)
  operator token:  /home/you/.config/rgt-vault/operator.token  created as tok_ac010495974d12af (0600)
Tokens are never printed. Next: write a policy, then
  rgt-vault token mint --agent <name> [--scope agent,lease] --out <file>   (one per agent)
  rgt-vault --provider file serve --policy policy.yaml
```

`init` is safe to repeat: it never overwrites an existing vault or token. The operator token it
writes has the scopes `agent`, `operator` and `audit`. It is meant for you, not for agents: it
approves requests and reads the audit log. It has no `lease` scope, so it cannot read plaintext
over HTTP.

## 2. Write a policy

With no policy every request is denied. This one lets any agent use secrets in the `demo`
namespace, and says where the secret `demo/GITHUB_TOKEN` may be sent: only to `api.github.com`.
A secret with no `destinations:` entry cannot be used by the HTTP actions at all.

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

## 3. Start the server

The server binds `127.0.0.1:8765` (loopback only, plain HTTP). `start_server` refuses to start
when something already answers on that port (otherwise the commands below would talk to the other
server), starts `rgt-vault serve` in the background, and waits until it is listening or has
exited:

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

## 4. Give an agent its own token

Every token belongs to one agent and carries scopes. `agent` is the default scope: it can store,
list and **use** secrets, not read them. The `agent` function below runs one command as the
`coder` agent; plain `rgt-vault` stays the operator. Minting prints a one-line `WARNING:
TOKEN_MINTED ...` notice on standard error: that is the audit trail of the mint, not a problem.

```bash quickstart
rgt-vault token mint --agent coder --out "$HOME/coder.token"
agent() { RGT_VAULT_TOKEN_FILE="$HOME/coder.token" rgt-vault "$@"; }
```

```text expect
WARNING: TOKEN_MINTED token=tok_<id> agent=coder scopes=agent expires=never by=you
minted id tok_<id>  agent coder  scopes agent  expires never
token written to /home/you/coder.token (0600)
```

(`set`, `list`, `use` and the other agent commands need a token: `RGT_VAULT_TOKEN_FILE`, `--token`,
or `--as-operator` to use the operator token. Nothing picks one up silently.)

## 5. Store a secret and use it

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

That is the whole idea: the server unsealed the secret, ran the action, and returned only the
result.

## 6. Send the secret to a real API

`http_get_with_auth` calls a URL with the secret as `Authorization: Bearer ...` and returns the
upstream response. The URL must be `https`, and its host must be in the secret's `destinations:`
entry (step 2).

```bash quickstart
agent use GITHUB_TOKEN --namespace demo --action http_get_with_auth --purpose quickstart \
  --param url=https://api.github.com/zen
```

> **Use your own token for this one.** Step 5 stored a placeholder. `api.github.com` rejects it,
> and `use` then exits 1 with `Upstream GET https://api.github.com returned HTTP 401`. To see a
> real answer, store a real token first: `agent set GITHUB_TOKEN --namespace demo` and paste it.
> (CI runs this block against a local mock server instead of GitHub, see
> [How CI runs this page](#how-ci-runs-this-page).)

A successful call prints the upstream status and body, never the token:

```text expect
{
  "body_text": "{\"ok\":true,\"zen\":\"Keep it logically awesome.\"}\n",
  "content_type": "application/json",
  "headers": {
    "Content-Length": "47",
    "Content-Type": "application/json",
    "Date": "Mon, 30 Nov 2026 12:08:07 GMT"
  },
  "status": 200,
  "truncated": false
}
```

Two ways to be refused. A host that is not in the secret's list, and a secret that has no
`destinations:` entry at all (so it can go nowhere):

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

The first message says which host and which rule (`HOST_NOT_LISTED`); the second says what to add
to the policy file. Both are written to the audit log (step 9). Details:
[policies guide](../guides/policies.md#destinations-where-a-secret-may-be-sent-go-server-v040).

## 7. Read a value back (a human, not an agent)

Reading plaintext needs the `lease` scope as well. Give it to a separate token, not to the agent:

```bash quickstart
rgt-vault token mint --agent reader --scope agent,lease --out "$HOME/reader.token"
RGT_VAULT_TOKEN_FILE="$HOME/reader.token" rgt-vault get GITHUB_TOKEN --namespace demo
```

```text expect
WARNING: TOKEN_MINTED token=tok_<id> agent=reader scopes=agent,lease expires=never by=you
minted id tok_<id>  agent reader  scopes agent,lease  expires never
token written to /home/you/reader.token (0600)
ghp_EXAMPLE_not_a_real_token
```

The `coder` token cannot do this: `get` answers `insufficient scope for this route (HTTP 403 ...)`.
The operator can also read a value without a server, straight from the vault files. The policy
applies there too, so pass it, and say why you are reading it (the reason is audited):

```bash quickstart
rgt-vault get GITHUB_TOKEN --namespace demo --offline --purpose quickstart --policy policy.yaml
```

```text expect
ghp_EXAMPLE_not_a_real_token
```

## 8. Require approval, with a second factor

With `--require-approval` an agent's `use` waits until an operator approves it. A secret stored
with `--require-2fa` also needs a one-time code from an authenticator app.

```bash quickstart
rgt-vault enroll-2fa
```

```text expect
TOTP secret written to: /home/you/.config/rgt-vault/totp.secret (mode 0600)
The provisioning URI and secret were not printed because stdout is not a terminal;
re-run with --show-secret (and --force to replace this one), or read the file yourself.

Start the daemon with:  rgt-vault serve --provider file --policy policy.yaml --require-approval --totp-secret-file /home/you/.config/rgt-vault/totp.secret
```

On a terminal the command also prints the provisioning URI and the secret once, to add to your
authenticator app; here, with stdout captured, it only writes the file. The last line is a complete
`serve` command for the next step. Restart the server with approval switched on, then store a
secret that needs the second factor:

```bash quickstart
kill "$SERVER_PID"; wait "$SERVER_PID" 2>/dev/null || true
start_server --require-approval --totp-secret-file ~/.config/rgt-vault/totp.secret
printf '%s' 'payments-demo-value' | agent set PAYMENTS_KEY --namespace demo --require-2fa
```

```text expect
Secret stored.
```

Now the agent asks to use it. The call blocks (up to `--approval-timeout`, 2 minutes by default),
so run it in the background and approve from the operator side:

```bash quickstart
agent use PAYMENTS_KEY --namespace demo --action echo --purpose quickstart > use.out 2>&1 &
USE_PID=$!
for _ in $(seq 50); do REQ_ID=$(rgt-vault requests list 2>/dev/null | grep -oE '^[0-9a-f-]{36}' | head -1 || true); [ -n "$REQ_ID" ] && break; sleep 0.2; done
rgt-vault requests list
```

```text expect
fab49913-60b6-4982-aa9d-a4721ddd9c14	coder	demo/PAYMENTS_KEY	read	quickstart	2fa	2026-11-30T12:08:08Z
```

The columns are request id, agent, secret, action, purpose, whether it needs 2FA, and when it was
made. Approve it. The command asks for the current six-digit code from your authenticator app
(nothing is echoed); the approver must be a different token than the requester. CI runs this block
in a pseudo-terminal and types the code at the prompt, as you would:

```bash quickstart-interactive
rgt-vault requests approve "$REQ_ID"
wait "$USE_PID"
cat use.out
```

```text expect
TOTP code to approve demo/PAYMENTS_KEY for coder: 
Request fab49913-60b6-4982-aa9d-a4721ddd9c14 approved.
{
  "leaked_secret": false,
  "message": "lease ok; secret NOT returned",
  "ok": true,
  "secret_len": 19
}
```

For scripts (no terminal) pass the code with `--totp-code CODE`. It is visible in `ps` and shell
history, so a human should type it at the prompt. `rgt-vault requests deny "$REQ_ID"` refuses the
request instead. Codes are single-use.

## 9. Check the audit log

Every request above is in the hash-chained audit log. `verify-audit` asks the server to verify the
chain (it needs the operator token, which is why it is not run through `agent`); `status
--offline` summarises the database file with no server and no master key:

```bash quickstart
rgt-vault verify-audit
rgt-vault status --offline
```

```text expect
OK
vault_id:     d937bcf1-901b-4112-abe2-149633f52d00
key_epoch:    1
active secrets: 3
  demo: 3
audit rows:   60
last action:  2026-11-30T12:08:13.322959+00:00  HTTP_API  -
audit chain:  OK
```

`verify-audit` prints `TAMPERED` and exits 2 if any row was changed. To read the log, `audit`
prints an aligned table on a terminal (oldest first) and the server's JSON when its output is
piped or with `--json`. It takes filters (`--action GLOB`, repeatable; `--agent`; `--secret`;
`--since 90m`) and `--no-noise`, which hides the `HTTP_API` rows every request leaves. These are the
rows for the actions and refusals of step 6:

```bash quickstart
rgt-vault audit --table --no-noise --action ACTION_EXECUTED --action 'DESTINATION_*' --limit 500
```

```text expect
ID  TIME (UTC)            ACTION               AGENT  SECRET        DETAIL
18  2026-11-30T12:08:07Z  ACTION_EXECUTED      coder  GITHUB_TOKEN  namespace=demo agent=coder action=http_get_with_auth destination=api.github.com status=2xx
24  2026-11-30T12:08:07Z  DESTINATION_REFUSED  coder  GITHUB_TOKEN  namespace=demo action=http_get_with_auth destination=example.org:443 reason=HOST_NOT_LISTED mode=enf…
33  2026-11-30T12:08:07Z  DESTINATION_REFUSED  coder  OTHER_KEY     namespace=demo action=http_get_with_auth destination=api.github.com reason=NO_LIST mode=enforce out…
```

`ACTION_EXECUTED` records that an action ran with a secret (never the value), and
`DESTINATION_REFUSED` a send that the secret's destination list stopped.

## 10. Back up and restore

The export is the ciphertext, the audit log and the honeytokens as one file (mode `0600`). It
restores only into the same vault, because secrets are bound to the vault id and key. Both
commands read the vault files directly and can run while the server is up.

```bash quickstart
rgt-vault export --out backup.b64
rgt-vault import --in backup.b64 --yes
```

```text expect
Exported to backup.b64
Import complete.
```

`import` replaces the vault's contents, which is why it needs `--yes`.

## 11. Plant a honeytoken

A honeytoken is a decoy secret name that no agent has any reason to ask for. Any attempt to use it
is refused and written to the audit log. Put it where the policy gives the agent nothing, here the
namespace `aws`: the agent gets the ordinary denial, so the answer does not tell it the name is a decoy;
only the audit log does. (In a namespace the agent may use, a decoy answers like a name that does not
exist, which under `--require-approval` also means waiting for the operator like any other request.)

```bash quickstart
rgt-vault honeytoken add AWS_ROOT_KEY --namespace aws
agent use AWS_ROOT_KEY --namespace aws --action echo --purpose quickstart || echo "refused, as intended"
rgt-vault audit --json | grep -o HONEYTOKEN_TRIGGERED | sort -u
rgt-vault verify-audit
```

```text expect
Honeytoken aws/AWS_ROOT_KEY registered.
Error: use failed: Agent 'coder' denied read access to 'AWS_ROOT_KEY' (aws/quickstart) (HTTP 403 PolicyDeniedError, incident 459c7abf4c08e5de)
refused, as intended
HONEYTOKEN_TRIGGERED
OK
```

## 12. Attach an MCP client

`rgt-vault mcp` is a stdio MCP server that talks to the running vault with an agent's token. The
agent's MCP client launches it; here is the check that it answers, then the client configuration.

```bash quickstart
printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"quickstart","version":"0"}}}' \
  '{"jsonrpc":"2.0","method":"notifications/initialized"}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' | agent mcp | grep -o '"name":"execute_secret"'
```

```text expect
"name":"execute_secret"
```

For a client such as Claude Desktop or Claude Code, add a server entry that runs the binary with
the agent's token file in its environment (use absolute paths):

```json
{
  "mcpServers": {
    "rgt-vault": {
      "command": "/usr/local/bin/rgt-vault",
      "args": ["mcp"],
      "env": { "RGT_VAULT_TOKEN_FILE": "/home/you/coder.token" }
    }
  }
}
```

The tools it exposes and the trade-offs of giving an agent `lease_secret` are in the
[MCP guide](../guides/mcp.md).

## 13. Version, and stop

```bash quickstart
rgt-vault version
kill "$SERVER_PID"; wait "$SERVER_PID" 2>/dev/null || true
```

```text expect
rgt-vault version (devel) (commit 344e31bc27c1c607a24c9347cc78807260926dff, built 2026-11-30T12:02:46Z)
```

(A binary built from source with a plain `go build` prints `(devel)`; a release binary prints its
version number. `rgt-vault version --json` prints the same fields as JSON.)

## Troubleshooting

**`init` says `insecure secret file: directory ... is group-writable (mode 0775): run chmod 700 ...`**
Your home directory (or the directory the key file goes in) is writable by your group, which is
the default umask on some distributions. The vault refuses to put a key where another user could
replace it. Run the `chmod 700` it prints (for your home directory: `chmod go-w "$HOME"`), then run
`init` again; nothing was created.

**`init` or `serve` says `no OS keyring is available here`.** You are on a machine with no desktop
keyring (a server, a container, an SSH session) and `RGT_VAULT_PROVIDER` is not `file`. Run
`export RGT_VAULT_PROVIDER=file` as in step 1. If a vault already has its key in the keyring, move
it with `rgt-vault provider seal file --from-keyring --out PATH` (see
[providers](../guides/providers.md)).

**`serve` exits with `listen on 127.0.0.1:8765: ... bind: address already in use`, or
`start_server` says something already answers there.** Another process (often an earlier
`rgt-vault serve`) holds port 8765. Stop it, or use another port: start the server with
`--port 9000` (add it to `start_server`'s `rgt-vault serve` line) and put `--host
http://127.0.0.1:9000` on every client command. Do not skip the check: `rgt-vault status` would
answer `Server OK` from the other server and the later steps would fail confusingly.

**`no bearer token: pass --token, or set RGT_VAULT_TOKEN or RGT_VAULT_TOKEN_FILE ...`** An agent
command (`set`, `list`, `use`, `actions`, `get`) ran without a token. Use the `agent` function from
step 4, or add `--as-operator`.

**`get failed: insufficient scope for this route (HTTP 403 ...)`** The token has no `lease` scope
(step 7), or you used the operator token, which does not have it either.

**`use failed: no destination is allowed for secret NS/NAME: add it under "destinations:" ...`** The
secret has no entry in the policy file's `destinations:` (step 6). Add one and restart the server
(the policy is read at start-up).

**`use failed: destination HOST is not allowed for secret NS/NAME (HOST_NOT_LISTED)`** The secret
has an entry, but not for this host (and port, if the entry names one).

**`use failed: Refusing to call private/internal address ...`** The upstream is on a loopback or
private address; start the server with `--allow-private-network` only if that is intended.

**`requests approve` says it needs a TOTP code and stdin is not a terminal.** Run it on a terminal,
or pass `--totp-code CODE`. A code works once; wait for the next 30-second code to try again.

## Where to go next

- [CLI reference](../guides/cli.md): every command and flag.
- [Policies](../guides/policies.md): real rules, `destinations:`, per-rule host narrowing.
- [Providers](../guides/providers.md): keyring, file and platform master-key providers.
- [TLS](../guides/tls.md) for a server that is not on loopback, and
  [capabilities](../guides/capabilities.md) for signed capability tokens.
- [Concepts](../concepts/security-model.md): what the vault does and does not protect against.

## How long this takes

Measured by `scripts/quickstart-check.sh` on an 8-core Linux machine under load, with an empty Go
build cache (the module cache was warm), a fresh home directory, loopback only and `--provider
file`:

| Step | Time |
|---|---|
| `go build` of the binary (cold build cache) | about 27 s |
| `init`, `serve`, `token mint`, `set`, `use` (the first success, step 5) | 2 s |
| Everything else on this page, to the end | 2 s more (4 s in total) |

These are machine times: they leave out reading, typing, `git clone`, or downloading a release
binary, and a warm build cache brings the build down to about a second. Starting from a release
binary there is no build step.

## How CI runs this page

`scripts/quickstart-check.sh` extracts every code block whose info string is `bash quickstart`
from this file and from the Quick start of the top-level [`README.md`](../../README.md), and runs them,
in order, in one shell, in a throwaway home directory against a freshly built binary. The README's
blocks must be a verbatim part of this page's, so the two cannot drift apart. A block with the
info string `text expect` is the documented output of the block before it; the script compares it
with the real output after masking ids, timestamps, token ids and the home directory. The blocks
tagged `bash quickstart-interactive` need a person at a terminal (the TOTP prompt); the script runs
them in a pseudo-terminal and types the code. Four things differ from what you type, and the
script does only these:

1. `api.github.com` is replaced by a local HTTPS mock server (the host in the policy and in URLs),
   and the mock's certificate is trusted through `SSL_CERT_FILE`.
2. `rgt-vault serve` gets `--allow-private-network` (the mock is on loopback). It listens on the
   documented port 8765 when that is free in the CI runner; if not, the script uses another port,
   adds `--host` to client commands and says so.
3. The approval code is computed from the TOTP secret file and typed at the prompt.
4. Sample output is compared after masking: ids, timestamps, the home directory, the mock's host.

If you rename a command or flag, change a message or the default port, or edit a block or sample so
that it no longer matches, the job fails. Not covered: Windows and macOS (Go there ignores
`SSL_CERT_FILE`, so the HTTPS mock cannot be trusted).
