# Quickstart (Go)

This page takes you from nothing to an agent using a secret it never sees, then through the
approval flow, the audit log, backup, honeytokens and the MCP bridge. Every command below was run
against the `rgt-vault` binary built from `master`, and CI runs them again on every pull request that touches the docs, the Go code or the scripts
([`scripts/quickstart-check.sh`](../../scripts/quickstart-check.sh)), so if a command here stops
working the build fails.

The first success is the `use` call in step 5. Measured from a cold start it takes **about 30
seconds** of machine time, almost all of it the one-off `go build`; the commands from `init` to
that first `use` take **2 seconds**. See [How long this takes](#how-long-this-takes).

> The Python line is end-of-life. Its quickstart is kept at [quickstart-python.md](quickstart-python.md).

## What you need

- The `rgt-vault` binary on your `PATH`: build it from source (below) or see
  [installation.md](installation.md).
- A POSIX shell (bash or zsh). Paste the blocks in order into **one** shell session: later steps
  use variables and the `agent` function that earlier steps define. On Windows use Git Bash or WSL;
  CI covers Linux only.
- Go 1.26+ to build from source (the version in [`go/go.mod`](../../go/go.mod)).

```bash
git clone https://github.com/WilliamHudspeth/rgt-vault.git
cd rgt-vault/go && go build -o rgt-vault ./cmd/rgt-vault && cd ..
export PATH="$PWD/go:$PATH"
rgt-vault version
```

## 1. Create the vault

`--provider file` keeps the master key in a `0600` file, so this works on a server or in a
container with no desktop keyring. On a desktop, leave the variable unset to use the OS keyring
instead (see [providers](../guides/providers.md)). Everything lives under your home directory
(`~/.secure-vault/` for the vault, `~/.config/rgt-vault/` for the keys and tokens).

```bash quickstart
export RGT_VAULT_PROVIDER=file
mkdir -p ~/rgt-quickstart && cd ~/rgt-quickstart
rgt-vault init
```

```text
rgt-vault initialised.
  vault:           /home/you/.secure-vault/vault.db  created  id 719cfaec-9448-427a-bf0d-e278a03ba88c  epoch 1
  master key:      /home/you/.config/rgt-vault/keys/719cfaec-9448-427a-bf0d-e278a03ba88c.key (file)
  token store:     /home/you/.config/rgt-vault/tokens.json (0600, hashes only)
  operator token:  /home/you/.config/rgt-vault/operator.token  created as tok_c7445fdf59f30e69 (0600)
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

The server binds `127.0.0.1:8765` (loopback only, plain HTTP). The loop waits until it answers.

```bash quickstart
rgt-vault serve --policy policy.yaml > serve.log 2>&1 &
SERVER_PID=$!
for _ in $(seq 50); do rgt-vault status >/dev/null 2>&1 && break; sleep 0.2; done
rgt-vault status
```

```text
Server OK: http://127.0.0.1:8765
```

## 4. Give an agent its own token

Every token belongs to one agent and carries scopes. `agent` is the default scope: it can store,
list and **use** secrets, not read them. The `agent` function below runs one command as the
`coder` agent; plain `rgt-vault` stays the operator.

```bash quickstart
rgt-vault token mint --agent coder --out "$HOME/coder.token"
agent() { RGT_VAULT_TOKEN_FILE="$HOME/coder.token" rgt-vault "$@"; }
```

```text
minted id tok_917e02405282c105  agent coder  scopes agent  expires never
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

```text
Secret stored.
GITHUB_TOKEN	2026-11-30T11:19:29.762881+00:00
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
upstream response. The host must be in the secret's `destinations:` entry (step 2) and the URL
must be `https`.

```bash quickstart
agent use GITHUB_TOKEN --namespace demo --action http_get_with_auth --purpose quickstart \
  --param url=https://api.github.com/zen
```

> **Use your own token for this one.** Step 5 stored a placeholder. `api.github.com` rejects it,
> and `use` then exits 1 with `Upstream GET https://api.github.com returned HTTP 401`. To see a
> real answer, store a real token first: `agent set GITHUB_TOKEN --namespace demo` and paste it.
> (CI runs this block against a local mock server instead of GitHub, see
> [How CI runs it](#how-ci-runs-this-page).)

A successful call prints the upstream status and body, never the token:

```text
{
  "body_text": "{\"ok\":true,\"zen\":\"Keep it logically awesome.\"}\n",
  "content_type": "application/json",
  "headers": {
    "Content-Length": "47",
    "Content-Type": "application/json",
    "Date": "Mon, 30 Nov 2026 11:20:05 GMT"
  },
  "status": 200,
  "truncated": false
}
```

Without the `destinations:` entry the same call is refused, and the refusal names what to add:

```text
Error: use failed: destination api.github.com is not allowed for secret demo/GITHUB_TOKEN (HOST_NOT_LISTED) (HTTP 403 DestinationRefusedError, incident 330176b8b6ce2dbe)
```

Details: [policies guide](../guides/policies.md#destinations-where-a-secret-may-be-sent-go-server-v040).

## 7. Read a value back (a human, not an agent)

Reading plaintext needs the `lease` scope as well. Give it to a separate token, not to the agent:

```bash quickstart
rgt-vault token mint --agent reader --scope agent,lease --out "$HOME/reader.token"
RGT_VAULT_TOKEN_FILE="$HOME/reader.token" rgt-vault get GITHUB_TOKEN --namespace demo
```

```text
ghp_EXAMPLE_not_a_real_token
```

The `coder` token cannot do this: `get` answers `insufficient scope for this route (HTTP 403 ...)`.
The operator can also read a value without a server, straight from the vault files. The policy
applies there too, so pass it, and say why you are reading it (the reason is audited):

```bash quickstart
rgt-vault get GITHUB_TOKEN --namespace demo --offline --purpose quickstart --policy policy.yaml
```

```text
ghp_EXAMPLE_not_a_real_token
```

## 8. Require approval, with a second factor

With `--require-approval` an agent's `use` waits until an operator approves it. A secret stored
with `--require-2fa` also needs a one-time code from an authenticator app.

```bash quickstart
rgt-vault enroll-2fa
```

```text
TOTP secret written to: /home/you/.config/rgt-vault/totp.secret (mode 0600)
Add it to your authenticator app via this URI (or type the secret). It is shown only now:
  otpauth://totp/rgt-vault:operator?secret=BASE32SECRET&issuer=rgt-vault&algorithm=SHA1&digits=6&period=30
  secret: BASE32SECRET

Start the daemon with:  rgt-vault serve --require-approval --totp-secret-file /home/you/.config/rgt-vault/totp.secret
```

(On a terminal the URI and secret are shown once; scan it with your authenticator app. When stdout
is not a terminal they are not printed, only written to the file.) Restart the server with approval
switched on, then store a secret that needs the second factor:

```bash quickstart
kill "$SERVER_PID"; wait "$SERVER_PID" 2>/dev/null || true
rgt-vault serve --policy policy.yaml --require-approval \
  --totp-secret-file ~/.config/rgt-vault/totp.secret > serve.log 2>&1 &
SERVER_PID=$!
for _ in $(seq 50); do rgt-vault status >/dev/null 2>&1 && break; sleep 0.2; done
printf '%s' 'payments-demo-value' | agent set PAYMENTS_KEY --namespace demo --require-2fa
```

Now the agent asks to use it. The call blocks (up to `--approval-timeout`, 2 minutes by default),
so run it in the background and approve from the operator side:

```bash quickstart
agent use PAYMENTS_KEY --namespace demo --action echo --purpose quickstart > use.out 2>&1 &
USE_PID=$!
for _ in $(seq 50); do REQ_ID=$(rgt-vault requests list | awk 'NR==1{print $1}'); [ -n "$REQ_ID" ] && break; sleep 0.2; done
rgt-vault requests list
```

```text
7d6bb84b-2a8a-4fb4-b337-edf5e52f8eb5	coder	demo/PAYMENTS_KEY	read	quickstart	2fa	2026-11-30T11:20:44Z
```

The columns are request id, agent, secret, action, purpose, whether it needs 2FA, and when it was
made. Approve it. On a terminal the command asks for the current six-digit code from your
authenticator app (nothing is echoed); the approver must be a different token than the requester:

```bash quickstart-interactive
rgt-vault requests approve "$REQ_ID"
wait "$USE_PID"
cat use.out
```

```text
Request 7d6bb84b-2a8a-4fb4-b337-edf5e52f8eb5 approved.
{
  "leaked_secret": false,
  "message": "lease ok; secret NOT returned",
  "ok": true,
  "secret_len": 19
}
```

For scripts (no terminal) pass the code with `--totp-code CODE`. It is visible in `ps` and shell
history, so a human should type it at the prompt. `rgt-vault requests deny "$REQ_ID"` refuses it
instead. Codes are single-use.

## 9. Check the audit log

Every request above is in the hash-chained audit log. This asks the server to verify the chain
(it needs the operator token, which is why it is not run through `agent`):

```bash quickstart
rgt-vault verify-audit
rgt-vault status --offline
```

```text
OK
vault_id:     719cfaec-9448-427a-bf0d-e278a03ba88c
key_epoch:    1
active secrets: 2
  demo: 2
audit rows:   38
last action:  2026-11-30T11:25:01.674090+00:00  HTTP_API  -
audit chain:  OK
```

`verify-audit` prints `TAMPERED` and exits 2 if any row was changed. `rgt-vault audit --limit 20`
prints the entries as JSON, and `verify-audit --offline` checks the database file with no server
and no master key.

## 10. Back up and restore

The export is the ciphertext, the audit log and the honeytokens as one file (mode `0600`). It
restores only into the same vault, because secrets are bound to the vault id and key. Both
commands read the vault files directly and can run while the server is up.

```bash quickstart
rgt-vault export --out backup.b64
rgt-vault import --in backup.b64 --yes
```

```text
Exported to backup.b64
Import complete.
```

`import` replaces the vault's contents, which is why it needs `--yes`.

## 11. Plant a honeytoken

A honeytoken is a decoy secret name that no agent has any reason to ask for. Any attempt to use it
is refused and written to the audit log.

```bash quickstart
rgt-vault honeytoken add AWS_ROOT_KEY --namespace demo
agent use AWS_ROOT_KEY --namespace demo --action echo --purpose quickstart || echo "refused, as intended"
rgt-vault audit --limit 20 | grep -o HONEYTOKEN_TRIGGERED | sort -u
rgt-vault verify-audit
```

```text
Honeytoken demo/AWS_ROOT_KEY registered.
Error: use failed: Honeytoken access detected: demo/AWS_ROOT_KEY (HTTP 403 PermissionError, incident e114eb3973b7a607)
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

```text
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

```text
rgt-vault version (devel) (commit 1b5f7417bed32a00c7efad74182aac7d0ebffb04, built 2026-11-30T11:22:57Z)
```

(A binary built from source with a plain `go build` prints `(devel)`; a release binary prints its
version number. `rgt-vault version --json` prints the same fields as JSON.)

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
from this file and runs them, in order, in one shell, in a throwaway home directory against a
freshly built binary. The blocks tagged `bash quickstart-interactive` are the ones that need a
person at a terminal (the TOTP prompt); the script runs them with the code appended as
`--totp-code`. Three things differ from what you type, and the script does only these three:

1. `api.github.com` is replaced by a local HTTPS mock server (the host in the policy and in the URL),
   and the mock's certificate is trusted through `SSL_CERT_FILE`.
2. `rgt-vault serve` gets `--allow-private-network` (the mock is on loopback) and a random port;
   client commands get a matching `--host`.
3. The approval code is computed from the TOTP secret file and passed as `--totp-code`.

If you rename a command or flag, or change a block here so it no longer runs, the job fails.
