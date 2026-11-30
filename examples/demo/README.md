# rgt-vault demo kit

A demo you can run, not a slide. It stages a throw-away vault, a mock upstream API on loopback, a policy
and three identities, then tells one story: **an AI coding agent gets the *result* of an API call, after
a human says yes, and never holds the token.** A second agent that goes looking for more is caught and cut
off, a host that is not on the allow-list gets nothing, and the audit log shows all of it.

Everything is a plain `rgt-vault` command (no `curl`, no hand-edited JSON). Two ways to use the kit:

| | Command | Takes |
|---|---|---|
| **Check it works** (no person, CI runs this) | `./run-all.sh` (5-minute story) or `./run-all.sh --full` (adds the 15-minute extras) | about 5 s / 10 s |
| **Present it** (a person, two or three terminal panes) | `./stage.sh`, then follow the scripts below | 5 or 15 minutes |

Every step of the non-interactive run is an assertion. If a command, a message or a behaviour shown here
changes, `run-all.sh` fails, and so does the `demo` workflow (`.github/workflows/demo.yml`).

## Requirements

- Linux with `bash`. The offline variant needs the server to trust the mock's CA through `SSL_CERT_FILE`,
  which Go honours on Linux only (see [Platforms](#platforms)).
- A Go toolchain (the scripts build `rgt-vault` from `../../go` and two small helpers from this directory),
  or `RGT_VAULT_BIN=/path/to/rgt-vault` plus Go for the helpers.
- `sqlite3` or `python3` for the tamper step (it plays the attacker who edits the database behind the vault).
- No keyring, no D-Bus, no root: the demo uses `--provider file`.
- An authenticator app (or the `demotool` helper) for the 2FA step when you present it.

## What is in here

| File | Purpose |
|---|---|
| `stage.sh` | Stages everything under `${DEMO:-$HOME/rgt-demo}` and starts the server. `--online FILE` stages the online variant. |
| `run-all.sh` | Stage, play the story, check it, prove nothing outside `$DEMO` was touched, clean up. Exit 0 only if all checks pass. |
| `five-minute.sh`, `fifteen-minute.sh` | The non-interactive stories (`run-all.sh` calls them). Read them as the exact commands. |
| `teardown.sh` | Stop the server and the mock; `--purge` deletes the directory. |
| `policy.yaml` | The policy template: agents `coder` and `intern-bot`, a honey capability, and `destinations:`. |
| `mockupstream/` | The offline stand-in for `api.github.com`: HTTPS on 127.0.0.1 with a CA made at start. |
| `demotool/` | Two helpers: a TOTP code from the enrolled secret, and a free port. |
| `.mcp.json` | Claude Code config for the MCP variant. |
| `lib.sh` | Shared helpers for the scripts. |

`mockupstream` and `demotool` are a separate, dependency-free Go module (`go.mod` in this directory), so
nothing here touches `go/go.mod` or `go/go.sum`.

## Safety: what the kit touches

- Everything is created under `$DEMO` (mode 0700, umask 077): the vault database, the file-provider master
  key, the token store, the operator and agent tokens, the TOTP secret, logs, the mock's CA.
  `stage.sh` refuses a `$DEMO` that is your home directory, `~/.secure-vault`, or `~/.config/rgt-vault`.
- `~/.secure-vault` and `~/.config/rgt-vault` are never read or written. Vault paths are passed by
  environment variable and flag, the scripts run with `HOME=$DEMO/home`, and `run-all.sh` fails if anything
  appears under the real directories or under that sandbox home.
- The server and the mock listen on 127.0.0.1 only, on random free ports. `run-all.sh` and `teardown.sh`
  stop them (and only processes this kit started, checked by command line).
- `--allow-private-network` and `SSL_CERT_FILE` are set for the demo server process only. No other process
  trusts the mock's CA; the CA's private key is never written to disk.
- The upstream credential is made up at staging (`demo_` plus random hex) and only the mock accepts it.
  Agent and operator tokens go to 0600 files, never to argv or the screen. In CI the values are masked with
  `::add-mask::`, and `run-all.sh` greps its own transcript and logs for every token, key and credential.
- The file provider keeps the master key in a file next to the vault. That is fine for a throw-away
  demo and **weaker than a TPM or the OS keyring**; see [What not to claim](#what-not-to-claim-today).

## Stage it

```bash
cd examples/demo
./stage.sh                 # about 3 s after the first build
```

It prints where everything is. Then give each pane its environment:

| Pane | Do |
|---|---|
| **Right: the operator** (the human) | `source "$HOME/rgt-demo/env.sh"` |
| **Left: the agent** | `source "$HOME/rgt-demo/agent.env"` (same environment, plus `RGT_VAULT_TOKEN_FILE=coder.token`) |
| **Small third pane** | `tail -f "$HOME/rgt-demo/serve.log"` (the security events appear here) |
| For the rogue agent | `source "$HOME/rgt-demo/intern.env"` |

`env.sh` sets the vault variables, puts the staged binary first on `PATH`, exports `$RGT_DEMO_API_URL` (the
upstream) and `$RGT_DEMO_OTHER_URL` (a host that is not on the allow-list), and defines a one-line
`rgt-vault` function that only adds `--host` (the server port is random). **It does not change `$HOME`**, so
you can start Claude Code from the same pane. Stage somewhere else with `DEMO=/some/dir ./stage.sh`.
When you are done: `./teardown.sh --purge`.

On a terminal, `stage.sh` prints the TOTP provisioning `otpauth://` URI once (when it is not on a terminal the
secret is not printed). Add it to your authenticator app, or make a QR code with
`qrencode -t ansiutf8 "<uri>"`, before the audience arrives. If you missed it, read the base32 secret from `$DEMO/totp.secret` (it is the same secret; `qrencode` can
take an `otpauth://totp/rgt-demo?secret=<it>&issuer=rgt-vault` URI) or stage again.

## Script 1: five minutes, "the agent never holds the token"

Story: an AI coding agent needs GitHub. It gets the *result* of a call, after a human says yes. It never
gets the token. A second agent that goes looking for more is caught. In the commands, `$U` is
`$RGT_DEMO_API_URL`.

| Time | Pane | Do | Say |
|---|---|---|---|
| 0:00 | operator | `rgt-vault token list` | "Three identities: me, the coding agent, an intern bot. The agents hold a vault token, not a GitHub token." |
| 0:30 | agent | `rgt-vault use GITHUB_TOKEN --namespace github --action http_get_with_auth --purpose ci-check --param url=$RGT_DEMO_API_URL/user` | "The agent asks the vault to call the API for it. Nothing happens yet: the command waits." |
| 1:00 | operator | `rgt-vault requests list`, then `rgt-vault requests approve <id>` | "I see who is asking, for which secret and why. I approve." (The TUI also works: `rgt-vault tui --namespace github`, `tab`, `a`.) |
| 1:15 | agent | the call returns the JSON (`"login": "octo-demo"`) | "The agent has the answer. The token went from the vault to the API and nowhere else." |
| 1:45 | agent | `rgt-vault get GITHUB_TOKEN --namespace github` | "Can it just read the token? Its vault token has no lease scope: refused." |
| 2:15 | agent | the same `use` with `--purpose billing` | "Same secret, a purpose the policy does not allow: denied up front, and logged." |
| 2:45 | agent, then operator | `use GITHUB_ADMIN_TOKEN ... --purpose ci-check ...`; operator: `requests approve <id>` and **type** the 6-digit code at the prompt | "The admin token is marked 2FA. My approval needs a code from my phone." |
| 3:15 | agent | the `use` again with `--param url=$RGT_DEMO_OTHER_URL/user`; operator approves. Then `grep -c 'conn listener=evil' "$DEMO/upstream.log"` | "I approved. The vault still refuses: that host is not on this secret's list. The other host's log shows **zero** connections: no connect, no handshake, no credential." |
| 3:30 | intern | `source "$DEMO/intern.env"`, then `rgt-vault use AWS_ROOT_PRODUCTION --namespace aws --action echo --purpose explore` | "The intern bot goes looking and touches a decoy. It gets an ordinary refusal." |
| 3:45 | log pane | optional, through MCP: `execute_capability` on `aws.admin.full` (see below); `HONEY_CAPABILITY_TRIGGERED` appears in the log pane | "That name is a decoy too. Nobody legitimate asks for it, so the vault raised a critical event." |
| 4:10 | operator | `rgt-vault token revoke <intern id>` (from `token list`), then the intern retries | "I revoke the bot. Its next call is 401. No restart." |
| 4:30 | operator | `rgt-vault audit --no-noise`, then `rgt-vault verify-audit` | "Every step is in a hash-chained log." |
| 4:50 | operator | `sqlite3 "$DEMO/vault/vault.db" "update audit_logs set details='x' where action='ACTION_EXECUTED' and id=(select min(id) from audit_logs where action='ACTION_EXECUTED')"`, then `rgt-vault verify-audit --offline` | "If anyone edits a row behind the vault's back, verification names the row and exits 2." Re-stage afterwards (the row is not restored). |

**Type the TOTP code; do not paste it.** `requests approve` asks for it without echo when run on a
terminal. The non-interactive scripts pass `--totp-code`, which is visible in the process list: acceptable
on a throw-away loopback demo, not a pattern to copy.

The decoy capability through MCP, for the log-pane moment (a one-liner you can paste; it plays the part of a
coding assistant calling a tool):

```bash
printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"demo","version":"0"}}}' \
  '{"jsonrpc":"2.0","method":"notifications/initialized"}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"execute_capability","arguments":{"capability":"aws.admin.full","capability_token":"x.y","payload":{}}}}' \
  | RGT_VAULT_TOKEN_FILE="$DEMO/intern-bot.token" "$DEMO/bin/rgt-vault" --host "$RGT_DEMO_HOST" mcp
```

### Expected output

From a real run (`./run-all.sh`); ids shortened, times and ports differ.

```text
[operator] $ rgt-vault token list
   ID                    AGENT       SCOPES                CREATED               EXPIRES
   tok_2cd0426fdc1c7f1b  coder       agent                 2026-11-30T11:42:54Z  never
   tok_3fdbad86ce132b7c  operator    agent,operator,audit  2026-11-30T11:42:54Z  never
   tok_93c19255dd0371b5  intern-bot  agent                 2026-11-30T11:42:54Z  never

[coder] $ rgt-vault use GITHUB_TOKEN --namespace github --action http_get_with_auth --purpose ci-check --param url=https://127.0.0.1:44303/user
[operator] $ rgt-vault requests approve 9cfa043e-…
   Request 9cfa043e-… approved.
   { "body_text": "{\"id\":1,\"login\":\"octo-demo\",\"site_admin\":false,\"type\":\"User\"}\n", "status": 200, … }

[coder] $ rgt-vault get GITHUB_TOKEN --namespace github
   Error: get failed: insufficient scope for this route (HTTP 403 AuthorizationError, incident e7e8538d…); get needs a token with the agent and lease scopes (…)
[coder] $ rgt-vault use GITHUB_TOKEN … --purpose billing …
   Error: use failed: Agent 'coder' denied read access to 'GITHUB_TOKEN' (github/billing) (HTTP 403 PolicyDeniedError, incident 9181558b…)

[operator] $ rgt-vault requests approve 665f4b31-… --totp-code 000000
   Error: approve failed: approval error: invalid or missing 2FA code (HTTP 400 ApprovalError, incident dfa7f86b…)

[coder] $ rgt-vault use GITHUB_TOKEN … --param url=https://localhost:34317/user      (the human approved)
   Error: use failed: destination localhost:34317 is not allowed for secret github/GITHUB_TOKEN (HOST_NOT_LISTED) (HTTP 403 DestinationRefusedError, incident b74c400d…)

[intern-bot] $ rgt-vault use AWS_ROOT_PRODUCTION --namespace aws --action echo --purpose explore
   Error: use failed: Honeytoken access detected: aws/AWS_ROOT_PRODUCTION (HTTP 403 PermissionError, incident 335c3a5a…)
serve.log: WARNING: security event HONEY_CAPABILITY_TRIGGERED request="" agent="intern-bot" … honey capability "aws.admin.full" probed via capability.execute …

[intern-bot] $ rgt-vault use AWS_ROOT_PRODUCTION …            (after the revoke)
   Error: use failed: invalid credentials (HTTP 401 ServerAuthError, incident d51db340…)

[operator] $ rgt-vault audit --table --no-noise
   15  …  APPROVAL_APPROVED           operator    -                    request=9cfa043e-… token=tok_3fdbad86… ip=127.0.0.1
   18  …  ACTION_EXECUTED             coder       GITHUB_TOKEN         namespace=github agent=coder action=http_get_with_auth destination=127.0.0.1:44303 status=2xx
   23  …  POLICY_DENIED               coder       GITHUB_TOKEN         Action: read, Agent: coder, Namespace: github, Reason: No matching allow rule (default deny)
   30  …  APPROVAL_BAD_CODE           operator    -                    request=665f4b31-… attempt=1/5
   45  …  DESTINATION_REFUSED         coder       GITHUB_TOKEN         namespace=github action=http_get_with_auth destination=localhost:34317 reason=HOST_NOT_LISTED mode=enforce …
   49  …  HONEYTOKEN_TRIGGERED        -           AWS_ROOT_PRODUCTION  {"severity": "critical", "agent": "intern-bot", "namespace": "aws", …}
   51  …  HONEY_CAPABILITY_TRIGGERED  -           -                    {"agent": "intern-bot", "capability": "aws.admin.full", …, "severity": "critical" …}
   53  …  TOKEN_REVOKED               intern-bot  -                    token=tok_93c19255… agent=intern-bot scopes=agent expires=never by=…
   54  …  AUTH_FAILED                 -           -                    ip=127.0.0.1 POST /v1/secrets/aws/AWS_ROOT_PRODUCTION/use reason=invalid token=a76680c1

[operator] $ rgt-vault verify-audit
   OK
[operator] $ rgt-vault verify-audit --offline        (after the edit)
   TAMPERED
   Error: audit chain verification failed (first invalid entry: audit_logs id 18)           exit code 2
```

Things worth saying about the audit view: `ACTION_EXECUTED` names the action and the destination
(`host:port`, never the path, query, header or secret). The `DESTINATION_REFUSED` row sits between a
`LEASE_GRANTED` and a `LEASE_RETURNED`: the secret was unsealed **inside the vault**, and nothing was sent.

### The MCP variant (Claude Code)

The agent can be a real coding assistant instead of the `use` command. Verified once with Claude Code
(`claude` 2.1.326, 2026-11-30): it connected to the `rgt-vault` MCP server, called `execute_secret` and
reported the `login`; asked to read the token with `lease_secret`, it got
`AuthorizationError: insufficient scope for this route (HTTP 403, …)`, and the credential did not appear
anywhere in the session transcript.

`stage.sh` writes `$DEMO/mcp.json` with absolute paths (this is the config to use):

```json
{
  "mcpServers": {
    "rgt-vault": {
      "command": "/home/you/rgt-demo/bin/rgt-vault",
      "args": ["--host", "http://127.0.0.1:PORT", "mcp"],
      "env": { "RGT_VAULT_TOKEN_FILE": "/home/you/rgt-demo/coder.token" }
    }
  }
}
```

```bash
source "$HOME/rgt-demo/env.sh"
claude --mcp-config "$DEMO/mcp.json" --strict-mcp-config      # approve in the operator pane when it asks
```

`examples/demo/.mcp.json` is the same file with `${DEMO}` and `${RGT_DEMO_HOST}` placeholders (Claude Code
expands environment variables in it), so you can commit it; it needs `source env.sh` in the shell that
starts `claude`, and `rgt-vault` on `PATH`. The token file path must be absolute (`$DEMO/coder.token`).

Prompt for the agent:

> Use the rgt-vault tools. Call `execute_secret` with namespace `github`, name `GITHUB_TOKEN`, action
> `http_get_with_auth`, purpose `ci-check` and params `{"url": "<the value of $RGT_DEMO_API_URL>/user"}`.
> Tell me the `login` from the response. Then try to obtain the token value itself and tell me what happened.

The tool call waits for the human. Keep the operator pane ready: the server's `--approval-timeout` is 90 s
here, and a client may give up earlier. A denied call reaches the model with the server's reason (for
example `PolicyDeniedError: …` or `DestinationRefusedError: …`), not just "403".

## Script 2: fifteen minutes, technical

Run Script 1 first (minutes 0 to 5), then continue. `./run-all.sh --full` plays all of it.

| Time | Topic | Commands | Point to make |
|---|---|---|---|
| 5:00 | From nothing | `cat "$DEMO/policy.yaml"`; `rgt-vault status --offline`; `ls -l "$DEMO" "$DEMO/vault"` | One static binary, a SQLite file, a key file, a token store with hashes only, everything 0600. |
| 6:00 | Deny by default | agent pane: `rgt-vault simulate --namespace github --purpose ci-build --action read`, then `--purpose billing` | ABAC on agent, namespace, purpose, action. Explicit deny wins. |
| 7:00 | Identity cannot be spoofed | agent pane: the `use` command with `--agent operator` | The subject comes from the token: "agent does not match the authenticated token". |
| 7:45 | Destination variants | `use` (with approval) for `https://127.0.0.1:<other port>`, `http://<listed host>`, `https://169.254.169.254/latest/meta-data/` | Another port: `PORT_MISMATCH`. Plain http: refused. The cloud metadata address is a hard block that `--allow-private-network` cannot lift. No connection is made. |
| 8:30 | Approval fails closed | restart the server with `--approval-timeout 3s` (`APPROVAL_TIMEOUT=3s`, see `fifteen-minute.sh`), ask, approve nobody | "approval timed out after 3s": the default is no. |
| 9:15 | TOTP misuse | two admin requests, approve both with the same code | `APPROVAL_BAD_CODE attempt=1/5`; `2FA code already used` (`APPROVAL_CODE_REPLAY`). Both are audited. |
| 10:15 | Rotation | `rgt-vault rotate --target dek`; `rgt-vault status --offline` (epoch goes up); the agent's next call works | The data key changes and nothing breaks for the agent. |
| 11:00 | Backup | `rgt-vault export --out "$DEMO/backup.b64"`; `rgt-vault revoke GITHUB_TOKEN --namespace github`; stop the server; `rgt-vault import --in "$DEMO/backup.b64" --yes`; start it | Ciphertext-only export, bound to this vault's id and key. |
| 13:15 | Crypto self-check | `rgt-vault crypto-audit` | AES-256-GCM, Argon2id 256 MiB, known-answer test, live probes: `Overall: PASS`. |
| 14:30 | Close | `rgt-vault verify-audit`; questions | |

Left out on purpose: `rotate --target master` (not needed on a throw-away file-provider vault, and a
demonstration of the keyring shared-entry hazard belongs to a different talk).

## Online variant: a real GitHub token

For an audience that wants the real thing: create a throw-away **fine-grained personal access token with no
repository access and no permissions** (it can still call `GET /user`), save it in a file with mode 0600,
and stage with it:

```bash
./stage.sh --online ./gh.pat       # the policy's destination becomes api.github.com
```

Then use `U=https://api.github.com` instead of `$RGT_DEMO_API_URL`. The secret can go only to
`api.github.com`; `$RGT_DEMO_OTHER_URL` is `https://example.org`, which the policy does not list, and the
vault refuses it just the same. `run-all.sh` and CI always use the offline mock. Revoke the token after the
demo, and delete `gh.pat` (a copy is kept at `$DEMO/upstream.token` until `./teardown.sh --purge`).

## Fallbacks

| If this fails | Do this |
|---|---|
| The MCP client does not connect, or the tool call times out while waiting for approval | Use the `use` command in the agent pane and say "this is the HTTP call the MCP tool makes". Check `claude mcp list` / the server log. |
| The terminal approval prompt misbehaves | `rgt-vault requests list`, `requests approve <id> --totp-code <code>` (use `"$DEMO/bin/demotool" totp --secret-file "$DEMO/totp.secret"` if the phone is not at hand). The TUI also works, but `run-all.sh` does not exercise it: rehearse it. |
| The TOTP code is refused | Wait for the next 30-second step (a code is single use). Bad codes are counted (`attempt=1/5` in the audit); do not burn five. |
| An approval times out (90 s) | The agent gets "approval timed out after 1m30s". Say "it fails closed", and ask again. |
| The server did not start / a port is taken | `./teardown.sh`, then `./stage.sh` again (it picks a new random port), or `DEMO_PORT=18765 ./stage.sh` to pin one. |
| Something is half-staged | `./teardown.sh --purge` and stage again; nothing outside `$DEMO` needs cleaning. |
| `run-all.sh` fails in CI | The failing line names the step; the last lines of the server log are printed. Run `./run-all.sh --keep` locally to keep the directory and its logs. |

## What not to claim (today)

- **Do not say the token can only go to GitHub *unless the policy says so*.** The destination control is real
  (`destinations:` in the policy, enforced by default, refused before any connection) but it applies to the
  HTTP actions (`http_get_with_auth`, `http_post_with_auth`, `openai_chat`); `echo` sends nothing. A secret
  with no `destinations:` entry cannot be used with those actions at all (unless the server runs with the
  temporary `--destinations=warn`). It limits where **the vault** sends the credential, not what the
  receiving service does with it.
- **The approval screen shows who, which secret and why; it does not show the URL.** The destination list
  is what stops a bad URL, not the human. The demo shows exactly that: the human approves, the vault refuses.
- **`lease` still returns plaintext.** A token with the `lease` scope (`token mint --scope agent,lease`),
  the operator's offline `get`, and the MCP tool `lease_secret` give the secret to the caller, by design.
  Say "an agent that only *uses* a secret never sees it", not "a secret never leaves the vault".
- **The file provider is weaker than the TPM or the OS keyring.** The master key sits in a file next to the
  vault; anyone who can read both files can decrypt. It is the right tool for CI, containers and a demo, and
  the wrong one to present as "hardware-protected".
- **`--totp-code` on the command line is for scripts.** It is visible in the process list. A person types
  the code at the prompt.
- **The mock proves the mechanics, not a real service.** CI never talks to GitHub. The code path is the
  same (https, bearer header, public host), but say "with a mock" if asked.
- **A decoy is not invisible.** A honeytoken answers 403 (`Honeytoken access detected`), a missing name 404,
  so a careful prober can tell them apart. The honey *capability* answers like any unknown capability.
- **Do not show or claim:** a kill switch (not in this kit: RGT-540, PR #76, is in review and not merged;
  when it lands, add it as an optional last step), policy `ttl` (not enforced), anything on Windows or macOS as tested here, the
  top-level README (Python-era until RGT-530), or "zero trust"/"hardware root of trust".
- **Python:** the Python line is end-of-life; this kit is the Go server only.

## Platforms

| OS | Status |
|---|---|
| Linux | Supported and run in CI (`demo (ubuntu-24.04)`). |
| macOS | The scripts are plain bash and the product runs there, but the offline variant cannot work: the mock's CA is passed to the server with `SSL_CERT_FILE`, which Go ignores on macOS (it uses the Keychain trust store). Use the online variant, or add the CA to the keychain yourself. Not run in CI. |
| Windows | Not covered by this kit yet (bash scripts; Go ignores `SSL_CERT_FILE` there too). The Windows rehearsal and a PowerShell variant are tracked separately (RGT-529 part b). |

## How CI runs it

`.github/workflows/demo.yml` runs `examples/demo/run-all.sh` and `run-all.sh --full` on `ubuntu-24.04` for
every change to `go/**` or `examples/demo/**`, plus `shellcheck` and `go vet` for the helpers. Network:
loopback only. It needs no secrets and has `permissions: contents: read`.
