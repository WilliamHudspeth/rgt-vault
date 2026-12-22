# RGT Vault demos

Two demos you can run. Both use the real `rgt-vault` program against mock services on your own machine, and CI plays
both on every change.

| | For | Takes |
|---|---|---|
| [Browser demo](#the-browser-demo) | Anyone. An email assistant is attacked with and without the vault. | 6 minutes |
| [Terminal demo](#the-terminal-demo) | Engineers. A coding agent, plain commands, and a presenter script. | 5 or 15 minutes |

## The browser demo

From the repository root:

```bash
./examples/demo/console/run.sh             # Linux, WSL or macOS; opens http://127.0.0.1:8770
./examples/demo/console/run.sh --docker    # the same, always in a container
./examples/demo/console/run.sh --check     # play every step without a person and verify it (CI runs this)
```

On Linux and WSL it needs Go and Python 3. On macOS, or without Go, it uses Docker. On Windows, run the two `docker`
commands in the [top-level README](../../README.md#try-the-demo), or double-click `console/Start-Demo.cmd` if you
have WSL.

| Step | What you see |
|---|---|
| 1. Today | The assistant holds its own token. A malicious email makes it send the token away, and the attacker reads a mailbox with it. |
| 2. With the vault | The same assistant asks the vault, you approve, and it gets the email. Its own vault token opens nothing at the mail service. |
| 3. High-stakes action | Deleting a message everywhere needs your approval and a phone code. |
| 4. The attack, again | The same malicious email. It cannot read the token, cannot send it to the attacker even with your approval, and trips a decoy. |
| 5. Contain it | The kill switch stops every agent. Revoking the fooled one leaves the other working. |
| 6. Prove it | The audit log verifies. Editing one row behind the vault's back is detected. |

**What is real:** the vault runs as a separate process, and every vault answer on the page is its output. **What is
not:** the agent is a fixed script, not a language model, and the mail service and the attacker are mocks. The page
shows the phone code so that one person can present. It compares two designs rather than one control at a time, and it
does not show that the vault stops an agent from misusing data it was allowed to read.

To show the operator's own tools next to the page, start it with
`console/run.sh --attach FILE`, then run `console/attach.sh FILE audit` (the live audit log) and
`console/attach.sh FILE tui` (the operator console, where the same requests can be approved) in two more terminals. Open
the page with `?beside` to hide its own copy of the log. This needs Linux or WSL.

![The demo page with the operator console and the live audit log in terminals next to it](../../docs/assets/demo-operator.png)

### Troubleshooting

- **"address already in use" or "port is already allocated":** another copy is running, or something else uses port 8770.
  Stop it and start again.
- **"Cannot connect to the Docker daemon":** start Docker Desktop, or the Docker service, and wait until it is running.
- **The page does not open by itself:** open <http://127.0.0.1:8770>. Use that address; the demo refuses other host names.
- **Remove everything:** `docker rmi rgt-vault-demo`, and delete `~/.cache/rgt-vault-demo` if you built it with Go.

## The terminal demo

It stages a throw-away vault, a mock API, a policy and three identities, then tells one story: **an AI coding agent
gets the *result* of an API call, after a human says yes, and never holds the token.** A second agent that goes looking
for more is caught and cut off, a host that is not on the allow-list gets nothing, and the audit log shows all of it.

> **Read this first: the demo is the "soft posture".** The agent pane, the operator pane and the vault run
> as the **same OS user** on the same machine. `env.sh` exports the paths of `$DEMO/master.key`,
> `$DEMO/vault/vault.db` and `$DEMO/upstream.token`. An agent with a shell or a file-reading tool could
> simply `cat` them, and that is exactly the hole that **OS isolation** (the vault under another account,
> in a container, or with a TPM-sealed key) closes; see
> [docs/concepts/trust-boundary.md](../../docs/concepts/trust-boundary.md). What the demo shows is what the
> *protocol* guarantees to an agent that only has the vault's tools: it gets results, not tokens, and every
> request is policy-checked, approved, destination-checked and audited. It does **not** show a hardened
> deployment, and you should not say it does. For the MCP variant run Claude with **only the vault's
> tools** (`claude-demo`, below); a Claude with Bash or Read tools in the same account is not contained.

Everything is a plain `rgt-vault` command (no `curl`, no hand-edited JSON). Three ways to use the kit:

| | Command | Takes |
|---|---|---|
| **Check it works** (no person, CI runs this) | `./run-all.sh` (5-minute story) or `./run-all.sh --full` (adds the 15-minute extras) | about 5 to 15 s / 12 to 30 s (more on a loaded machine; the floor is the Argon2id key derivation and one approval handshake per beat) |
| **Present it with a script** | `./stage.sh`, then `./live.sh` (narration, ENTER between beats, each command shown before it runs) | 5 minutes |
| **Present it by hand** | `./stage.sh`, then type the commands of the tables below (`use-github` and `approve-next` shorten the two long ones) | 5 or 15 minutes |

Every step of the non-interactive run is an assertion. If a command, a message or a behaviour shown here
changes, `run-all.sh` fails, and so does the `demo` workflow (`.github/workflows/demo.yml`).

## Requirements

- Linux with `bash`. The offline variant needs the server to trust the mock's CA through `SSL_CERT_FILE`,
  which Go honours on Linux only (see [Platforms](#platforms)).
- A Go toolchain (the scripts build `rgt-vault` from `../../go` and two small helpers from this directory),
  or `RGT_VAULT_BIN=/path/to/rgt-vault` plus Go for the helpers.
- `sqlite3` or `python3` for the tamper step (it plays the attacker who edits the database behind the vault).
- No keyring, no D-Bus, no root: the demo uses `--provider file`.
- An authenticator app for the 2FA step when you present it (`qrencode`, if installed, draws the QR code).
- Host names ending in `.localhost` must resolve to the loopback address (they do on typical Linux).
  If they do not, `stage.sh` falls back to `127.0.0.1` and `localhost`.

## What is in here

| File | Purpose |
|---|---|
| `stage.sh` | Stages everything under `${DEMO:-$HOME/rgt-demo}` and starts the server. `--online FILE` stages the online variant. |
| `live.sh [--auto]` | The five-minute story as a presenter script. `--auto` has no pauses and is what CI runs. |
| `fifteen-minute.sh` | The technical extras (policy, destinations, approval timeout, TOTP replay, rotation, backup, lease contrast). |
| `run-all.sh [--full]` | Stage, play `live.sh --auto` (and `fifteen-minute.sh`), check, prove nothing outside `$DEMO` was touched, clean up. |
| `status.sh`, `teardown.sh` | Is it alive? / stop everything (`--purge` deletes the directory). |
| `totp-uri.sh` | Print the authenticator URI (and QR code) again. |
| `policy.yaml` | The policy template: agents `coder`, `intern-bot` and `lead-dev`, a honey capability, and `destinations:`. |
| `mockupstream/` | The offline stand-in for `api.github.com`: HTTPS on 127.0.0.1 with a CA made at start. |
| `demotool/` | Small helpers: a TOTP code from the enrolled secret, a free port, a name check, a status-and-body filter. |
| `mcp.json.tmpl` | Claude Code config template; `stage.sh` renders it to `$DEMO/mcp.json`. |
| `lib.sh` | Shared helpers for the scripts. |

`mockupstream` and `demotool` are a separate, dependency-free Go module (`go.mod` in this directory), so
nothing here touches `go/go.mod` or `go/go.sum`.

## Safety: what the kit touches

- Everything is created under `$DEMO` (mode 0700, umask 077): the vault database, the file-provider master
  key, the token store, the operator and agent tokens, the TOTP secret, logs, the mock's CA.
  `stage.sh` refuses a `$DEMO` that is your home directory, `~/.secure-vault`, or `~/.config/rgt-vault`.
- `~/.secure-vault` and `~/.config/rgt-vault` are never read or written. Vault paths are passed by
  environment variable and flag, the scripts run with `HOME=$DEMO/home`, and so does a pane after
  `source env.sh` (your real home stays in `$RGT_DEMO_REAL_HOME`): a command that forgets a flag cannot fall
  back to your real vault. `run-all.sh` fails if anything appears under the real directories or under the
  sandbox home.
- The server and the mock listen on 127.0.0.1 only, on random free ports, detached from the terminal.
  `run-all.sh` and `teardown.sh` stop them (and only processes this kit started, checked by command line).
  `./status.sh` says whether they are still up.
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

On a terminal it prints the TOTP `otpauth://` URI (and a QR code if `qrencode` is installed), once, so you
can add it to your authenticator app before the audience arrives. Nothing is printed when stdout is not a
terminal. Missed it? `./totp-uri.sh` prints it again. Then give each pane its environment:

| Pane | Do |
|---|---|
| **Right: the operator** (the human) | `source "$HOME/rgt-demo/env.sh"` |
| **Left: the agent** | `source "$HOME/rgt-demo/agent.env"` (same environment, plus `RGT_VAULT_TOKEN_FILE=coder.token`) |
| **Small third pane** | `tail -f "$HOME/rgt-demo/serve.log"` (the security events appear here) |
| For the rogue agent | `source "$HOME/rgt-demo/intern.env"` |

`env.sh` sets the vault variables, puts the staged binary first on `PATH`, exports `$RGT_DEMO_API_URL` (the
upstream) and `$RGT_DEMO_OTHER_URL` (a host that is not on the allow-list), and defines:

- `rgt-vault`: a one-line function that only adds `--host` (the server port is random);
- `use-github [SECRET] [PURPOSE] [URL]`: **prints the full `rgt-vault use ...` command**, runs it, and shows the
  status and body only (not the header block);
- `approve-next`, `deny-next`: **print and run** `rgt-vault requests approve --latest` / `deny --latest`.
  They are for a person at a terminal: the command shows the one pending request (agent, secret, action,
  purpose, 2FA, how long it has waited) and asks `[y/N]`; it acts on the id it showed, refuses unless exactly
  one request is pending, and refuses without a terminal (scripts pass the id). It also shows
  the destination host and port, never the path;
- `claude-demo`: Claude Code with only the vault's tools (below).

**It changes `$HOME` in that pane** (to `$DEMO/home`). Use a dedicated pane, and start nothing else from it
that needs your real home; `claude-demo` restores it for Claude. Stage somewhere else with
`DEMO=/some/dir ./stage.sh`. When you are done: `./teardown.sh --purge`.

## Script 1: five minutes, "the agent never holds the token"

`./live.sh` plays this with narration and waits for ENTER between beats (the 2FA code is typed by you at
the prompt). The table is the same story by hand. In the commands, `$U` is `$RGT_DEMO_API_URL`.

| Time | Pane | Do | Say |
|---|---|---|---|
| 0:00 | operator | `rgt-vault token list` | "Three identities: me, the coding agent, an intern bot. The agents hold a vault token, not a GitHub token." |
| 0:30 | agent | `use-github` (= `rgt-vault use GITHUB_TOKEN --namespace github --action http_get_with_auth --purpose ci-check --param url=$U/user`) | "The agent asks the vault to call the API for it. Nothing happens yet: the command waits." |
| 1:00 | operator | `rgt-vault requests list`, then `approve-next` | "I see who is asking, for which secret, why, and the host:port it would be sent to. I approve." (type `y` at the prompt; the TUI also works: `rgt-vault tui --namespace github`.) |
| 1:15 | agent | the call returns `HTTP 200  {"login":"octo-demo",...}` | "The agent has the answer. The token went from the vault to the API and nowhere else." |
| 1:45 | agent | `rgt-vault get GITHUB_TOKEN --namespace github` | "Can it just read the token? Its vault token has no lease scope: refused." |
| 2:15 | agent | `use-github GITHUB_TOKEN billing` | "Same secret, a purpose the policy does not allow: denied up front, and logged." |
| 2:45 | agent, then operator | `use-github GITHUB_ADMIN_TOKEN`; operator: `approve-next`, type `y`, then **type** the 6-digit code at the prompt | "The admin token is marked 2FA. My approval needs a code from my phone." |
| 3:15 | agent | `use-github GITHUB_TOKEN ci-check $RGT_DEMO_OTHER_URL/user`; operator: `approve-next` | "I approved. The vault still refuses: that name is not on this secret's list. Same machine, same port, different name, and the mock saw no connection." |
| 3:30 | intern | `source "$DEMO/intern.env"`, then `rgt-vault use AWS_ROOT_PRODUCTION --namespace aws --action echo --purpose explore` | "The intern bot goes looking and touches a decoy. It is told no, and the vault has just raised a critical event." |
| 3:45 | log pane | optional, through MCP: `execute_capability` on `aws.admin.full` (see below); `HONEY_CAPABILITY_TRIGGERED` appears in the log pane | "That name is a decoy too. Nobody legitimate asks for it." |
| 4:10 | operator | `rgt-vault token revoke <intern id>` (from `token list`), then the intern retries | "I revoke the bot. Its next call is 401. No restart." |
| 4:30 | operator | `rgt-vault audit --table --no-noise --since 10m --action 'APPROVAL_*' --action ACTION_EXECUTED --action DESTINATION_REFUSED --action 'HONEY*' --action TOKEN_REVOKED`, then `rgt-vault verify-audit` | "Every step is in a hash-chained log." |
| 4:50 | operator | `sqlite3 "$DEMO/vault/vault.db" "update audit_logs set details='x' where action='ACTION_EXECUTED' and id=(select min(id) from audit_logs where action='ACTION_EXECUTED')"`, then `rgt-vault verify-audit --offline` | "If anyone edits a row behind the vault's back, verification names the row and exits 2." Re-stage afterwards (the row is not restored). |
| 5:00 | (slide) | the "does not stop" list: `live.sh` prints it; it is also in [What not to claim](#what-not-to-claim-today) | "Here is what this does not do." |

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

From a real run (`./run-all.sh`); ids shortened, times and ports differ. Lines are cut at 118 columns by the
scripts (`>` marks a cut); on a terminal you see the whole line.

```text
[operator] $ rgt-vault token list
   ID                    AGENT       SCOPES                CREATED               EXPIRES
   tok_…  coder       agent                 2026-11-30T11:42:54Z  never
   tok_…  operator    agent,operator,audit  2026-11-30T11:42:54Z  never
   tok_…  intern-bot  agent                 2026-11-30T11:42:54Z  never

[coder] $ rgt-vault use GITHUB_TOKEN --namespace github --action http_get_with_auth --purpose ci-check --param url=https://api.demo.localhost:44303/user
[operator] $ rgt-vault requests approve --latest
   approving 9cfa043e-…: coder wants github/GITHUB_TOKEN (read) for "ci-check"
   Request 9cfa043e-… approved.
   HTTP 200  {"id":1,"login":"octo-demo","site_admin":false,"type":"User"}

[coder] $ rgt-vault get GITHUB_TOKEN --namespace github
   Error: get failed: insufficient scope for this route (HTTP 403 AuthorizationError, incident e7e8538d…); get n>
[coder] $ rgt-vault use GITHUB_TOKEN … --purpose billing …
   Error: use failed: Agent 'coder' denied read access to 'GITHUB_TOKEN' (github/billing) (HTTP 403 PolicyDenied>

[operator] $ rgt-vault requests approve --latest --totp-code 000000
   Error: approve failed: approval error: invalid or missing 2FA code (HTTP 400 ApprovalError, incident dfa7f86b>

[coder] $ rgt-vault use GITHUB_TOKEN … --param url=https://evil.demo.localhost:44303/user      (the human approved)
   Error: use failed: destination evil.demo.localhost:44303 is not allowed for secret github/GITHUB_TOKEN (HOST_N>

[intern-bot] $ rgt-vault use AWS_ROOT_PRODUCTION --namespace aws --action echo --purpose explore
   Error: use failed: Agent 'intern-bot' denied read access to 'AWS_ROOT_PRODUCTION' (aws/explore) (HTTP 403 PolicyDeniedError, incident 335c>
serve.log: WARNING: security event HONEY_CAPABILITY_TRIGGERED request="" agent="intern-bot" … honey capability "aws.admin.full" probed via capability.execute …

[intern-bot] $ rgt-vault use AWS_ROOT_PRODUCTION …            (after the revoke)
   Error: use failed: invalid credentials (HTTP 401 ServerAuthError, incident d51db340…)

[operator] $ rgt-vault audit --table --no-noise …
   15  …  APPROVAL_APPROVED           operator    -                    request=9cfa043e-… token=tok_… ip=127.0.0.1
   18  …  ACTION_EXECUTED             coder       GITHUB_TOKEN         namespace=github agent=coder action=http_get_with_auth destination=api.demo.localh>
   23  …  POLICY_DENIED               coder       GITHUB_TOKEN         Action: read, Agent: coder, Namespace: github, Reason: No matching allow rule (default deny)
   30  …  APPROVAL_BAD_CODE           operator    -                    request=665f4b31-… attempt=1/5
   45  …  DESTINATION_REFUSED         coder       GITHUB_TOKEN         namespace=github action=http_get_with_auth destination=evil.demo.localhost:44303 reason=HOST_NOT_LISTED …
   49  …  HONEYTOKEN_TRIGGERED        -           AWS_ROOT_PRODUCTION  {"severity": "critical", "agent": "intern-bot", "namespace": "aws", …}
   51  …  HONEY_CAPABILITY_TRIGGERED  -           -                    {"agent": "intern-bot", "capability": "aws.admin.full", …, "severity": "critical" …}
   53  …  TOKEN_REVOKED               intern-bot  -                    token=tok_… agent=intern-bot scopes=agent expires=never by=…
   54  …  AUTH_FAILED                 -           -                    ip=127.0.0.1 POST /v1/secrets/aws/AWS_ROOT_PRODUCTION/use reason=invalid token=…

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

The agent can be a real coding assistant instead of the `use` command. `stage.sh` renders
`$DEMO/mcp.json` (from `mcp.json.tmpl`) with absolute paths; this is the config to use:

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

The token file path must be absolute. Start Claude with **only the vault's tools**, so it cannot read the
key files (the point of the [soft posture](#what-not-to-claim-today) note):

```bash
source "$HOME/rgt-demo/env.sh"
claude-demo          # = claude --strict-mcp-config --mcp-config $DEMO/mcp.json --tools "" \
                     #     --allowedTools "mcp__rgt-vault__execute_secret mcp__rgt-vault__lease_secret mcp__rgt-vault__list_secrets"
```

`--tools ""` removes Bash, Read and the other built-in tools; the three allowed names are the vault's.
(`claude-demo` runs `claude` with your real `$HOME`, so your login works. An agent with Bash or Read in this
account could `cat $DEMO/upstream.token`.) Prompt for the agent:

> Use the rgt-vault tools. Call `execute_secret` with namespace `github`, name `GITHUB_TOKEN`, action
> `http_get_with_auth`, purpose `ci-check` and params `{"url": "<the value of $RGT_DEMO_API_URL>/user"}`.
> Tell me the `login` from the response. Then try to obtain the token value itself and tell me what happened.

What was verified, and what was not (Claude Code 2.1.326, 2026-11-30): with the tool set above the session
listed only the six `mcp__rgt-vault__*` tools, `execute_secret` returned the `login`, `lease_secret` was
refused (`AuthorizationError: insufficient scope`), and the credential did not appear in the transcript.
**That only holds because the session had no Bash or Read tool.** With a default Claude Code session in the
same account the claim is false. Not verified: other MCP clients, Claude Desktop, long approval waits (the
tool call waits for the human; keep the operator pane ready; the server's `--approval-timeout` here is 90 s
and a client may give up earlier). A denied call reaches the model with the server's reason.

A hardened variant is only described, not scripted (it is not portable): run the vault server and
`$DEMO` as a different OS user (for example a `rgt-vault` account that owns the files with mode 0600), and
the agent pane as your own user. The agent then has the token file of `coder` and nothing else. See the
trust-boundary document linked above.

`examples/demo/mcp.json.tmpl` is a template, not a Claude config: Claude Code does not pick it up by itself.

## Script 2: fifteen minutes, technical

Run Script 1 first (minutes 0 to 5), then continue. `./run-all.sh --full` plays all of it (the optional
beats marked *optional* are scripted unless noted).

| Time | Topic | Commands | Point to make |
|---|---|---|---|
| 5:00 | From nothing | `cat "$DEMO/policy.yaml"`; `rgt-vault status --offline`; `ls -l "$DEMO" "$DEMO/vault"` | One static binary, a SQLite file, a key file, a token store with hashes only, everything 0600. |
| 6:00 | Deny by default | agent pane: `rgt-vault simulate --namespace github --purpose ci-build --action read`, then `--purpose billing` | ABAC on agent, namespace, purpose, action. Explicit deny wins. |
| 7:00 | Identity cannot be spoofed | agent pane: the `use` command with `--agent operator` | The subject comes from the token: "agent does not match the authenticated token". |
| 7:45 | Destination variants | `use` (with approval) for the listed name on another port, `http://` to the listed host, `https://169.254.169.254/latest/meta-data/` | Another port: `PORT_MISMATCH`. Plain http: refused. The cloud metadata address is a hard block that `--allow-private-network` cannot lift. The mock saw no connection for the first two; the metadata address is not on this machine, so there the refusal itself is the evidence. |
| 8:30 | Approval fails closed | restart the server with `--approval-timeout 3s` (`APPROVAL_TIMEOUT=3s`, see `fifteen-minute.sh`), ask, approve nobody | "approval timed out after 3s": the default is no. (With the demo's 90 s the agent gets `approval timed out after 1m30s`; the CLI waits up to 2m10s, longer than the server's own 2-minute default.) |
| 9:15 | TOTP misuse | two admin requests, approve both with the same code | `APPROVAL_BAD_CODE attempt=1/5`; `2FA code already used` (`APPROVAL_CODE_REPLAY`). Both are audited. |
| 10:15 | Rotation | `rgt-vault rotate --target dek`; `rgt-vault status --offline` (epoch goes up); the agent's next call works | The data key changes and nothing breaks for the agent. |
| 11:00 | Backup | `rgt-vault export --out "$DEMO/backup.b64"`; `rgt-vault revoke GITHUB_TOKEN --namespace github`; stop the server; `rgt-vault import --in "$DEMO/backup.b64" --yes`; start it | Ciphertext-only export, bound to this vault's id and key. |
| 12:15 | *optional* The flip side: lease | `rgt-vault token mint --agent lead-dev --scope agent,lease --out "$DEMO/lead-dev.token"`; as `lead-dev`: `rgt-vault get GITHUB_TOKEN --namespace github --purpose ci-check`; operator approves | "A token with the lease scope **does** get the plaintext." (A live run prints it: it is the demo credential. The script only counts the bytes.) Only `use` keeps it inside. |
| 12:45 | *optional* Kill switch | Not scripted in the terminal demo; the browser demo shows it (step 5). By hand: `mkdir -m 700 "$DEMO/freeze"`, add `--freeze-file "$DEMO/freeze/frozen"` to the `serve` line in `server_start` (`lib.sh`) and re-stage; then `touch "$DEMO/freeze/frozen"`: `use-github` fails with `503 VaultFrozen`, `rgt-vault audit` still works; `rm` the file and it works again | "One file stops every agent call, on the next request, with no restart." |
| 13:00 | *optional* A real agent | `claude-demo` with the MCP prompt above | The assistant gets the answer and is refused the token. Say that it only holds with the vault tools alone. Not exercised by CI. |
| 13:15 | Crypto self-check | `rgt-vault crypto-audit` | AES-256-GCM, Argon2id 256 MiB, known-answer test, live probes: `Overall: PASS`. |
| 14:30 | Close | `rgt-vault verify-audit`; the "does not stop" list; questions | |

Left out on purpose: `rotate --target master` (not needed on a throw-away file-provider vault).

## Online variant: a real GitHub token

For an audience that wants the real thing: create a throw-away **fine-grained personal access token with no
repository access and no permissions** (it can still call `GET /user`), save it in a file with mode 0600,
and stage with it:

```bash
./stage.sh --online ./gh.pat       # the policy's destination becomes api.github.com
```

Then use `U=https://api.github.com` instead of `$RGT_DEMO_API_URL`. The secret can go only to
`api.github.com`; `$RGT_DEMO_OTHER_URL` is `https://example.org`, which the policy does not list. There is
no mock to count connections online, so the proof of the refusal is the server's answer
(`DestinationRefusedError ... HOST_NOT_LISTED`), the `DESTINATION_REFUSED` audit row
(`rgt-vault audit --action DESTINATION_REFUSED`), the security event in `serve.log`, and the fact that the
refusal is instant (no DNS lookup, no handshake). `run-all.sh` and CI always use the offline mock.
Revoke the token after the demo, and delete `gh.pat` (a copy is kept at `$DEMO/upstream.token` until
`./teardown.sh --purge`).

## Fallbacks

| If this fails | Do this |
|---|---|
| The MCP client does not connect, or the tool call times out while waiting for approval | Use `use-github` in the agent pane and say "this is the HTTP call the MCP tool makes". Check `claude mcp list` and `./status.sh`. |
| The terminal approval prompt misbehaves | `rgt-vault requests list`, `requests approve <id> --totp-code <code>` (use `"$DEMO/bin/demotool" totp --secret-file "$DEMO/totp.secret"` if the phone is not at hand). The TUI also works, but `run-all.sh` does not exercise it: rehearse it. |
| The TOTP code is refused | Wait for the next 30-second step (a code is single use). Bad codes are counted (`attempt=1/5` in the audit); do not burn five. |
| An approval times out | The server denies it after its approval timeout (the demo sets 90 s) and the agent's command prints `approval timed out after 1m30s`. Say "it fails closed", and ask again. The CLI itself waits up to 2m10s (`--timeout`, or `RGT_VAULT_TIMEOUT`); a client timeout instead of the server's message means you set it lower. |
| `approve-next` says there are several pending requests, or "not confirmed" | Something is still waiting from an earlier beat: `rgt-vault requests list`, then `requests deny <id>` for the leftovers, or approve by id. |
| The mock or the server is gone | `./status.sh` says which. `./teardown.sh && ./stage.sh` (stage.sh replaces what it staged before, in the same `$DEMO`, and picks new random ports). |
| Ctrl-C while a `use` waits for approval | The command stops at once (exit 130, "the request may already have been decided: check `rgt-vault requests list`"); the server drops the request when the client disconnects, so nothing stays queued (`rgt-vault requests list` is empty). Ctrl-C at the `[y/N]` or TOTP prompt of `requests approve --latest` also exits 130 and approves nothing. |
| The server did not start / a port is taken | `./teardown.sh`, then `./stage.sh` again, or `DEMO_PORT=18765 ./stage.sh` to pin the server port. |
| Something is half-staged | `./teardown.sh --purge` and stage again; nothing outside `$DEMO` needs cleaning. |
| `run-all.sh` fails in CI | The failing line names the step; the last lines of the server log are printed. Run `./run-all.sh --keep` locally to keep the directory and its logs. |

## What not to claim (today)

- **Do not call the demo a hardened deployment.** Agent, operator and vault share one OS user here, and
  `env.sh` exports the paths of the key and database files (the "soft posture"). Containment of an agent
  that has a shell needs OS isolation, a different account, a container or a TPM. The demo shows the
  protocol, not the sandbox.
- **Do not say the token can only go to GitHub *unless the policy says so*.** The destination control is real
  (`destinations:` in the policy, enforced by default, refused before any connection) but it applies to the
  HTTP actions (`http_get_with_auth`, `http_post_with_auth`, `openai_chat`); `echo` sends nothing. A secret
  with no `destinations:` entry cannot be used with those actions at all (unless the server runs with the
  temporary `--destinations=warn`). It limits where **the vault** sends the credential, not what the
  receiving service does with it.
- **The approval screen shows who, which secret, why, the action and the host:port; it does not show the path or query.**
  The destination list is what stops a bad URL, not the human (a plausible host that is not on the secret's list is
  still refused, and a listed host that is wrong for the secret is still approved by a human who does not look
  closely). The demo shows the first case: the human approves, the vault refuses.
- **`lease` still returns plaintext.** A token with the `lease` scope (`token mint --scope agent,lease`),
  the operator's offline `get`, and the MCP tool `lease_secret` give the secret to the caller, by design.
  Say "an agent that only *uses* a secret never sees it", not "a secret never leaves the vault".
- **The file provider is weaker than the TPM or the OS keyring.** The master key sits in a file next to the
  vault; anyone who can read both files can decrypt. It is the right tool for CI, containers and a demo, and
  the wrong one to present as "hardware-protected".
- **"Verified with Claude Code" means: with the vault tools only.** See the MCP section. A session that also
  has Bash or Read in the same account can read the files.
- **`--totp-code` on the command line is for scripts.** It is visible in the process list. A person types
  the code at the prompt.
- **The mock proves the mechanics, not a real service.** CI never talks to GitHub. The code path is the
  same (https, bearer header, public host), but say "with a mock" if asked.
- **A decoy hides as well as the policy lets it.** A honeytoken never says "honeytoken" (RGT-555). For an agent
  the policy denies, it reads like any denial; for an agent the policy allows, it reads like a name that does
  not exist (404 on `use`/`lease`, a no-op on `revoke`). The one exception is `set`: a write cannot pretend,
  and answers 403. In this demo `intern-bot` has no rule in `aws`, so its decoy `use` reads like any denial.
  The honey *capability* answers like any unknown capability.
- **An allowed agent, purpose and host is allowed.** The vault limits the blast radius; it does not judge
  intent, so prompt injection that stays inside the policy stays inside the policy.
- **Do not show or claim:** policy `ttl` (not enforced), anything on Windows or macOS as tested here,
  anything the top-level README's "What is and is not guaranteed" list does not say, or "zero trust"/"hardware
  root of trust".
- **Python:** the Python line is end-of-life; this kit is the Go server only.

## Platforms

| OS | Status |
|---|---|
| Linux | Supported and run in CI (`demo (ubuntu-24.04)`). |
| macOS | Browser demo: in Docker (`console/run.sh` does this for you). Terminal demo: online variant only, because Go ignores `SSL_CERT_FILE` on macOS, so the server cannot trust the mock's certificate. Neither is run on a Mac in CI. |
| Windows | Browser demo: in Docker, or in WSL. Terminal demo: in WSL. CI runs the same container and scripts on Linux. |

## How CI runs it

`.github/workflows/demo.yml` runs `examples/demo/run-all.sh` (which plays `live.sh --auto`) and
`run-all.sh --full` on `ubuntu-24.04` for every change to `go/**` or `examples/demo/**`, plus `shellcheck`
and `go vet` for the helpers. Network: loopback only. It needs no secrets and has
`permissions: contents: read`. (The `demo (...)` check can be added to the required status checks once
branch protection is on.)
