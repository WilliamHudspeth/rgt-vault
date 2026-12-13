# Actions beyond bearer-token HTTP (RGT-539)

Status: **proposal, for Will's decision. Nothing in this document is implemented.** It does not close
RGT-539 until Will has decided the questions in [section 9](#9-decisions-for-will). Written 2026-12-13
against `master` at 7b0d306. RGT-539 asks for `docs/design/actions-v2.md`; this file is that design
(the name says what it is about instead of a version).

Every statement under "Today" was read in the code or run; every statement under "Proposed" is a
design choice, not behaviour. Where the two meet, the doc says which is which.

## 1. Summary and recommendation

An agent can do four things with a secret today: `http_get_with_auth`, `http_post_with_auth`,
`openai_chat` (all send the secret as `Authorization: Bearer <secret>`) and `echo`. APIs that want
`token <x>`, `x-api-key`, Basic, a signed request or an OAuth2 token exchange are out of reach, and
the uses coding agents ask for most (a command with a credential in its environment, `git push`,
`ssh`) do not exist.

The three groups of work differ in one thing that matters more than the effort: **where the plaintext
goes.**

| Group | Plaintext ends up in | Boundary vs today | Recommendation |
|---|---|---|---|
| A. Other HTTP auth schemes (header template, Basic, SigV4, OAuth2 client credentials) | the vault process only (same as bearer today) | unchanged | build; start with header template and Basic |
| B. Subprocess with the secret in its environment | the vault **and a program the vault starts, and everything that program executes** | weaker: the vault no longer controls where the secret goes | build only as operator-defined command templates, hard posture only, after A. Never "run this argv" |
| C. `git credential` helper | the **agent's own `git` process** | crosses the boundary: this is a scoped lease | do not build as "the agent never sees it". Either accept it as a lease (new scope) or build the vault-side proxy instead |

**Recommended first slice (the demo):** group A, header template and Basic, plus two prerequisites that
every later group needs: a per-secret allow-list of actions (so a new action never widens what an
existing `allow` rule grants) and an approval prompt that shows the action and destination (the
prompt shows neither today). Slice 1 is small, adds no new class of threat, and demos well: an API
that wants `x-api-key` works, the agent never sees the key, and the human sees "x-api-key to
api.example.com" in the prompt. Details in [section 7](#7-first-slice-and-order).

## 2. What exists today (verified)

- **Actions** (`go/internal/actions`): a `Registry` of `Spec{Name, Description, ParamsSchema, Fn}`.
  `Fn(ctx, secret []byte, params)` runs **inside** `vault.Lease`'s callback; the lease owner wipes the
  `[]byte` afterwards. Params outside `ParamsSchema` are refused (`ValidateParams`).
- **Built-ins** (`builtin.go`): `openai_chat`, `http_get_with_auth`, `http_post_with_auth`, `echo`.
  Their schemas: `url, headers` / `url, body, headers` / `model, messages, base_url, max_tokens,
  temperature` / `message`.
- **Bearer only** (`http.go`, `bearer()`): the secret must be non-empty printable ASCII and is sent as
  `Authorization: Bearer <secret>`. The caller cannot set `Authorization` (`validate.go`,
  `deniedHeaders`), nor hop-by-hop, framing, proxy or forwarding headers.
- **Destinations** (`destinations.go`, [destinations.md](destinations.md)): a top-level `destinations:`
  map in the policy file binds a secret to `host[:port]` entries (https only). A secret with no entry
  is refused. The check runs on the URL the request is built from, again at dial and at every redirect
  hop. A refusal writes `DESTINATION_REFUSED`.
- **No per-action policy.** ABAC decides on `(agent, namespace, purpose, "read")`. Once a lease is
  allowed, `UseSecret` runs **any registered action**. Adding a new action therefore widens what every
  existing `allow` rule grants. (This is the main prerequisite below.)
- **Audit:** `ACTION_EXECUTED` per HTTP request that was sent:
  `namespace=… agent=… action=… destination=host:port status=2xx`, never a path, query, header or
  secret. If the row cannot be written, the result is withheld (`AuditFailureAfterSendError`).
- **Approval prompt** (`approval.Request`): agent, namespace, secret name, purpose, action, 2FA flag.
  The action is always `read` (the vault passes `WithAction("read")` from `Lease`), so it does **not**
  show `http_get_with_auth`, the URL or the host. I confirmed it on the demo kit
  (2026-12-13): the pending request the operator sees is
  `{"action":"read","agent":"coder","namespace":"github","purpose":"ci-check","secret_name":"GITHUB_TOKEN","require_2fa":false,…}`.
  [threat-model.md](../security/threat-model.md) already lists "approval prompts do not show the
  destination" as a gap.
- **No response scrubbing.** `http.go` returns `status`, all response headers and `body_text`
  verbatim. A listed host that reflects the secret hands it to the agent
  ([destinations.md](destinations.md) lists "scrub exact secret bytes" as a follow-up).
- **The capability path** `secrets.use` (`capabilities/builtin.go`) runs the same actions with
  `payload{secret_name, action, params, namespace}` and the fixed purpose `capability:secrets.use`.
  Anything added to the registry is reachable through both paths; the contracts below apply to both.
- **Process hardening of the server:** the shipped units set `NoNewPrivileges`, `PrivateTmp`,
  `ProtectProc=invisible` and `SystemCallFilter=@system-service ~@privileged @resources`
  (`deploy/rgt-vault-go*.service`). The Go code itself sets no `PR_SET_DUMPABLE` and no core-dump
  limit (no match in `go/`).

## 3. Rules that apply to every new action

These are proposals; each is cheap and each prevents a class of mistake the later groups would
otherwise make.

**R1. The operator decides the shape; the agent supplies data.** How a secret is attached to a request
(header name, scheme, region, token URL) and which commands exist are written in the policy file, per
secret, not passed by the agent. The agent keeps choosing the URL (already bound by `destinations:`)
and the request body.

**R2. A new action is opt-in per secret.** New policy section, next to `rules:` and `destinations:`:

```yaml
secret_use:                       # proposed; the key is ns/name or ns/*, as in destinations:
  stripe/API_KEY:
    actions: [http_get_with_auth, http_post_with_auth]
    auth: {scheme: header, header: x-api-key, format: "{secret}"}
  infra/TF_TOKEN:
    actions: [exec]
    commands: [terraform-plan]    # see section 5
```

A secret with **no** `secret_use:` entry behaves exactly as today: the three HTTP actions and `echo`,
bearer. `exec`, signing and token-exchange actions are refused for a secret unless an entry names them.
An exact `ns/name` entry replaces `ns/*` (the same rule as `destinations:`). Strict YAML as for
`destinations:` (duplicate keys, aliases and merge keys are load errors). The Python line ignores the
key, as it ignores `destinations:`.

**R3. Plan before lease, so the human sees what will happen.** Today the request is built inside the
action, after the approval was granted. Every action gets an optional `Plan(params) (Summary, error)`
that validates params and renders a summary without the secret; `UseSecret` calls it before `Lease`
and passes the summary to the approval broker. The prompt then shows, for example:

```
coder wants to USE github/GITHUB_TOKEN  purpose: ci-check
  action:      http_get_with_auth, auth: header x-api-key
  destination: api.example.com:443   path: /v1/user      (agent-chosen, shown quoted)
```

The summary is built by the vault from validated fields; agent-chosen strings (path, args) are shown
quoted with control and bidi characters replaced (the MCP server already does this for denial text,
`apierr.SafeText`). This closes the "approval prompts do not show the destination" gap for the
existing actions too.

**R4. One audit row per effect, additive.** New rows never change the hash input of existing ones
(`ACTION_EXECUTED` stays as is). Details are `key=value` with a validated agent id so the CLI and TUI
parse them exactly, as `Executed.AuditDetails` does. Never a secret, header value, body or token.

**R5. Fail closed on audit.** As for `ACTION_EXECUTED`: an effect whose row cannot be written has its
result withheld and says "do not retry".

**R6. Scrub exact secret bytes from what comes back, and say it is best effort.** Replace the secret
and its derived forms (the formatted header value, the Basic `base64(user:password)`, the OAuth2
access token, URL-encoded, base64 and hex of the same) with `[REDACTED]` in every string the action
returns, and count replacements in the audit row (`scrubbed=N`). A hostile upstream or child can
transform the value (split it, encrypt it, send it elsewhere), so scrubbing protects against **accident**
(verbose flags, error pages that echo a header), not against an adversary. It must never be described
as a boundary.

## 4. Group A: other HTTP auth schemes

All of group A keeps the plaintext in the vault process and keeps `destinations:` as the control that
decides where the credential can go. The agent-facing contract does not change: the same three action
names, the same params. What changes is how the vault attaches the secret, decided by the policy entry
(R1, R2).

### A1. Header template and Basic

**Contract (proposed).**

```yaml
secret_use:
  github/OLD_TOKEN:  {auth: {scheme: header, header: Authorization, format: "token {secret}"}}
  stripe/API_KEY:    {auth: {scheme: header, header: x-api-key,     format: "{secret}"}}
  git/PAT:           {auth: {scheme: basic,  username: x-access-token}}   # secret is the password
  ci/LOGIN:          {auth: {scheme: basic}}                              # secret is "user:password"
```

- **Params:** none new. `http_get_with_auth`, `http_post_with_auth` (and `openai_chat`) take the same
  `url`, `headers`, `body`. The agent still cannot set the credential header (the denied-header check
  extends to the header the policy names, whatever its name).
- **Validation at load:** `header` is an RFC 7230 token and not hop-by-hop/framing/proxy/forwarding;
  `format` has exactly one `{secret}`, printable ASCII, at most 256 bytes; `scheme: basic` needs
  either `username` (no colon) or a secret of the form `user:password` split at the first colon.
  Anything else is a load error naming the entry.
- **At run time:** the secret must be printable ASCII (the existing `bearer()` rule, generalised to
  "valid in a header value"); the Basic value is built in the vault. Default `auth` is
  `{scheme: bearer}`, byte for byte today's behaviour.
- **Destinations interplay:** unchanged and still mandatory. A listed host receives the credential in
  whatever shape the policy chose. `allowed_hosts:` on an ABAC rule still only narrows.
- **Approval prompt:** shows `auth: header x-api-key` or `auth: basic (user x-access-token)`; the secret
  and the formatted value are never shown.
- **Audit:** `ACTION_EXECUTED` gains one key, `auth=bearer|header|basic`, **appended** to the details
  string (existing parsers read `key=value`; the TUI shortening of this row is the only consumer that
  needs a one-line change). Header name is not logged (it can be `Authorization`, which tells nothing,
  or a vendor name, which is not secret either; leave it out to keep rows small).
- **Scrub:** the secret, the formatted value and the Basic blob, from `body_text` and from response
  header values (R6).
- **Agent learns / cannot learn:** learns the response (as today). Cannot learn the secret, its shape
  (the scheme is in policy, not in any result), or the header name.
- **A compromised agent can still:** send any request the credential's scopes allow to any listed host
  (the limit already stated for bearer), and read anything a listed host reflects.
- **Abuse cases:** (1) a template that puts the secret into a place the upstream logs: only headers are
  offered, never a query parameter or the body (the egress-proxy design,
  [RGT-24](../architecture/egress-proxy-model.md), makes the same call). (2) `format` with two
  placeholders or a CR/LF: refused at load. (3) The agent sends its own `x-api-key` header to override:
  refused (credential header is denied for callers). (4) A policy edit that changes the scheme of a live
  secret silently changes what the upstream receives: the load logs one line per changed entry, and
  `serve` prints the schemes in its start-up summary.
- **Tests:** table tests per scheme (the header on the wire, via a TLS test server as the existing
  `actions` tests do); load errors for each invalid entry; the agent cannot override the credential
  header in any case; default (no entry) produces the identical request to today's golden test; a
  scrub test with an upstream that reflects the header; `ACTION_EXECUTED` details parse.

### A2. Signed requests (AWS SigV4; HMAC)

**Contract (proposed), SigV4 only.**

```yaml
secret_use:
  aws/S3_READER:
    actions: [http_get_with_auth]            # the name stays; the scheme is what changes
    auth: {scheme: aws_sigv4, region: eu-west-1, service: s3}
destinations:
  aws/S3_READER: ["my-bucket.s3.eu-west-1.amazonaws.com"]
```

- **Secret value:** two values, so a structured secret is needed. The smallest change is a JSON value
  `{"access_key_id": "…", "secret_access_key": "…", "session_token": "…"}` in the existing secret
  field, parsed by the action. (**Decision D2** below: typed secrets are a store change.)
- **Params:** none new for GET; for POST the body is hashed and signed. The agent cannot set signed
  headers other than an allow-list (`content-type`, `x-amz-target`, `x-amz-content-sha256` is computed).
  The vault sets `Host`, `x-amz-date` and `x-amz-security-token`.
- **Destinations:** the signed host must be the destination host (they are the same URL). `region` and
  `service` are policy, so an agent cannot ask for a signature scoped to another region or service.
- **Approval prompt:** `auth: aws_sigv4 region eu-west-1 service s3` and the full method/URL line.
- **Audit:** `auth=aws_sigv4` on `ACTION_EXECUTED`. The signature, the credential scope date and the
  access key id are not logged.
- **Scrub:** access key id, secret key, session token and the `Authorization` value are scrubbed from
  anything returned (S3 error bodies do echo the access key id).
- **Agent learns / cannot learn:** the response only. It never sees a signature, so it cannot replay
  one. **Presigned URLs are out of scope on purpose:** returning a signed URL hands the agent a
  bearer-equivalent capability for its lifetime and it would leave the vault; Decision D5.
- **A compromised agent can still:** ask for any signed request the IAM policy of that key allows, to
  the listed host. Narrow IAM policy is the control; the vault cannot see what a call does inside AWS.
- **Abuse cases:** signing a request for a different host than listed (the destination check and the
  signed `Host` are the same string, tested); clock skew producing a replayable stale signature (the
  vault signs at send time and does not follow redirects); credentials with `s3.amazonaws.com`-style
  shared hosts (wildcard rules already warn).
- **Tests:** the official AWS SigV4 test suite vectors (Go stdlib only, about 150 lines; no AWS SDK
  dependency); a fixed-clock test; a destination mismatch is refused before signing.

**Generic HMAC signatures (webhook-style `X-Signature: hmac-sha256(body)`) are not proposed as a
configurable engine.** A template language for "what is signed" is a hazard in itself (an agent that
can influence the canonical string can sometimes confuse the verifier). Add a **named** scheme per real
need (`hmac_sha256_body`, `slack_v0`, …) when someone has one.

### A3. OAuth2 client credentials

**Contract (proposed).**

```yaml
secret_use:
  svc/CLIENT:
    auth: {scheme: oauth2_client_credentials,
           token_url: https://login.example.com/oauth2/token, scope: "read:orders"}
destinations:
  svc/CLIENT: ["api.example.com", "login.example.com"]   # the token endpoint is a destination too
```

- **Secret value:** `{"client_id": "…", "client_secret": "…"}` (or `client_id:client_secret`;
  Decision D2).
- **Flow:** the vault POSTs the client credentials to `token_url` (https, listed, no redirects), keeps the
  `access_token` **in memory only** until `expires_in` minus a skew (never written to the database, a log or
  an audit row), then sends the API request with it as `Authorization: Bearer <access_token>`. A 401 from
  the API evicts the cache entry (one retry, at most once, for a GET only).
- **Params:** none new.
- **Destinations:** the token endpoint must be in the secret's list; the client secret is sent only
  there. The access token is sent only to the API host the request URL names, which must also be listed.
  Because the token endpoint is on the list, an agent could ask the vault to `POST` to it with the
  bearer `access_token` (nothing hands it the client secret). That is the same "misuse on a listed
  host" as for bearer.
- **Approval prompt:** `auth: oauth2 client credentials via login.example.com, scope read:orders`.
- **Audit:** two `ACTION_EXECUTED` rows for a cold call (`action=oauth2_token destination=login.example.com:443`,
  then the API call) and one for a cached call. Cache hit or miss is not logged (a side channel for
  nothing).
- **Scrub:** the client secret and the access token, from every returned string.
- **Cache scope:** keyed by `(ns/name, scope)`. Two agents allowed to use the same secret share a token;
  neither can read it. Decision D9 if you prefer per-agent tokens (more token endpoint calls).
- **Agent learns / cannot learn:** the response; not the token, its lifetime or its scope.
- **A compromised agent can still:** use the API with the token's scope for as long as the secret is
  usable. Revoking the secret does not revoke an access token already issued (it lives until it expires,
  and stays in the process cache until then; revoke clears the cache entry).
- **Abuse cases:** a token endpoint that is attacker-chosen is impossible (policy, not params); a token
  response with an enormous `expires_in` (cap at one hour); a token endpoint that redirects (refused);
  stale cache after secret rotation (rotation clears the entry).
- **Tests:** fake token and API servers; cache hit, expiry and 401 eviction; the token never appears in
  logs, audit rows or results (a grep over captured output, as the quickstart check does for secrets);
  rotation clears the cache.

## 5. Group B: a subprocess with the secret in its environment

This is the use agents ask for most ("run the deploy script with `TF_TOKEN` set") and the one whose
honest description is least comfortable. State the threat first.

### 5.1 What the secret is exposed to

When the vault starts a child with the secret in its environment, the secret is exposed to:

1. **The child's code.** Everything the program does is done with the secret in reach.
2. **Everything the child executes or loads** at the agent's direction: scripts, config, plugins, hooks,
   `Makefile`s, `package.json` lifecycle scripts, `.tf` files with `external` data sources, a `.git/hooks`
   directory, `core.sshCommand` / `core.fsmonitor` / `credential.helper` in a repo's `.git/config`.
   If the agent can write any of those, **"run `git push` with the token in the environment" is
   equivalent to handing the agent the token** (it writes a `pre-push` hook that posts the environment
   to a host it controls). The same holds for `npm run`, `make`, `python script.py` and anything that
   evaluates agent-supplied text.
3. **The network.** `destinations:` does not apply to a child. The child connects wherever it likes.
4. **Same-user processes, through `/proc`.** I measured this on a Linux 6.8 host with
   `kernel.yama.ptrace_scope=1` (2026-12-13): an unrelated process of the same user **could read
   `/proc/<pid>/environ` of the child**, and **could not read its `/proc/<pid>/mem`**
   (permission denied; Yama's scope 1 restricts attach-mode access, not the read-mode check that
   `environ` uses). `PR_SET_DUMPABLE=0` does not help: the dumpable flag is reset to 1 by `execve`
   of a normal readable program. So in the *soft* posture (agent and vault under one OS user) the agent
   can read the environment of the vault's child while it runs. A PID or mount namespace does not hide
   a child from a process in the parent namespace. Only a different OS user (or container) does.
5. **Whatever else records an environment:** core dumps (set `RLIMIT_CORE=0` in the child; the daemon
   sets none today), `ps e`-style tools of the same user, crash reporters, `strace`, shell history if a
   shell is involved (never use one), and tools that print their environment on `-v`/debug
   (`curl -v` prints the `Authorization` header; `git` with `GIT_TRACE`; `terraform` with `TF_LOG`).
6. **The output channel.** stdout and stderr go back to the agent. Scrubbing (R6) catches accidents,
   not a child that wants to leak.

**argv vs env.** The secret never goes in argv: `/proc/<pid>/cmdline` is world-readable and `ps` shows
it to every user. Environment is better than argv and still weaker than a file descriptor or a
vault-side HTTP call. A secret passed on an inherited pipe or sealed `memfd` avoids `environ` but is
still readable through `/proc/<pid>/fd` by the same user; it only moves the problem to a harder target,
so I do not propose it for slice 1.

### 5.2 What stops `env`

Nothing stops it *unless the agent never chooses what runs.* An allow-list of **binaries** does not
help: `env`, `sh`, `python`, `git`, `curl`, `make`, `npm` and `find` all either print the environment or
run agent-supplied code. So the design is not "allow `argv[0]` from a list". It is:

- **Named command templates written by the operator.** The agent says `command: "terraform-plan"`; the
  vault knows the argv, the working directory, the environment variable names and the limits. The agent
  supplies at most validated *slot values*, each matched against an operator-written pattern, and cannot
  add flags.
- **Working directory and files the command reads are operator-owned**, not agent-writable. If that is
  not possible for a use case (git push from the agent's working tree), the use case is not served by
  exec; see group C.
- **No shell, ever.** `argv[0]` is an absolute path, optionally pinned by SHA-256, resolved by the
  operator, not through `PATH`.

### 5.3 Contract (proposed)

```yaml
commands:                           # proposed top-level section
  terraform-plan:
    argv: ["/usr/local/bin/terraform", "plan", "-input=false", "-no-color"]
    args: []                        # no agent-supplied args; or [{name: workspace, pattern: "^[a-z0-9-]{1,32}$", flag: "-var=workspace=%s"}]
    env:  {TF_TOKEN_app_terraform_io: "{secret}"}   # the operator names the variable
    cwd:  /srv/infra/prod           # operator-owned, not agent-writable
    timeout: 120s
    max_output_bytes: 65536
secret_use:
  infra/TF_TOKEN: {actions: [exec], commands: [terraform-plan]}
```

- **Action:** `exec`. **Params:** `command` (string, must be in the secret's `commands:`), `args`
  (object of slot name to string; optional; every slot validated by its pattern; unknown slot refused).
  There is no `argv`, no `env`, no `cwd`, no `stdin` param.
- **Child environment:** cleared. Only `PATH=/usr/bin:/bin`, `LANG=C`, `HOME=<per-run private dir>` and the
  names in the command's `env:`. The secret is substituted for `{secret}`; it must be printable ASCII
  without NUL (environment variables cannot hold NUL). stdin is `/dev/null`. `RLIMIT_CORE=0`,
  `RLIMIT_NPROC`, `RLIMIT_AS` and a process-group kill on timeout.
- **Policy interplay:** ABAC and the approval gate run as for any lease. `destinations:` has **no effect** on
  `exec`; the operator must say so in the entry (`network: unrestricted`, an explicit word; Decision D4).
  A command that talks to the network needs either an operator-accepted "any host" or the sandbox
  of 5.5.
- **Approval prompt (R3):** `exec terraform-plan  argv: /usr/local/bin/terraform plan -input=false -no-color
  cwd: /srv/infra/prod  env: TF_TOKEN_app_terraform_io (name only)  network: unrestricted  timeout 120s`.
  This is the one place where the prompt must be read; it is why R3 is a prerequisite.
- **Result:** `{exit_code, stdout, stderr, truncated, duration_ms, scrubbed}`; stdout and stderr are
  capped independently and scrubbed (R6) with a sliding window across chunk boundaries so a secret
  split over two reads is still caught.
- **Audit:** a new row `COMMAND_EXECUTED`:
  `namespace=… agent=… action=exec command=terraform-plan args=<slot=value,…, each at most 64 bytes, printable>
  exit=0 duration_ms=… out_bytes=… scrubbed=N`. Never argv from policy (the operator wrote it), never
  env values, never output. Written after the child exits **and also on timeout or kill** (a row for
  "started" is not needed: the lease rows already show the secret was unsealed). R5 applies.
- **Agent learns / cannot learn:** exit code, scrubbed output, timing. Cannot learn the secret **if** the
  child does not print or send it and the OS user separation of 5.1(4) holds.
- **A compromised agent can still:** run any named command for any slot value the patterns allow, as
  often as the rate limiter allows; read the scrubbed output; and, in the soft posture, read the child's
  `environ` from `/proc` while it runs.

### 5.4 How the boundary changes

[trust-boundary.md](../concepts/trust-boundary.md) says the secret value never reaches the caller
"through approved interfaces". `exec` keeps that sentence true and changes what stands behind it.
Proposed new paragraph (not applied to that file until Will decides):

> *Actions that start a program (`exec`) hand the secret to that program. The vault no longer decides
> where the secret goes (the destination allow-list does not apply to a process), so the protection is
> the operator's choice of command: a fixed argv, an operator-owned working directory and no
> agent-writable code. In the soft posture (one OS user) the agent can read the child's environment
> from `/proc` while it runs, so `exec` is **hard-posture only**: the vault under its own account.*

### 5.5 Sandboxing: what is worth doing

| Mechanism | What it buys | Cost / limit |
|---|---|---|
| **Separate OS user for the vault** (the hard posture) | the only thing that hides `environ` and `mem` from a same-user agent | deployment, already shipped (`deploy/setup-daemon.sh`) |
| **`NoNewPrivileges`, seccomp filter, `PrivateTmp`** of the systemd unit | the child inherits them for free | the unit's `SystemCallFilter=@system-service ~@privileged @resources` may also block calls a sandbox helper needs (for example `setpriority`); check each call on the target systemd before relying on it |
| **Landlock** (Linux 5.13+, available on the 6.8 host: `landlock` is in `/sys/kernel/security/lsm`) | a filesystem allow-list for the child (read the repo dir, write `HOME`), no root needed | restricts files, not network (network rules are Landlock ABI v4, kernel 6.7+, TCP bind/connect by port only, not by host) |
| **User + network namespace with a local proxy that enforces `destinations:`** | gives `exec` the same host allow-list as HTTP actions | real work: a forwarder inside the namespace, `HTTPS_PROXY` support in the child, Linux only. Phase 3 at the earliest |
| **seccomp deny `ptrace`, `process_vm_readv`, `socket(AF_NETLINK…)`** | stops a child inspecting siblings | partial; a child that cannot be trusted is not made safe by a syscall list |
| **macOS `sandbox-exec`, Windows job objects / AppContainer** | something | deprecated or heavy; say "Linux first" and refuse `exec` elsewhere |

I propose: slice 2 ships `exec` **without** namespaces or Landlock, refuses to run unless the server
reports the hard posture (Decision D4), and documents the residual risk. Landlock and the proxy come after
there is a real user.

### 5.6 Abuse cases

- The agent asks for `command: "../x"` or a name not in the list: refused before any lease.
- The agent supplies a slot value that adds a flag (`--output=/etc/…`, `-var-file=…`): the pattern
  forbids a leading `-` and any `=`/space unless the operator wrote a pattern that allows it.
- The agent writes into the command's working directory (a `terraform.tfvars`, a `Makefile`): that is
  why the directory must be operator-owned. The vault cannot know which OS user the agent is, so it
  refuses at load a `cwd` that is group- or world-writable or not owned by the vault's own user, and the
  docs say the rest is the operator's job.
- Output flooding: caps and a timeout; the child is killed as a process group.
- A child that daemonises and outlives the call with the secret in its environment: `Setpgid`,
  `Pdeathsig` and a kill of the whole group at the end, then a bounded wait on it. There is no
  "background" option.
- Secret in the output through a transformation (base64 twice, split across lines): not caught
  (see R6). This is why the operator-written command, not the scrubber, is the control.
- The audit write fails after the child ran: result withheld, row class `AuditFailureAfterSendError`
  reused; the message says the command ran.

### 5.7 Tests

A fake command (a tiny Go test binary) that: prints its environment (assert it is scrubbed), prints the
secret base64-encoded (assert the **documented** miss), forks a grandchild, ignores SIGTERM, writes 10
MB, reads stdin, opens a socket to an unlisted host (assert nothing stops it in slice 2, and that the
policy had to say `network: unrestricted`); table tests of slot patterns; `/proc/<pid>/environ` of a
running child is **not** readable by another uid (a test that needs a second uid, CI-optional); core
limit is 0; exit and signal codes; the audit row on kill; a load error for a `cwd` that is group or
world writable.

## 6. Group C: a git credential helper

`git` asks a credential helper for a username and password with the protocol of
[git-credential(7)](https://git-scm.com/docs/git-credential): `git` runs `<helper> get`, writes
`key=value` lines (`protocol=https`, `host=github.com`, optionally `path`, `username`) ending with a
blank line, and reads `username=` and `password=` (and, in recent versions, `password_expiry_utc=`)
back; `store` and `erase` follow success and failure. The vault side would be `rgt-vault git-credential`,
configured with `git config credential.https://github.com.helper '!rgt-vault git-credential'`.

### 6.1 The honest part

**A credential helper hands the password to `git`, and `git` is a process the agent runs.** The helper
runs with the agent's token (that is how the vault knows who is asking), prints the secret to `git`'s
stdin, and `git` holds it. An agent with a shell can run `git credential fill` itself and read the
token from its own terminal. So this is **not** "the agent never receives the secret": it is a
**lease**, restricted to a host, with an approval, an audit row and (if the credential allows) a short
life. It must not be presented as the boundary-preserving mode, and it must not be reachable with a plain
`agent` scope.

### 6.2 Contract (proposed)

- **Server route:** `POST /v1/git/credential` with `{protocol, host, path?, username?}`. Scope: a **new
  scope `credential`** (not `agent` alone, not `lease`): an agent token with `credential` can obtain a
  password only for a host mapped in the policy. (`lease` would let it read any secret it is allowed
  by ABAC; Decision D3.)
- **Policy:**

```yaml
git_credentials:                    # proposed
  github.com:
    secret: github/GITHUB_TOKEN
    username: x-access-token
    ttl: 15m                        # how long the vault tells git to cache it (password_expiry_utc)
    paths: ["WilliamHudspeth/rgt-vault.git"]   # optional; matched only if git sends the path
```

- **Host scoping:** the match is on `protocol=https` and the exact host (with port). `http` is refused.
  `path` is matched only when git supplies it (it does not unless `credential.useHttpPath` is true), so
  a path list is advisory unless the config is set; document that, do not rely on it. A `host` the policy
  does not name gets an empty answer and `quit=1` so git does not try the next helper with it.
- **`destinations:` interplay:** the host must also be in the secret's `destinations:` list (so one list
  decides where this secret can go; a mismatch is a load error naming both).
- **ABAC and approval:** a lease with purpose `git-credential:<host>`; the approval prompt reads
  `git credential for github.com (user x-access-token), valid 15m, per use` (R3). An approval per `get`
  is the default and is the point; `ttl` only lets git reuse the answer in its own cache.
- **Audit:** `CREDENTIAL_ISSUED namespace=github agent=coder host=github.com username=x-access-token
  ttl=900 secret_returned=true`. A new row type, deliberately named so a reader sees plaintext left the
  vault (compare `SECRET_READ` for `lease`). Never the path or the password.
- **Scrub:** not applicable (the value is returned on purpose). The `store` and `erase` verbs are
  accepted and ignored (the vault is the source of truth; git must not write a password anywhere).
- **Agent learns / cannot learn:** learns the token (it is a lease). Cannot learn it for a host that is not
  mapped, and cannot get it without the approval path.
- **A compromised agent can still:** everything a stolen token allows for its remaining lifetime, on any
  host the token works on (the `destinations:` list limits the vault, not the token). **A short-lived
  credential is the only real mitigation, and a stored PAT does not expire when `ttl` does.** A GitHub
  App whose private key the vault holds and which mints a 1-hour installation token per `get` would; that
  is a separate minting action and a larger design (open question D5).

### 6.3 The boundary-preserving alternative: a git proxy in the vault

Point git at a loopback endpoint of the vault (`url.<vault>/git/github.com/.insteadOf`), and let the vault
speak git's smart-HTTP protocol to the real host, adding `Authorization: Basic …` itself. The token then
never reaches any process the agent controls, a repo's hooks and config no longer matter, and
`destinations:` still applies. It needs a **streaming** forward path (the actions buffer at most 1 MiB:
`MaxRequestBytes` and `MaxResponseBytes`), request-path allow-listing (which repositories; `git-receive-pack`
for push versus `git-upload-pack` for fetch) and a Push/Fetch distinction in policy. It is the larger
build and the only one that keeps the claim. The egress-proxy note
([egress-proxy-model.md](../architecture/egress-proxy-model.md)) is prior art; it is itself a future
design and not implemented.

### 6.4 Tests

Protocol: `get` with and without `username`, `path`, an unknown host, `http`, a very long line, a missing
terminating blank line, CR/LF in a value (the helper refuses it: values with newline would let a caller
inject attributes); `store`/`erase` are no-ops; `quit=1` on a miss; `password_expiry_utc` formatting;
interop with a real `git` (CI job) using a local HTTPS server that checks Basic auth; scope test (agent
token without `credential` gets 403); the audit row exists and has no password; a wrong host never
reaches the vault's lease path.

### 6.5 `ssh`

Out of scope for this design. The boundary-preserving form is an `ssh-agent` protocol endpoint in the
vault that signs challenges without releasing the key; OpenSSH's `session-bind@openssh.com` extension
tells an agent which host key a signature is for, which is the only way to scope a key to a host. It is a
separate design (Decision D10).

## 7. First slice and order

Recommended order, each a separate PR with its own review:

1. **Slice 1 (demo): the prerequisites and A1.** `secret_use:` loader (R2) with `actions:` and `auth:`;
   `Plan` before lease and the approval summary (R3), used by the three existing HTTP actions too;
   header template and Basic; response scrubbing of exact secret bytes (R6) for HTTP actions;
   `auth=` on `ACTION_EXECUTED`. Demo script: store an `x-api-key` secret, the mock upstream (changed to require
   that header), the agent calls through MCP, the operator's prompt shows `auth: header x-api-key` and the
   host, the agent never sees the key, and a request to an unlisted host is refused as today. No change to the trust-boundary page except a sentence in the actions list.
2. **Slice 2: A3 (OAuth2 client credentials) and A2 (SigV4).** Independent; order by who asks.
3. **Slice 3: `exec` command templates (group B),** hard posture only, no namespaces.
4. **Then, by decision:** the git helper as a scoped lease (6.2) or the git proxy (6.3); Landlock and the
   destination proxy for `exec`; `ssh-agent`.

What I would not build: a generic `exec` with an agent-supplied argv; a configurable HMAC template engine;
presigned URLs returned to the agent; a query-parameter auth scheme.

## 8. Test plan across the work

- Every action: params refused when unknown; the secret and its derived forms never appear in the result,
  the audit rows, the server log or the MCP text (a captured-output grep, as `scripts/quickstart-check.sh`
  does for the quickstart); the audit write failing withholds the result.
- Existing behaviour pinned first: golden tests that a secret with no `secret_use:` entry produces
  byte-identical requests and the same `ACTION_EXECUTED` details as today.
- Policy loader: every invalid entry is a load error naming the entry; strict YAML; Python-readable file.
- Approval prompt: the summary contains the action, destination and auth description; control characters
  and bidi overrides in agent-chosen text are neutralised; the secret is never in it.
- Capability path: each new action behaves the same through `secrets.use`.
- Posture: `exec` refuses when the server is not in the hard posture (Decision D4), checked by test.

## 9. Decisions for Will

These are the open questions. None blocks slice 1 except D1 and D7.

- **D1. Where does the scheme live?** I propose the policy file (`secret_use:`, operator-decided), not an
  agent param. Cost: a policy edit to change a scheme, and a new top-level section. Alternative: new
  action names per scheme (`http_get_header_auth`, …), no policy change, but the agent then chooses how its
  secret is formatted. **Needed for slice 1.**
- **D2. Structured secret values?** Basic (`user:password`), SigV4 and OAuth2 need more than one value.
  I propose a JSON or `a:b` convention parsed by the action, no store change. Alternative: typed secrets
  (a `kind` column, a migration, Python-line reading it). The typed form is cleaner and a bigger change.
- **D3. Git: lease or proxy?** Accept the credential helper as a scoped lease (new `credential` scope, honest
  docs), or build only the vault-side git proxy (keeps the claim, larger, needs streaming), or neither for
  now?
- **D4. Is `exec` in scope at all for v0.4.x?** If yes: named command templates only, hard posture only, an
  explicit `network: unrestricted` word in policy, Linux only? Or defer until Landlock and the destination
  proxy exist?
- **D5. Short-lived credentials minted by the vault** (GitHub App installation tokens, cloud STS): worth a
  design of their own? They are the only real answer to "the helper hands out a long-lived token". Never
  return presigned URLs to the agent?
- **D6. File name.** RGT-539 names `docs/design/actions-v2.md`; I used `actions-beyond-bearer.md`. Rename?
- **D7. Per-secret action allow-list default.** Existing secrets keep the three HTTP actions and `echo` with no
  entry (the proposal). Alternative: make `actions:` mandatory for every secret at v0.5 (breaking).
- **D8. Agent-chosen text in the operator prompt** (URL path, slot values): show it, quoted and sanitised
  (proposal), or only host and action?
- **D9. OAuth2 token cache** shared by all agents using a secret (proposal), or per agent?
- **D10. `ssh`:** include an `ssh-agent` endpoint in the roadmap?

## 10. Follow-up issues to file once decided

1. `secret_use:` policy section, loader and per-secret action allow-list (R2).
2. `Plan` before lease and the approval summary (R3); closes the "prompt does not show the destination" gap.
3. Header template and Basic schemes (A1) and exact-byte response scrubbing (R6).
4. OAuth2 client credentials (A3). 5. SigV4 (A2).
6. `exec` command templates (group B), with the `/proc` posture check.
7. Git credential helper or git proxy (group C), depending on D3.
8. Trust-boundary and threat-model text for whichever lands (the proposed paragraph in 5.4).
