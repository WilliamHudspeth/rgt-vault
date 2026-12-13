# Migration Guide: v0.2 → v0.3

Status: in-progress on the `audit-hook-layer` branch. Not merged.
This guide covers what changes for callers of the v0.2 vault and
how to move to the v0.3 capability model incrementally.

## TL;DR

- The v0.2 API still works. `lease_secret`, `set_secret`,
  `rotate_secret`, `revoke_secret`, and `execute` are
  unchanged in behavior. The `set_secret` docstring now carries
  a `.. deprecated::` directive.
- The new primary surface is `execute_capability`. New code
  should register a capability and call it. v0.2 callers can
  migrate one capability at a time.
- Hooks consulted on the v0.2 path still work; they see a
  `HookRequest` with `operation in {"read", "write", "rotate",
  "revoke", "list", "simulate"}`. Capability calls produce a
  different `operation="capability"` with additional fields.
  Hooks that only know about the v0.2 shape can either deny
  the new path (default) or be updated to branch on
  `req.is_capability`.
- The `soar` hook mode is **removed**. SOAR products integrate
  through `webhook` mode.
- A new `rgt_vault.token.HMACTokenVerifier` is the trust anchor
  for v2 capability tokens. Wire it into `VaultManager` and
  start minting tokens.

## Compatibility matrix

| v0.2 surface                           | v0.3 status                | Migration path |
| -------------------------------------- | -------------------------- | -------------- |
| `lease_secret(name, agent, ns, ...)`   | Deprecated, still works    | Move to `execute_capability("secrets.use", ...)` |
| `set_secret(name, value, ns, agent)`   | Deprecated, still works    | Operator-side config; not agent-facing |
| `rotate_secret()`                      | Unchanged                  | n/a |
| `execute(agent, ns, purpose, name, cb)`| Deprecated, still works    | Register a capability and call `execute_capability` |
| HTTP `POST /v1/secrets/{ns}/{name}/use`| Deprecated, still works    | HTTP `POST /v1/capabilities/execute` |
| HTTP `POST /v1/secrets` (set)          | Unchanged                  | Operator-side config; not agent-facing |
| `TwoFactorHook(mode="soar")`           | **Removed**                | Use `TwoFactorHook` (default) or `WebhookHook` |
| `hook_from_config({"mode": "soar"})`   | **Raises `ValidationError`** | Use `mode: "webhook"` and translate in the harness |
| `HookRequest(operation, agent, ns, purpose, secret_name, capability_token)` | Unchanged | New fields added; check `req.is_capability` |
| `CapabilityToken` (v1)                 | Unchanged (still issued by `TwoFactorHook.issue`) | Use `HMACTokenVerifier` for v2 |
| `TokenStore`, `load_or_create_token`   | Unchanged                  | n/a |

## Step-by-step: move one capability

The v0.3 model is opt-in. The v0.2 vault continues to serve
legacy callers while you migrate. The steps below are the
smallest possible change for one capability.

### 1. Add a capability handler

```python
# my_capabilities.py
from rgt_vault.capabilities import CapabilityRegistry


def _github_read_repo(payload, ctx):
    # ``ctx.vault`` is the VaultManager; ``ctx.agent_id`` is the
    # verified agent; ``ctx.token_id`` is the deterministic
    # token id (safe to log).
    repo = payload["repo"]
    # ... fetch repo contents, return the result ...
    return {"repo": repo, "ok": True}


registry = CapabilityRegistry()
registry.register(
    name="github.read_repo",
    handler=_github_read_repo,
    description="Read a repository's contents via the GitHub API.",
    supported_versions={1},
    params_schema=["repo"],
)
```

### 2. Wire the verifier and the registry

```python
import os
from rgt_vault.vault import VaultManager
from rgt_vault.token import HMACTokenVerifier
from rgt_vault.hook import OffHook  # or TwoFactorHook, WebhookHook
from my_capabilities import registry

vault = VaultManager(
    db_path="...",
    policy_yaml="...",
    master_provider=...,
    hook=OffHook(),
    token_verifier=HMACTokenVerifier(os.environ["RGT_VAULT_HARNESS_KEY"].encode()),
    capability_registry=registry,
)
```

### 3. Mint a v2 token from the harness

```python
from rgt_vault.token import HMACTokenVerifier

verifier = HMACTokenVerifier(shared_secret)
token = verifier.sign(
    agent_id="research-agent",
    capability="github.read_repo",
    capability_version=1,
    context_bindings={"repo": "org/research"},  # pin which repo
    ttl_seconds=300,
)
# Hand ``token`` to the agent.
```

### 4. The agent calls execute_capability

```python
result = vault.execute_capability(
    capability_name="github.read_repo",
    payload={"repo": "org/research"},
    agent_id="research-agent",
    capability_token=token,
    capability_version=1,
)
```

The vault verifies the token, checks the bindings, consults the
hook (if configured), looks up the handler, validates the payload
against the handler's `params_schema`, applies the rate limit, and
invokes `_github_read_repo(payload, ctx)`. The secret material
never crosses the vault boundary.

### 5. (Optional) Wire the hook for additional gating

```python
from rgt_vault.hook import TwoFactorHook

vault.hook = TwoFactorHook(shared_secret=shared_secret)
```

Now the hook gets consulted on every capability execution. The
hook sees `HookRequest(operation="capability", ...)` and can
branch on `req.is_capability` to apply per-capability policy.

## Step-by-step: migrate an existing v0.2 caller

A v0.2 caller that does:

```python
with vault.lease_secret("github_token", "agent-1", "default", "use it") as buf:
    requests.get(
        "https://api.github.com/repos/org/research", headers={"Authorization": f"Bearer {bytes(buf).decode()}"}
    )
```

becomes:

```python
# On the harness:
token = verifier.sign(
    agent_id="agent-1",
    capability="github.read_repo",
    capability_version=1,
    ttl_seconds=300,
)

# On the agent:
result = vault.execute_capability(
    capability_name="github.read_repo",
    payload={"repo": "org/research", "headers": {}},
    agent_id="agent-1",
    capability_token=token,
    capability_version=1,
)
```

The capability handler holds the secret material:

```python
def _github_read_repo(payload, ctx):
    repo = payload["repo"]
    extra_headers = payload.get("headers", {})
    # ctx.vault.lease_secret still works -- the secret leaves the
    # vault only to the handler, never to the agent.
    with ctx.vault.lease_secret("github_token", ctx.agent_id, "default", "github.read_repo") as buf:
        token_str = bytes(buf).decode()
        r = requests.get(
            f"https://api.github.com/repos/{repo}",
            headers={**extra_headers, "Authorization": f"Bearer {token_str}"},
        )
        return {"status": r.status_code, "body": r.text}
```

The agent never sees `buf`. The handler does, and the
zeroization guarantee on `lease_secret` still applies.

## Step-by-step: update a custom hook

A custom hook in v0.2 looked like:

```python
class MyHook(AuditHook):
    def consult(self, req: HookRequest) -> HookResponse:
        if req.operation == "read":
            return self._check_read(req)
        return HookResponse(decision=HookDecision.ALLOW)
```

In v0.3, the hook also sees capability requests. To opt in to
the new shape:

```python
class MyHook(AuditHook):
    def consult(self, req: HookRequest) -> HookResponse:
        if req.is_capability:
            return self._check_capability(req)
        if req.operation == "read":
            return self._check_read(req)
        return HookResponse(decision=HookDecision.ALLOW)

    def _check_capability(self, req):
        # req.capability, req.capability_version, req.payload,
        # req.token_metadata are all populated.
        ...
```

A v0.2 hook that ignores the new fields will continue to work
for legacy secret-access calls. On the capability path it will
see `operation="capability"` and may return ALLOW (default
behavior) or DENY (if the hook has policy that requires
recognition).

## Step-by-step: SOAR migration

If you previously ran `rgt-vault serve` with `--hook-mode soar`:

```
# v0.2 (no longer works):
$ rgt-vault serve --hook-mode soar --webhook-url https://shuffle.example.com/...

# v0.3 (works):
$ rgt-vault serve --hook-mode webhook --webhook-url https://my-front.example.com/...
```

The fronting service translates the SOAR's response shape to
the vault's expected JSON:

```json
{"decision": "allow"}     // or "deny" / "freeze"
```

If your SOAR (Shuffle, Tines, etc.) can be configured to
return this shape directly, you don't even need a fronting
service — just point the vault's webhook URL at the SOAR's
HTTP listener.

## Step-by-step: HTTP API migration

A v0.2 HTTP caller:

```
POST /v1/secrets/default/github_token/use
{
  "action": "http_get_with_auth",
  "agent": "agent-1",
  "purpose": "fetch repo",
  "params": {"url": "https://api.github.com/repos/org/research"}
}
```

becomes (v0.3):

```
POST /v1/capabilities/execute
{
  "capability": "github.read_repo",
  "agent_id": "agent-1",
  "capability_token": "<v2 token from the harness>",
  "payload": {"repo": "org/research"},
  "capability_version": 1
}
```

The HTTP status codes change shape; the new endpoint maps:

| Outcome                | v0.2  | v0.3  |
| ---------------------- | ----- | ----- |
| Bearer token invalid   | 401   | 401   |
| Capability name unknown| n/a   | 404   |
| Token signature fails  | 403   | 403   |
| Capability denied      | 403   | 403   |
| Handler raised         | 500   | 500 (sanitized) |
| Capability not found in registry | n/a | 404 |
| Capability version not supported | n/a | 400 |

## What to do if you can't migrate right now

Don't. The v0.2 API is fully supported in v0.3. Set the
`--hook-mode` to one of the four valid options (`off`, `log`,
`webhook`, `two_factor`) and continue using `lease_secret` /
`execute` exactly as before. The audit chain still verifies;
legacy secret-access audit rows and new capability audit rows
participate in the same hash chain.

When you're ready to migrate, start with one capability
(see "Step-by-step: move one capability" above), and expand
incrementally. The vault will be in a mixed state during
migration — some callers on the v0.2 path, some on v0.3 — and
that's fine; the v0.3 model is designed for that.

## Go server: capability tokens are single-use (batch H2, breaking)

`rgt-vault serve --harness-key-file ...` now wraps the token verifier in a replay guard. **A v2 capability
token is accepted once**, then refused until it expires (`403`, `CAPABILITY_DENIED` with reason
`token: TokenReplayError`, "capability token already used").

- **Who is affected:** any harness or agent that mints one token and reuses it for several
  `POST /v1/capabilities/execute` calls within its TTL. Those calls now fail from the second one on.
- **What to do:** mint a token per call. Two tokens with the same agent, capability, version, bindings
  and expiry second are the same token (the id is a hash of the claims), so add a context binding
  that differs per call (for example a request nonce that is also in the payload), or vary the TTL.
- **When it is consumed:** after the token's agent, capability, version and bindings matched the
  request. Presenting somebody else's token as your own does not burn it. A request that later fails
  (policy, rate limit, handler error) has still used the token: mint a new one to retry.
- **Limits:** the cache is in memory and holds 4096 live ids. It is emptied by a restart (keep TTLs
  short) and refuses new tokens when it is full of live ids, rather than evicting one.

## Go server v0.4.0: secrets need a destinations entry (RGT-523, breaking)

Before upgrading to v0.4.0: every secret used with `http_get_with_auth`,
`http_post_with_auth` or `openai_chat` needs an entry under `destinations:` in
the policy file (`ns/name: [host]` or `ns/*: [...]`), or its HTTP actions will
be refused with 403. Start the new version once and read the
`WARNING: destinations:` lines to find namespaces still missing.
`--destinations=warn` sends requests for secrets that have no entry while
logging and auditing them. It is removed in the next release and never
relaxes a secret that already has an entry. The Python line does not enforce
this list.

Three more changes in the same release can break a working setup (RGT-542, RGT-509):

- **Short and very long secrets stop working with the HTTP actions.** A secret with
  fewer than 16 non-whitespace bytes, or more than 8192 bytes, is refused by
  `http_get_with_auth`, `http_post_with_auth` and `openai_chat` before anything is
  sent. The server now scrubs the secret out of the upstream's response, and a short
  one cannot be protected: a host that reflects an agent-chosen body lets the agent
  test about a million guesses per request. Rotate it to a long random token. A PIN or
  short code above the floor is still unsafe with a reflecting host.
- **`--destinations=warn` stops at loopback.** Secrets without an entry are no longer
  sent to `localhost`, `127.0.0.0/8`, `::1` or to a name that resolves to loopback,
  even in warn mode (the audit shows a `NO_LIST outcome=sent` row and then a
  `LOOPBACK_NEEDS_ENTRY outcome=refused` row for such a request). Add an explicit
  `destinations:` entry (`ns/name: ["127.0.0.1:8080"]`) for a local service. The
  vault's own listen address is refused for every secret.
- Plain `http://` is accepted only to loopback (still needs `--allow-private-network`);
  any other `http://` URL is refused unless the library override is set.
- **Plain-http webhooks stop working (RGT-509).** The security webhook
  (`--security-webhook-url`, `RGT_VAULT_SECURITY_WEBHOOK_URL`) and the hook webhook
  (`webhook.url` of `hook: webhook`) now need `https://`, or `http://` to
  `localhost`/a loopback address. `serve` refuses to start with an error that names
  the setting; the CLI (`token mint` and friends) prints a warning and sends nothing.
  **Before upgrading:** (1) put the receiver behind TLS and change the URL to
  `https://` (a reverse proxy or the receiver's own certificate; the client
  verifies it); or (2) run the receiver on the same host and use `http://127.0.0.1:PORT`;
  or (3) only if neither is possible, accept the risk explicitly with
  `--security-webhook-allow-insecure-http` (CLI: `RGT_VAULT_SECURITY_WEBHOOK_ALLOW_INSECURE_HTTP=1`,
  hook: `webhook.allow_insecure_http: true`): events, agent names and the bearer
  token then cross the network in clear text. A URL that carries credentials
  (`https://user:pw@host/...`) is refused in every case (it used to be accepted):
  move the key into the path, or the bearer token setting. `allow_remote` /
  `--security-webhook-allow-remote` is unchanged and independent: it lets the
  webhook reach a non-loopback host, the new override lets it use plain http there.
  The warning for the override is logged at every start.

```yaml
rules:
  - effect: allow
    agent: coder
    namespace: github
    action: read
destinations:
  github/GITHUB_TOKEN: [api.github.com]
  openai/*: [api.openai.com]
```

A policy file that is a bare list of rules must first become a mapping with
`rules:` (the old list) and `destinations:`. Details:
[Destinations](policies.md#destinations-where-a-secret-may-be-sent-go-server-v040).
