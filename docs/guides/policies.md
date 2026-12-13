# Policies

Policies are YAML. Attributes default to `*` (match all). Matching is glob-style (`fnmatch`). **`deny` always wins over `allow`; with no matching `allow`, access is denied.**

```yaml
rules:
  # Block an entire namespace outright.
  - effect: deny
    namespace: production

  # An agent may read its own namespace...
  - effect: allow
    agent: research_agent
    namespace: openai
    action: read

  # ...but never for billing purposes.
  - effect: deny
    agent: research_agent
    purpose: billing

  # Admins can do anything.
  - effect: allow
    agent: admin
    namespace: "*"
    action: "*"
```

Rule keys are `effect`, `agent`, `namespace`, `purpose` and `action` (plus the top-level `destinations:` and
`honey_capabilities:` sections below). The Python line also read a per-rule `ttl` (a lease lifetime). The Go server
has no time-bound leases, so it **ignores `ttl`**: the key still parses, and `rgt-vault serve` logs a warning
("ttl is ignored by the Go server") when a rule sets it.


## Purposes used by capabilities (Go server)

A capability call (`POST /v1/capabilities/execute`) is authorized by the
capability token the harness minted for it. The policy is not asked whether the
agent may run the capability *by name*, with one exception (below). It is asked
when the capability's handler touches a secret.

`secrets.use` leases a secret for the agent, like `GET`/`lease`, with the action
`read` and a **fixed purpose, `capability:<name>`**: for `secrets.use` that is
`capability:secrets.use`. The agent cannot choose it. A rule that allows the
lease must therefore match that purpose:

```yaml
rules:
  # Lets coder use secrets in the github namespace through secrets.use.
  - effect: allow
    agent: coder
    namespace: github
    purpose: "capability:secrets.use"   # or "capability:*", or "*"
    action: read

  # No agent may use anything in production through any capability.
  - effect: deny
    namespace: production
    purpose: "capability:*"
```

A rule with `purpose: ci` or any other value does **not** apply to a capability
call, because the purpose sent is never `ci`. A rule with no `purpose` key (or
`"*"`) matches every capability, and so does `purpose: "capability:*"`.
`allowed_hosts` (see Destinations) narrows a capability's lease the same way, for
the rules that match this purpose.

If no rule allows the lease, `secrets.use` answers `403 PolicyDeniedError`
(this was a `500` before) and the message names the purpose to write:

```
capability 'secrets.use' was denied by policy: its secret access uses the purpose 'capability:secrets.use'; see docs/guides/policies.md (Purposes used by capabilities)
```

**One rule by name.** A `deny` rule whose `action` matches the capability name
(`action: secrets.use`, or `"*"`) and that covers every namespace and purpose
(no `namespace` or `purpose` key, or `"*"`) refuses the call before the handler
runs: `403 PolicyDeniedError`, audited as `CAPABILITY_DENIED` with the reason
`policy deny`. An `allow` rule with `action: <capability name>` does nothing.

**What the API answers when a capability handler refuses.**

| Cause | Status | `error` |
| --- | --- | --- |
| The policy denies the lease (or a hook or approval denies it) | 403 | `PolicyDeniedError` (for `secrets.use` the message names the purpose to write; any other capability gets "denied by policy") |
| The destination is not on the secret's list | 403 | `DestinationRefusedError` |
| A bad action parameter, or the SSRF guard refuses the URL (`http://`, private or internal address, credentials in the URL) | 422 | `ActionRejectedError` |
| A payload field of `secrets.use` is missing or has the wrong type (`secret_name`, `action`, `namespace`, `params`) | 400 | `ValidationError` (fixed text naming the field) |
| The named action or secret does not exist | 404 | `ActionNotFoundError`, `SecretNotFoundError` |
| The agent's rate limit is used up | 429 | `PermissionError` |
| The request was sent but its audit row could not be written | 500 | `AuditFailureAfterSendError` (fixed text: do not retry) |
| The handler failed (an upstream error, a panic, a DNS failure, a refusal after the request went out) | 500 | `ActionExecutionError` (the text is only logged) |

The HTTP actions answer the same way on `POST /v1/secrets/{namespace}/{name}/use`.

### `GET /v1/capabilities/list`

Lists the registered capabilities **the agent can run**, so a capability in the
list runs and one that is not, does not:

- a capability that leases no secret (`secrets.echo`) is listed for every agent
  unless a `deny` rule refuses it by name (above);
- `secrets.use` is listed only when the policy lets the agent lease under the
  purpose `capability:secrets.use` (action `read`). With `?namespace=ns` the
  answer is for that namespace. Without it, it is for at least one namespace:
  an `allow` rule for one named namespace counts when the policy allows that
  namespace (a `deny` for it removes it); an `allow` rule with a glob namespace
  (`*`, `team-*`) counts unless a `deny` rule with the same pattern, or one that
  covers every namespace, matches. A narrower `deny` inside a glob does not
  remove it. The lease still has the last word on each secret.

The `purpose` query parameter is accepted and checked, but it does not change the
answer, since a capability's purpose is fixed. The list does not say whether the
harness will mint a token: a token is still needed to run anything.


## Destinations: where a secret may be sent (Go server, v0.4.0)

The HTTP actions (`http_get_with_auth`, `http_post_with_auth`, `openai_chat`)
add the secret to an outbound request as `Authorization: Bearer …`. The agent
chooses the URL. Without a limit, an agent allowed to *use* a token could send
it to a host it controls. The `destinations:` section binds each secret to the
hosts it may be sent to. The Go server enforces it before any DNS lookup or
connection. Design: [docs/design/destinations.md](../design/destinations.md).

```yaml
rules:
  - effect: allow
    agent: coder
    namespace: github
    action: read
    # Optional: narrows (never widens) where secrets leased under this rule go.
    allowed_hosts: [api.github.com]

destinations:
  github/GITHUB_TOKEN: [api.github.com]          # one secret
  openai/*: [api.openai.com]                     # every secret in a namespace
  internal/DEPLOY_KEY:
    - "https://deploy.example.com:8443"
    - "*.ci.example.com"                         # exactly one extra label
  archive/OLD_KEY: []                            # may be sent nowhere
```

**Keys.** `namespace/name` for one secret, `namespace/*` for a namespace. An
exact entry replaces the namespace entry for that secret (they are not merged).

**Entries.** `host`, `host:port`, `https://host[:port]` or `*.domain[:port]`.
The default port is 443 and ports match exactly. Only https is ever sent.

- Host names are compared lower-case, with one trailing dot removed.
- Non-ASCII host names are refused: write IDNs in punycode (`xn--…`).
- `*.example.com` matches `api.example.com`, but neither `example.com` nor
  `a.b.example.com`.
- Wildcards are refused over public suffixes (`*.com`, `*.co.uk`,
  `*.com.au`) and over shared-hosting domains where anyone can get a name
  (`*.vercel.app`, `*.herokuapp.com`, `*.workers.dev`, `*.cloudfront.net`,
  `*.cloudfunctions.net`, `*.blogspot.com`, …). List the exact host instead
  (`myco.vercel.app` is fine). `*.github.io`, `*.gitlab.io` and
  `*.s3.amazonaws.com` load with a warning.
- IP addresses match only when listed exactly (`192.0.2.10`,
  `[2001:db8::1]:443`). IPv4-mapped IPv6 literals are refused.
- Userinfo, paths, queries, `http://`, port 0, duplicate keys, YAML aliases
  and `<<` merge keys under `destinations:`, and `null` or a scalar instead of
  a list are all start-up errors that name the key and the entry.

**Rules narrow.** When the allow rules that match the lease
(`agent`, `namespace`, `purpose`, action `read`) carry `allowed_hosts`, a
destination must be on the secret's list **and** on every one of those rule
lists. A rule list never adds a host. The agent chooses `purpose` on every
request, so a rule that names a specific purpose narrows only requests that
send that purpose: the agent can avoid it by sending another one. A rule
narrows reliably only when it matches whatever purpose is sent (no `purpose`
key, or `purpose: "*"`).

**Default: refused.** A secret with no entry (neither `ns/name` nor `ns/*`)
cannot be used with an HTTP action:

```
403 DestinationRefusedError
no destination is allowed for secret github/GITHUB_TOKEN: add it under "destinations:" in the policy file
```

Any other destination is refused with the `host:port` and a reason, for
example `destination evil.example:443 is not allowed for secret
github/GITHUB_TOKEN (HOST_NOT_LISTED)`. `echo` sends nothing and is not
checked.

**Audit and alerts.** Each refusal writes one `DESTINATION_REFUSED` audit row
(agent, secret name, `namespace=… action=… destination=host:port reason=…
mode=… outcome=sent|refused`; `sent` only for a secret without an entry in
warn mode) and raises a `DESTINATION_REFUSED` security event through the
server's notifier (log line, security webhook). Alerts are de-duplicated per
agent, secret, destination and reason per minute. Reasons: `NO_LIST`,
`HOST_NOT_LISTED`, `PORT_MISMATCH`, `IP_LITERAL`, `REDIRECT_OFF_LIST`,
`REDIRECT_CROSS_ORIGIN`. Paths, queries and headers are never logged.

**Redirects.** The server follows no redirects (a 3xx is an error). Embedders
that enable redirects get every hop re-checked against the same list, and a
hop to another origin is refused even when that origin is listed.

**Migration: `serve --destinations=warn`** (env `RGT_VAULT_DESTINATIONS`;
default `enforce`). Requests for secrets that have **no** entry are sent, after
a `DESTINATION_REFUSED` row with `mode=warn` has been written (no row, no
send). A secret that **has** an entry is enforced in both modes. The switch is
temporary and will be removed in the release after v0.4.0.

**Start-up lines.** `serve` logs the mode, then one `WARNING: destinations:`
line per namespace with secrets that have no entry. Once the vault holds
secrets, it also notes namespaces with `ns/name` entries that no stored
secret matches yet: harmless if you add the secret later, but a typo would
leave the real secret on the namespace entry (or none). The lines name
namespaces only.

**Policy files that are a bare list of rules** have nowhere to put
`destinations:`. Convert them to a mapping with `rules:` and `destinations:`.

The Python line ignores both keys (the file stays readable) and **does not
enforce destinations**.

### The request URL: https, or http to loopback (RGT-509)

The `url` of `http_get_with_auth` and `http_post_with_auth`, the `base_url` of
`openai_chat`, and every redirect hop must be `https://`, or `http://` to a
loopback host (`localhost`, `127.0.0.0/8`, `::1`), the same rule the client
applies to `--server`. Plain `http://` to any other host is refused (HTTP 422
`ActionRejectedError`, nothing sent) unless the operator sets the explicit override
(`actions.Config.AllowInsecureHTTP`, off by default and not a server flag). Other
schemes, userinfo in the URL, and numeric or IDN host forms are always refused.

- Loopback http still needs `--allow-private-network` to be dialled, and it needs a
  `destinations:` entry like any other host. `--destinations=warn` never relaxes a
  loopback destination: a secret without an entry is refused for `localhost`,
  `127.0.0.0/8` and `::1` even in warn mode.
- `localhost` is never looked up in DNS: it means `127.0.0.1` and `::1`, so a hosts
  file or resolver that maps it elsewhere cannot receive a clear-text credential.
- `actions.Config.OwnAddresses` (the server's own `host:port`) is refused as a
  destination, for the first request and every redirect hop (403
  `DestinationRefusedError`), so an agent cannot use a secret against the vault's own
  API over loopback. The library supports it; passing the listen address from `serve`
  is tracked with the follow-up below.
- **Webhook URLs: a validator exists, wiring is not done yet.**
  `netguard.CheckOutboundURL(url, allowInsecure)` is the check (https, or http to
  loopback, no userinfo, valid port). Nothing calls it yet: `hooks.NewWebhookHook`
  and `hooks.NewEventWebhook` still accept http to any host. The wiring is tracked
  in RGT-509, which stays open.

### Responses are scrubbed of the secret (RGT-542)

A listed host can still reflect the request back (an echo endpoint, a debug page,
an error page quoting the `Authorization` header), and the HTTP actions return the
response headers and `body_text` to the agent. The server therefore replaces every
occurrence of the leased secret in the response with the fixed marker `[REDACTED]`:

- **Where:** header values, header names, `content_type`, `body_text`, and the text of
  action errors (a refused redirect names the host the upstream chose, which can be
  the token). The destination-refusal audit rows and alerts carry the scrubbed host.
- **Forms:** raw (so `Bearer <secret>` becomes `Bearer [REDACTED]`), base64 (standard and
  URL alphabets, padded or not, at any offset inside a longer string, so HTTP Basic
  and MIME-wrapped base64 are found; also percent-encoded, as in a query string, and
  with PHP-style `\/`), hex, percent-encoding (including `encodeURIComponent`,
  every-byte `%XX`, either case, and one level of double encoding), JSON string
  escaping (`\/`, `<`, every character as `\u00XX`, JSON inside JSON), HTML
  entities, UTF-16LE and UTF-16BE text, and the secret broken by ASCII whitespace
  anywhere (header line folding, wrapped values). Matching ignores ASCII case.
- **Marker:** always `[REDACTED]`, whatever the secret's length, so the output does
  not reveal the length. Chunk boundaries of a streamed body cannot split a match: the
  body is read whole (up to `MaxResponseBytes` plus a fixed 32 KiB) and scrubbed as one
  buffer, then cut at the cap, so a secret that straddles the cap is replaced before
  the cut.
- **No oracle:** nothing about the secret decides where the cut falls, whether the
  result says `truncated`, or what it looks like, unless a COMPLETE form of the secret
  is present. An earlier version dropped a trailing partial match at the cap; that let
  an agent that controls what an echoing host returns recover the secret one byte at a
  time, and was removed. What an agent can still test is a whole guess of the secret,
  which is why a secret shorter than 8 bytes is refused with these actions (the action
  fails before anything is sent) and one longer than 4096 bytes is refused as a bearer
  token.
- **Compression:** the action sends `Accept-Encoding: identity` (a caller cannot set
  the header), and a response that arrives with any other `Content-Encoding` has its
  body withheld (`body_text` is empty and the result has `"body_withheld":
  "content-encoding"`): a compressed reflection cannot be scrubbed.
- **Reported:** the result gains `"redacted": true` and the `ACTION_EXECUTED` audit row
  ends with ` redacted=true`, only when a complete form was replaced. A response without
  the secret has neither, and is returned exactly as before. The flag does not say how
  often or where.
- **Limits:** this is a net for reflection, not a defence against a hostile
  destination. An upstream that encrypts, reverses, hex-encodes with separators
  (`73:6b:...`), inserts zero-width or non-breaking spaces, pads the secret with more
  than 32 KiB of whitespace, or splits it across two headers, or sends it somewhere
  else, is not caught; that is what the allow-list is for, so list only hosts you
  trust. The scrub is not constant time and does not try to be: its cost is a fixed
  number of linear passes over a bounded buffer, and the network latency dominates it.
