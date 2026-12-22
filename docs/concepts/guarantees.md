# What RGT Vault does and does not guarantee

The full version of the summary in the [README](../../README.md#what-is-and-is-not-guaranteed).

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
`execute_capability` and `list_capabilities` (see the [MCP guide](../guides/mcp.md)). Only
`execute_secret` and `execute_capability` keep the secret inside the vault; `lease_secret` returns it and is
refused unless the token has the `lease` scope.

The operator side: `rgt-vault requests list|approve|deny` (with an optional TOTP code per secret),
`rgt-vault audit` and `verify-audit`, `token mint|list|revoke|rotate`, `rotate`, `export` / `import`,
`honeytoken`, `simulate`, `crypto-audit` and `rgt-vault tui`. Every command and flag is in the
[CLI reference](../guides/cli.md).

## What is and is not guaranteed

The honest version, in full, is [Trust boundary](trust-boundary.md) and the
[threat model](../security/threat-model.md). In short:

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
  [policies](../guides/policies.md).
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
  [How it works](security-model.md#kill-switch-freeze).
- **Honeytokens and honey capabilities.** Decoy names nobody legitimate asks for; touching one is refused and
  raises a critical audit row and security event.

**What it does not guarantee**

- **The audit log is tamper-evident, not tamper-proof.** Each row's SHA-256 hash includes the previous row's,
  and `verify-audit` reports `TAMPERED` (exit 2) when a row was edited, inserted or removed from the middle
  by someone who did not also rewrite the chain. The hashes are not keyed or signed and the chain head is
  not recorded anywhere outside the database (external anchoring is only planned, see
  [ADR-0003](../adr/ADR-0003-audit-chain-design.md)). So anyone who can write the vault's database or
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

## Platform support

The Go binary builds for Linux, macOS and Windows on amd64 and arm64
([`go/.goreleaser.yaml`](../../go/.goreleaser.yaml)). Release signing is not set up yet (the `signs:` block of that
file is commented out), so Windows SmartScreen or Smart App Control may block a downloaded binary: unblock the
file or build from source. Where the master key can live,
and what has actually been run (copied from the [providers guide](../guides/providers.md#platform-support),
which has the dates, hosts and caveats):

| Platform | `keyring` (OS keyring) | `file` (key file, `0600`) | `platform` (hardware or OS sealing) |
|---|---|---|---|
| **Linux desktop** | CI only (real gnome-keyring on ubuntu-24.04) | CI only | not applicable |
| **Linux server** (systemd) | does not work: no Secret Service | **verified** only as a systemd encrypted credential (host key, and sealed to a TPM 2.0 on one host); a plain `0600` key file is CI only | **TPM 2.0 verified** on one host (`deploy/verify-linux-service.sh`) |
| **Windows desktop** | reported working (Credential Manager); CI only | CI only | **DPAPI verified** on a Windows 11 VM |
| **Windows service** (SYSTEM task) | does not work: no logon session | CI only | **DPAPI verified**, survives a reboot ([guide](../guides/windows-service.md)) |
| **macOS** | **unverified** (live Keychain tests hang on hosted runners, RGT-507) | CI only | **unverified** (`provider seal macos` has never run on a Mac) |

"Verified" means someone ran the product by hand on that platform; "CI only" means the automated tests pass
on that OS's GitHub runner; "unverified" means neither. The quickstart and the demo kit are run in CI on Linux
only. If `init` says there is no OS keyring, set `RGT_VAULT_PROVIDER=file` as in the quick start. The file provider
refuses a key directory (or home directory) that other users can write to; `init` prints the `chmod 700 ...`
to run (for your home directory: `chmod go-w "$HOME"`), then run it again.
