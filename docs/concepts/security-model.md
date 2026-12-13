# Security Model

The fundamental premise of the RGT Vault security model is **Zero Trust for Agents**.

## Never Trust the Agent
All authorization checks occur at the vault boundary. The vault does not trust:
* The agent's identity claim (verified via cryptographic token).
* The requested capability (must match the token).
* The payload parameters (validated against token bindings).

## Default Deny (Fail Closed)
The system fails closed under all error conditions:
* If no token verifier is configured.
* If a token is expired or invalid.
* If a webhook times out or denies the request.
* If the system is placed into a "freeze" state by an operator (see the kill switch below).

## Kill switch (freeze)
`rgt-vault serve` has an operator kill switch (RGT-540). The vault is **frozen while either source asserts it**:

* **The freeze file** (`serve --freeze-file PATH`, env `RGT_VAULT_FREEZE_FILE`) exists. Every request checks it
  with `lstat`, so creating the file takes effect on the next request. A dangling symlink counts as present, and
  so does any error other than "does not exist" (a permission error freezes: fail closed).
* **The in-memory freeze** is set: `SIGUSR1` sets it, `SIGUSR2` clears it (Unix only; on Windows use the file).
  `rgt-vault serve` starts capturing these signals in `main`, before it parses its flags or opens the vault, so a
  `SIGUSR1` sent while the vault is still opening is applied as soon as it is open. There is a short window at
  process start (measured at 2-5 ms) where a signal is not kept: before the Go runtime has started it takes the
  kernel's default action (the process ends), and after that but before `main` runs Go ignores it (the signal is
  **silently dropped**). Check `rgt-vault status` after a signal sent right after a start, or use the file. The signal freeze lives in memory only: **any restart lifts it** (including a systemd `Restart=`). Use
  the file for a durable freeze; a freeze file present at start-up makes `serve` start frozen (audited as
  `VAULT_FROZEN`, "frozen at start-up").
* Under a storm of `SIGUSR1`/`SIGUSR2`, POSIX may coalesce signals, so the end state is not defined; a single
  `SIGUSR1` sent afterwards always freezes.

Precedence: `SIGUSR2` clears only the in-memory freeze. It never lifts a freeze that the file still asserts; the
refused unfreeze is logged, audited as `VAULT_UNFREEZE_REFUSED` and sent as a security event. Removing the file
ends only the file's freeze: a freeze set by `SIGUSR1` stays until `SIGUSR2`. There is no HTTP or MCP endpoint
that unfreezes, so an agent cannot lift a freeze through the vault.

**Where to put the freeze file.** A freeze file is durable only if its directory is. Do **not** use a systemd
`RuntimeDirectory=` (such as `/run/rgt-vault`): systemd removes it on every stop or restart, and `/run` is a tmpfs
that a reboot empties, so the freeze would silently end. Use a persistent, root-owned directory the operator
controls, for example `/etc/rgt-vault/freeze/` (`sudo install -d -o root -g root -m 0755 /etc/rgt-vault/freeze`,
then `--freeze-file /etc/rgt-vault/freeze/frozen`; freeze with `sudo touch /etc/rgt-vault/freeze/frozen`). The
server only needs to look the file up, so a read-only `/etc` (`ProtectSystem=strict`) is fine.

Checks at start-up:

* The directory must exist, or `serve` refuses to start (a typo would leave you unable to freeze).
* Symlinks in the directory part are resolved **once**, at start-up, and the server watches the resolved path; it
  logs that path. A link retargeted later cannot make the server look elsewhere. The last component is not
  resolved: any directory entry there, even a symlink, asserts the freeze.
* **Unix:** the resolved directory and its ancestors, and the directory holding any symlink on the way, must be
  owned by the server's user or root and not writable by group or others (a root-owned sticky ancestor such as
  `/tmp` is accepted). Otherwise `serve` refuses to start, because whoever can write there can delete or redirect
  the file and lift the freeze. `--allow-writable-freeze-dir` accepts it with a warning.
* **Windows (RGT-553):** the resolved directory and every ancestor must not be a reparse point (symlink,
  junction) and must be owned by the server's user, SYSTEM, Administrators or TrustedInstaller; the directory's ACL
  must not let any other account add files, delete files, delete or rename the directory, or change its ACL or
  owner, and no ancestor's ACL may let another account delete, rename or re-permission it (read access is fine).
  An entry that only applies to what is made in the directory later (inherit-only, object-inherit) counts when it
  grants delete, change-permissions or ownership, because the freeze file made later inherits it; a conditional
  allow entry counts as an allow entry; a drive root is refused; an existing freeze file's own ACL is checked; a `subst` or mapped drive is resolved to its real directory first (the server watches that path).
  Otherwise `serve` refuses to start; `--allow-writable-freeze-dir` accepts it with a warning. Make the directory with `icacls <dir> /inheritance:r /grant:r "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-18:(OI)(CI)F"`.

An agent running as the same Unix user as `serve` can still send `SIGUSR2` (which never lifts the file's freeze) or
delete the file: run agents as a different user.

While frozen:

* every vault operation and every agent call (REST, and MCP, which goes through REST: `use`, `lease`, set, list,
  fingerprint, revoke, policy simulate, capability execute and the capability/action listings, rotate, approve)
  is refused **after** authentication with `503 {"error":"VaultFrozen","detail":"the vault is frozen by the
  operator"}`; unauthenticated callers still get `401`, and the public `/healthz` does not reveal the state;
* the vault itself refuses every hooked operation (its hook reports frozen), as a second layer;
* requests waiting for operator approval (reads under `--require-approval`, operations under
  `--require-approval-for`) are denied when the freeze starts, nothing new is parked, and an approval that races
  the freeze is overridden; a secret leased just before the freeze is not handed out or sent to an action;
* a honeytoken still trips: a lease, use, fingerprint, set or revoke of a decoy while frozen writes the same
  `HONEYTOKEN_TRIGGERED` row as when not frozen (at most 100 per agent per hour; ordinary requests while frozen are
  charged to no rate limit) and
  sends a security event (at most one per token every 10 seconds, with the number suppressed); the caller gets the
  same 503 as for any other name;
* the operator can still read and verify the audit log, list the (empty) approval queue and deny requests;
* `GET /healthz` with an audit or operator token shows `"frozen": true` and `"freeze_file"` (so the freeze file's
  path is visible to every audit-scope token); `rgt-vault status`
  prints `Frozen: true`; the TUI header shows `[FROZEN]`.

Every transition writes an audit row (`VAULT_FROZEN` with the reason and the number of pending approvals denied,
`VAULT_UNFROZEN`) and sends a security event to the log and the security webhook. The freeze file is polled
every second for these transitions; enforcement does not wait for the poll, so a file freeze that lasts less than
the poll interval (1 s) is enforced for its duration but is **not audited**: no `VAULT_FROZEN`/`VAULT_UNFROZEN` row
and no security event (the requests it refused are still in the audit log as 503s). In the TUI, `P` (after `y`) creates
the freeze file the server reports, when the TUI runs on the server's host.

## Honeytokens: what trips the wire

A honeytoken is a decoy `(namespace, name)`. Touching one writes `HONEYTOKEN_TRIGGERED` (severity critical,
agent, namespace, purpose) **before** the policy is consulted, so a probe from a namespace the agent may not read
still trips it, and refuses the operation. Every vault entry point that takes a secret name was audited (RGT-548):

| Entry point (REST route) | Trips? | Why |
| --- | --- | --- |
| lease (`POST /v1/secrets/{ns}/{name}/lease`) | yes | reads the value |
| use (`POST /v1/secrets/{ns}/{name}/use`) | yes | leases the value server-side |
| capability `secrets.use` | yes | its lease goes through the same check |
| fingerprint (`GET /v1/secrets/{ns}/{name}`) | yes | confirms the name exists |
| set (`POST /v1/secrets`) | yes (RGT-548) | a probe of the name; nothing is stored under a decoy's name |
| revoke (`POST /v1/secrets/{ns}/{name}/revoke`) | yes (RGT-548) | a probe of the name; before, it answered `revoked ns/name` |
| list, policy simulate/explain, rotate, audit | no | take no secret name; a decoy is never listed (it has no row) |
| import / export | no | operator-only offline actions; `import` replaces the decoy list with the payload's |

Python tripped on lease and fingerprint only; revoke and set are Go-only additions (the Python line is frozen).
While the vault is frozen, the freeze gate records the same row for all five named routes before it answers 503; it reads
the whole request body to find the name, so the order of the JSON fields (a large `value` before `name`) cannot hide it.
With approval required (reads under `--require-approval`, or `--require-approval-for set|revoke`), a decoy is parked
in the operator's queue like any other name, so the wait cannot tell it apart; the wire trips first, and the
`requests list` entry (CLI, TUI, `GET /v1/requests`, operator scope only) is flagged as a decoy (`DECOY?` / `decoy_unknown`
when the lookup itself failed, never listed as an ordinary name). After approval a
decoy `set` is refused (it stores nothing), a decoy `revoke` is a no-op, and a decoy lease or `use` is "not found".
Only an operation the policy would deny is refused without waiting, as for any name.

What the approval request shows (RGT-543): for an HTTP action, the action name and the destination `host:port`, computed by
the server from the URL the agent asked for with the same validation the action runs (so a URL the action would refuse is
shown as `<invalid>`), never the path, query or body. The fields are filtered again by the broker (a plain action name and
a plain host:port, else `<invalid>`) so that no agent-chosen text reaches the operator's terminal. They are shown for a
decoy name exactly as for a missing one.

A touch of a decoy writes the `HONEYTOKEN_TRIGGERED` audit row **and** raises a security event of the same name
(the `security event HONEYTOKEN_TRIGGERED` line in the serve log, and `--security-webhook`), at most one per agent
and decoy per 10 seconds, the rest counted in the next one (a fingerprint probe is attributed to the calling
agent). The webhook delivers it from a budget of its own (not the Critical one, which a decoy-touch flood must not use
up, and not the ordinary one, which a flood of other events would exhaust). The audit row alone is written by the offline CLI.

A decoy's answer is not an oracle (RGT-555). After tripping the wire the vault answers what the route would answer
if the decoy did not exist, with the same status, class, message and headers (only the incident id differs): for an
agent the policy denies, the route's own denial; for an agent the policy allows, the answer of a missing name
(`404 SecretNotFoundError` on lease, use, fingerprint and `secrets.use`; a `200` no-op on revoke, which revokes
nothing). A policy decision never depends on the secret's name, so answering a 403 to an allowed agent would have
singled the decoy out. **`set` is the exception**: a write cannot pretend, so it answers `403 PolicyDeniedError`
(the text of a denied write) and stores nothing; an agent the policy allows to write can tell a decoy by that.
A denied fingerprint probe of a decoy trips the wire too (before the 404). The time a hit takes is
within noise of the time a missing name or a plain denial takes: a single request tells them apart no better than
a coin flip (51-56% over 5,000 interleaved requests per case; `RGT_TIMING=1 go test -run TestHoneytokenTimingMeasurement`).

## Blast Radius Reduction
A stolen capability token only authorizes one specific action, bound to specific parameters, for a limited time. A stolen token cannot be used to extract the underlying secret, and an agent with arbitrary code execution cannot dump the secret because it never crosses the vault boundary.

What the freeze does **not** cover:

* the offline commands (`get --offline`, `export`, `import`, `honeytoken`, `status --offline`): they open the
  database directly with the master secret, need no server and are operator-only;
* in a gateway cutover (`cmd/gateway`), the Python backend: only the Go server is frozen;
* an action or capability that was already running when the freeze began: it runs to completion.
