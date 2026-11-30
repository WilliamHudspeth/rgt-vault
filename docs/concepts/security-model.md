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

Precedence: `SIGUSR2` clears only the in-memory freeze. It never lifts a freeze that the file still asserts; the
refused unfreeze is logged, audited as `VAULT_UNFREEZE_REFUSED` and sent as a security event. Removing the file
ends only the file's freeze: a freeze set by `SIGUSR1` stays until `SIGUSR2`. There is no HTTP or MCP endpoint
that unfreezes, so an agent cannot lift a freeze through the vault. Put the freeze file in a directory agents
cannot write to (an agent running as the same Unix user can send `SIGUSR2` or delete the file; run agents as a
different user).

While frozen:

* every vault operation and every agent call (REST, and MCP, which goes through REST: `use`, `lease`, set, list,
  fingerprint, revoke, policy simulate, capability execute and the capability/action listings, rotate, approve)
  is refused **after** authentication with `503 {"error":"VaultFrozen","detail":"the vault is frozen by the
  operator"}`; unauthenticated callers still get `401`, and the public `/healthz` does not reveal the state;
* the vault itself refuses every hooked operation (its hook reports frozen), as a second layer;
* requests waiting for operator approval (reads under `--require-approval`, operations under
  `--require-approval-for`) are denied when the freeze starts, nothing new is parked, and an approval that races
  the freeze is overridden; a secret leased just before the freeze is not handed out or sent to an action;
* the operator can still read and verify the audit log, list the (empty) approval queue and deny requests;
* `GET /healthz` with an audit or operator token shows `"frozen": true` and `"freeze_file"`; `rgt-vault status`
  prints `Frozen: true`; the TUI header shows `[FROZEN]`.

Every transition writes an audit row (`VAULT_FROZEN` with the reason and the number of pending approvals denied,
`VAULT_UNFROZEN`) and sends a security event to the log and the security webhook. The freeze file is polled
every second for these transitions; enforcement does not wait for the poll. In the TUI, `P` (after `y`) creates
the freeze file the server reports, when the TUI runs on the server's host.

## Blast Radius Reduction
A stolen capability token only authorizes one specific action, bound to specific parameters, for a limited time. A stolen token cannot be used to extract the underlying secret, and an agent with arbitrary code execution cannot dump the secret because it never crosses the vault boundary.
