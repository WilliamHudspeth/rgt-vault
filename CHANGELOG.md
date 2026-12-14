# Changelog
All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security
- **`serve` is not dumpable and refuses same-user memory reads on Linux (RGT-514, Go)**: before the vault is opened `serve` calls `prctl(PR_SET_DUMPABLE, 0)` and sets `RLIMIT_CORE` to 1, soft and hard (0 is not enough with a piped `core_pattern` such as apport). No core dump is written, and a process of the same user can no longer open `/proc/PID/mem` or `/proc/PID/environ` or `ptrace`-attach. The log says `memory hardening on: ...` at start. **Debugging (`dlv`, `gdb -p`, `strace -p`, `gcore`) needs the opt-out** `--no-memory-hardening` or `RGT_VAULT_NO_MEMORY_HARDENING=1`, logged as a `WARNING`. `deploy/rgt-vault-go.service` and `deploy/rgt-vault-go-file.service` gain `LimitCORE=1` (not 0: a piped `core_pattern` ignores 0) and `MemorySwapMax=0` (cgroup v2, systemd 232+); `scripts/lint_systemd_units.sh` requires both in a unit that runs `rgt-vault serve`. macOS (`PT_DENY_ATTACH`, deliberately not used) and Windows: not implemented, see docs/guides/security-hardening.md.
- **Secret intermediates are wiped (RGT-515, Go)**: `kdf.Derive` zeroes the Argon2id output, the 64-byte HKDF binding material and the expanded nonce before returning; the TOTP secret file, the harness HMAC key (and every `secfile.OpenSecret` read, master key file included, which now uses one buffer sized from the file instead of `io.ReadAll`) are read into one buffer, handed to the verifier as `[]byte` (`totp.NewReplayGuardedVerifierBytes`, `totp.DecodeSecretBytes`; the string forms stay) and wiped. `keychain.Wipe` and `providers.Wipe` became one helper, `internal/memwipe.Wipe`. No derived value, format or primitive changes (the Python vectors stay green). Go cannot promise more than "the buffers we own are zero": GC and stack copies, strings, and the argon2/hkdf/aes internals are out of reach; the docs say so.
- **One DEK copy and a cached AES-GCM cipher per DEK (RGT-517, Go)**: the vault no longer keeps its own copy of the DEK (the keychain manager's is the only one) and builds the AES-GCM cipher once per DEK (`crypto.Cipher`, safe for concurrent use) instead of on every Encrypt/Decrypt (the stdlib still leaves one garbage key schedule per build; see docs/guides/security-hardening.md). A DEK rotation and the stale-handle reload replace the cached cipher and wipe the old key; `Close` drops it. Per operation 2 allocations and about 1.3 KB less through the whole vault; `crypto.Cipher.Open` is about 3.4x faster than the package-level `Decrypt` (150 vs 520 ns for 256 bytes). The format is unchanged.
- **The TPM provider unseals into a tmpfs, not next to the sealed blobs (RGT-518, Go)**: `tpm2_unseal` wrote the plaintext master secret (and `tpm2_create` read it on `provider seal tpm` and `rotate`) in a directory beside the sealed blobs, usually a journaling or copy-on-write file system or an SSD, where overwrite-then-unlink does not guarantee the blocks are gone. The scratch directory is now a private 0700 `rgt-tpm-<random>` under `$XDG_RUNTIME_DIR` or `/dev/shm`, accepted only when it is a tmpfs (checked with `statfs`), ours or sticky, with `O_EXCL` 0600 files that are zeroed and removed on every path out, a panic included. It is not "never on disk": a tmpfs can be swapped out and the process keeps its own copy in memory (see `docs/guides/providers.md`). The owner holds an `flock` on `<dir>/.lock`; a `kill -9` leaves the directory, and the next unseal or seal removes it only when it can take that lock (so a live owner in another PID namespace sharing the tmpfs is never touched; a directory is unlinked, never zeroed first; a lockless one only after 24 hours). An all-zero unsealed secret is refused. With no usable tmpfs (and on every non-Linux system) it falls back to the old location with one `WARNING` line on stderr, or refuses when `VAULT_TPM_REQUIRE_TMPFS=1`, which `deploy/rgt-vault-go.service` now sets. The sealed blobs and `RotateMasterSecret`'s `.rgt-rotate-*` directory stay beside the old blobs for the atomic rename, and the `<priv>.rgt-installing` / `.rgt-installed` roll-back/forward protocol of RGT-562 is unchanged.
- **Capability-token key files are checked like every other secret (RGT-546, PR #72 follow-ups, Go)**: `serve --harness-key-file` (the v2 HMAC key) used a plain `os.ReadFile`, so a 0644 key was accepted while `captoken mint --hmac-key-file` refused it; it now goes through `secfile.OpenSecret` (owner, mode 0600 or stricter, one hard link, a directory chain only you or root can write to, at most 4 KiB; Windows: owner-only ACL). **Breaking for a key that was too open:** `chmod 600` it (Windows: `icacls FILE /inheritance:r /grant:r "%USERNAME%:F" /grant:r SYSTEM:F`). A public key (`--harness-pubkey-file`) is also refused when it, or the symlink it is named by, sits in a directory that group or others can write to (world-readable stays allowed). On Windows `captoken mint --key` now checks the private key's ACL (it checked nothing); the private key loader reads through `secfile.OpenSecret` on every OS, so its refusal text is secfile's (`accessible by group/other ... run chmod 600`), and a private key in a group-writable directory or with a second hard link is refused. An empty path in `--harness-pubkey-file` or `RGT_VAULT_HARNESS_PUBKEY_FILE` (a stray `:` / `;`) is a start-up error instead of being skipped. **Symlinks are checked at every hop** (`secfile.ResolveLinks`, also used by `secfile.OpenSecret`, so the master key, the HMAC key and the Ed25519 private key too): the folder a link lives in must pass the directory checks, because whoever can write there can re-point it (a directory link in a world-writable folder, or a middle hop of a chain, used to be accepted when the final target's folder was safe). A root-owned sticky folder, such as the root of a Kubernetes/Docker secret mount (mode 1777), is accepted for a link owned by root or you, and for a public key owned by root or you, so a mounted public key loads as before. **Containers:** a mounted HMAC or private key must be owned by the user that reads it with no group or other bits (a root-owned 0440 key with `fsGroup` is refused, deliberately): run as root with `defaultMode: 0400`, or copy it into a 0700 `emptyDir` with an init container; the refusal text says so, and the recipe is in docs/guides/providers.md (which also no longer claims that Kubernetes/Docker symlink chains "just work"). A systemd `LoadCredential=` HMAC key is accepted like the master credential, by `serve --harness-key-file` and by `captoken mint --hmac-key-file`; both read the key with one bound, `captoken.MaxHMACKeyFile` (4 KiB; a larger harness key file, which the old `os.ReadFile` accepted, is now refused). An unreadable key (EACCES, such as a root-owned 0400 secret mounted for a non-root server) gets the same container advice as an insecure one. `init --harness-key-file` and `captoken keygen --out-public` check the folder first and create nothing if `serve` or `mint` would refuse the key there (a group-writable folder under `umask 002`). The pre-write checks (`CheckDir`, `CheckCreatable`, and the folder check of `CreateSecret`/`ReplaceSecret`) now use the same per-link rule, and a folder that does not exist yet is judged by its nearest existing parent as a parent: a new folder under `/tmp` (root-owned, sticky) is accepted, one under a world-writable non-sticky folder is refused, and the refusal no longer tells you to `chmod` the shared parent. The orphan-temp cleanup matches exact names (`.<key>.tmp-` plus 16 hex digits), so a key named `master[12].key` cannot delete the temp file of `master1.key`; the public key file is opened `O_NOFOLLOW`. On Windows it is opened with `FILE_FLAG_OPEN_REPARSE_POINT` and a reparse point is refused. `captoken keygen` checks the public key folder with the same rule the loader applies when `serve` reads it back (a public key directly in a root-owned sticky folder such as `/tmp` is fine). `RGT_VAULT_HARNESS_PUBKEY_FILE` is checked for empty entries even when `--harness-pubkey-file` flags take precedence. A new folder is refused up front when its nearest existing parent is safe but not writable by you (`/newdir` under `/`), a sticky root-owned folder nested under another one is judged with its parents as ancestors, and only a real refusal is reported as insecure (a folder that vanishes mid-check is reported as what it is). The cleanup of leftovers beside the master key warns once, with what to do, when it cannot list the directory or remove a leftover; the "refusing to rotate: `.prev` exists" message says what is wrong with an unreadable or oversized `.prev.vault-id` instead of "missing".
- **Windows ACLs for the database, the log and the freeze directory; the DPAPI blob is checked on read (RGT-550, RGT-551, RGT-553, Go)**: (1) `vault.db`, `vault.db-wal`, `vault.db-shm` and the `--log-file` file get the protected owner+SYSTEM DACL the secret files have (SYSTEM and Administrators when the process runs as SYSTEM, so a service never locks the administrator out): a new file is created with it, an existing one is restricted whenever it is opened (set on the opened handle; a symlink, junction or hard link is refused, and on Unix `TightenFile` opens with `O_NOFOLLOW`), and a folder that `init`, the store, the log or `provider seal dpapi` creates is made owner-only with entries its files inherit (SQLite creates `-wal` and `-shm` lazily). A folder that already exists is not touched. New `secfile.TightenFile`, `TightenDir`, `MkdirAllPrivate`, `CreateEmpty` and `RepairACL` (the logic of `servecmd`'s token tightening moved there). Upgrade note: an account that read `vault.db` only through the folder's ACL loses access, and a `vault.db` owned by an ordinary account makes a `SYSTEM` `serve` refuse to start until an elevated prompt runs `takeown /a /f`. (2) **Breaking for Windows installs: `--provider platform` reads `sealed.bin` through `secfile.OpenSecret`, and a blob whose owner or ACL names an account other than the one running `serve`, SYSTEM or Administrators is refused**, since the machine-scope seal lets that account unseal it. **Every existing install that runs `serve` as SYSTEM (the scheduled task of docs/guides/windows-service.md) is affected**: `provider seal dpapi` run from an elevated prompt writes `you:(F) SYSTEM:(F)`, and for the SYSTEM task `you` is another account, so the task stops starting after the upgrade. Before upgrading (or to recover) run `rgt-vault provider repair-acl --system-service <sealed.bin>` from an elevated prompt (`provider seal dpapi --system-service` does it for a new blob, and `deploy/windows/install-rgt-vault-task.ps1` now replaces the blob's ACL itself). `icacls /inheritance:r /grant:r` is not enough: it leaves the explicit entry of the sealing user; run `icacls <blob> /inheritance:r /grant:r '*S-1-5-18:F' '*S-1-5-32-544:F'` and then `icacls <blob> /remove:g <the account that sealed it>` (in that order: `/reset` first would let the blob inherit `Users:(RX)` for a moment). `--system-service` also makes Administrators the owner and therefore needs an elevated prompt (it fails, changing nothing, from any other). `RGT_VAULT_INSECURE_KEY_ACL=1` accepts the blob for diagnosis. (3) `serve --freeze-file` on Windows now checks the freeze directory and its ancestors (owner; no other account may add or delete files, delete or rename a folder, or change an ACL; an inherit-only entry that the freeze file would inherit counts; conditional allow entries count; a drive root is refused; an existing freeze file's own ACL is checked; a `subst` or mapped drive is resolved to the real directory first, so its real ancestors are the ones walked and watched) and refuses to start unless `--allow-writable-freeze-dir`; it used to refuse only reparse points. Verified with icacls output on the Windows 11 lab VM, including a scheduled task running as SYSTEM (docs/guides/windows-service.md).
- **The approval prompt shows the action and the destination host:port (RGT-543, Go)**: with `--require-approval`, an operator used to approve a `use` or `secrets.use` request seeing only `read`, without knowing where the secret would be sent. The broker request now carries `UseAction` (the registered action, e.g. `http_get_with_auth`) and `Destination` (the validated `host:port`, never the path, query or scheme), worked out by the server BEFORE the lease with the action's own URL validation (`actions.Registry.ApprovalDestination`; `Spec.Destination`); a URL the action would refuse is shown as `<invalid>` (the same guard and the refusal of the server's own addresses, RGT-509, that `send` applies before it dials; refusals that need the secret's length or a DNS answer happen after the approval and cannot be shown). `GET /v1/requests` adds `use_action` and `destination` (absent for a plain lease, set, rotate and revoke; `action` stays `read`), `rgt-vault requests approve|deny --latest` prints `runs:` and `destination:` lines (it used to say "destination: not part of the request"), `requests list` adds an `action -> host:port` column for HTTP actions only (every other line keeps its shape), and the TUI shows the same in the list, the confirmation and the 2FA prompt. The broker re-filters both fields at `Submit` (a plain action name and a plain host:port, else `<invalid>`) and the CLI and TUI encode them for the terminal again. The agent sees none of it; a decoy and a missing name give the same entry apart from the operator-only decoy flag (tests compare the entries). Tests fail without the change (server integration over `use`, `secrets.use`, plain lease, decoy vs missing; CLI prompt and list; TUI; broker choke point; destination derivation).
- **Honey capability follow-ups (RGT-520, Go)**: the first probe of each (agent, honey name) in a window always gets an audit row, whatever the agent's budget (it used to be per agent only: after 40 probes of one trap the first probe of another got no row); when the limiter and alert tables are full, new agents fall into one of 64 buckets chosen by a hash of the agent id instead of one shared bucket (a new agent's first row and alert were always lost); the audit row (`honey_name`) and the alert (`trap "..."`) name the configured honey name that matched, so a padded or clipped name still says which trap fired. The requested name and the agent are also clipped (128 bytes plus a `(+N bytes)` marker) in the ordinary `CAPABILITY_DENIED` and `HOOK_CAPABILITY` rows: a 200 KB padded name used to be written in full into every denial row (2,000 probes grew the audit database to 410 MB); the audit chain still verifies. Python parity is not required (the Python line is end-of-life). An action registered without `Spec.Destination` and without `Spec.NoDestination` (echo sets it) is shown to the operator as destination `<unknown>`, so a new action can never silently show nothing.
- **HTTP action responses are scrubbed of the leased secret (RGT-542, Go, breaking for short and very long secrets)**: `http_get_with_auth`, `http_post_with_auth` and `openai_chat` replace the secret with `[REDACTED]` in the response headers (names and values), `body_text`, `content_type` and the text of errors before the agent sees them, so an allow-listed host that reflects the `Authorization` header, sets it in a cookie, a `Location` header or a JSON field, or echoes it base64 (also percent-encoded or with `\/`), hex, percent-encoded, JSON-escaped, HTML/XML-entity-escaped (Go, Python, PHP and XML styles, named, decimal and hex), as UTF-16, or split by whitespace (header folding, wrapped base64) cannot hand the credential back. The body is read a fixed 64 KiB past the size cap and scrubbed before it is cut, so a secret straddling the cap is replaced whole; nothing about the secret decides where the cut falls (a first version that dropped a trailing partial match was an oracle for echoing hosts and was removed). The action sends `Accept-Encoding: identity` (callers cannot set it) and withholds a body that comes back with another `Content-Encoding` (`body_withheld`). A secret with fewer than 16 non-whitespace bytes or more than 8192 bytes is refused with these actions (a reflecting host would let an agent test about a million complete guesses per request, so a low-entropy secret must not be used with an action that returns the response). The result drops `Content-Length` when the text was changed or cut, and `redacted` reports only a marker inside the returned text. A refused redirect to a host named after the token no longer puts the token in the error, the `DESTINATION_REFUSED` row or the alert. The marker is the same text whatever the secret's length, but the replacement still changes the size of the text, so `Content-Length` is dropped from the returned headers when the text was changed or cut; the result gains `"redacted": true` (only when a marker is in the returned text or headers) and the `ACTION_EXECUTED` row ends with ` redacted=true`; other responses and rows are byte for byte as before. Not covered: encodings the upstream invents, separators, zero-width characters, a secret split across headers, and a hostile listed host (see docs/guides/policies.md). `MaxResponseBytes` above 64 MiB is refused when the registry is built. **Before upgrading:** a secret with fewer than 16 non-whitespace bytes, or more than 8192 bytes, now fails with these three actions (it did not before); `echo` and `lease` are unaffected. Rotate such a secret to a longer random token, or stop using it with an action that returns the response.
- **Action URLs: https, or http to loopback (RGT-509, Go, breaking for warn mode)**: the HTTP actions' `url` and `base_url` (and every redirect hop) now follow the client transport's rule: `https://`, or `http://` to `localhost`/a loopback address (still subject to `--allow-private-network` and the destination allow-list; `--destinations=warn` never relaxes a loopback destination, by name (`localhost.` too) or by the address a name resolves to; `localhost` is never looked up in DNS); `http://` to any other host needs the explicit `Config.AllowInsecureHTTP` override, which was before the only way to use `http://` at all and then accepted any host. `serve` registers the address its listener bound (also with `--port 0`) and the actions refuse it as a destination at four layers (first URL, redirect hop, dial name, resolved address; a wildcard bind covers the machine's interface addresses). A malformed own address, or one the server cannot parse, is a start-up error (fail closed), and a named entry is matched by what it resolves to as well as by name. `CheckOutboundURL` applies the same host rules as the guard (no zones, percent-encoding, IDN, ambiguous numeric forms). New `netguard.CheckOutboundURL(url, allowInsecure)` and `netguard.IsLoopbackHost` are the shared check for webhook URLs (see the next entry). **Before upgrading:** `serve --destinations=warn` no longer sends a secret without an entry to a loopback destination, nor to a name that RESOLVES to loopback (the audit trail then has a `NO_LIST outcome=sent` row followed by a `LOOPBACK_NEEDS_ENTRY outcome=refused` row for the same request); give such a secret an explicit `destinations:` entry for the loopback host and port. The vault's own listen address is refused as a destination for every secret, listed or not.
- **Webhook URLs: https, or http to loopback (RGT-509, Go, breaking for plain-http webhooks and for URLs with credentials)**: `hooks.NewEventWebhook` (the security webhook: `serve --security-webhook-url`, `RGT_VAULT_SECURITY_WEBHOOK_URL`, and the CLI's token/enrolment alerts) and `hooks.NewWebhookHook` (`hook: webhook`, `webhook.url`, through `hooks.FromConfig`) now call `netguard.CheckOutboundURL` when they are built, with the guard's host rules (no zones, percent-encoding, IDN or ambiguous numeric hosts, valid port). `serve` refuses to start with an error that names `--security-webhook-url` / `RGT_VAULT_SECURITY_WEBHOOK_URL`; the CLI prints a warning naming the variable and sends nothing; the error never contains the URL. Plain `http://` to a non-loopback host is denied by default; the explicit override is `--security-webhook-allow-insecure-http` (CLI `RGT_VAULT_SECURITY_WEBHOOK_ALLOW_INSECURE_HTTP=1`, config `webhook.allow_insecure_http`), independent of `allow_remote`, and `serve` logs a WARNING when it is on. URLs with userinfo (`https://user:pw@host/...`), accepted before, are now refused. **Before upgrading:** change plain-http webhook URLs to `https://` (a TLS-terminating proxy or the receiver's certificate), or run the receiver on loopback, or set the override and accept clear-text events; see `docs/guides/migration.md`.
- **Approval and 2FA, round 2 (RGT-510, Go)**: (1) the TOTP replay state file (`<totp-secret-file>.state`, already persisted since RGT-312) is now durable and shared: the step is written with a directory fsync, re-read under an OS lock before every acceptance (a second process on the same file, or an overlapping restart, cannot accept a code twice), refused when it is corrupt, a symlink, group/other-readable or oversized (fail closed), and temp files left by a killed process are removed at start; a state file that cannot be used refuses the code as unavailable (503 `ApprovalVerifierUnavailable`, event `APPROVAL_VERIFIER_UNAVAILABLE`, NOT counted as a bad code), and a state file missing at start makes the verifier refuse the current step and its window (about 90 s) after a warning, unless the secret is younger than that (a secret file dated in the future gets the wait); the broker now runs the TOTP check outside its lock (checks are serialized, the bad-code limits still hold) and stops calling an unusable verifier for 10 s after 5 failures in a minute (`Retry-After` on the 503); on Windows the state file must not be writable by another account; a kill -9 test proves a restarted server still rejects every acknowledged code. (2) The capability-token replay cache (`serve --harness-key-file`) has a per-agent quota (default 1024 live ids; the global bound stays 4096): an agent that mints tokens for itself in a loop is refused with `replay quota exceeded` (class `TokenReplayQuotaError`; not a replay, the token is not consumed) and other agents keep working. **An id stays until its token expires, so the quota is calls per token lifetime**: sustainable rate = quota / token lifetime in seconds (1024 and 60 s tokens: 17 calls a second; 1 h tokens: 0.28 a second). Tune it with `serve --capability-replay-agent-quota N` (env `RGT_VAULT_CAPABILITY_REPLAY_AGENT_QUOTA`, 1..4096). A `CAPABILITY_REPLAY_PRESSURE` security event (log and webhook, delivered asynchronously, one per kind and agent per minute and at most 8 per kind per minute, no token in it) fires when an agent hits its quota and when the cache is nearly or fully used. The 2FA hook's cache (`hook: two_factor`) has the same quota (`WithReplayAgentQuota`) and, when full, evicts the heaviest agent's earliest ids instead of a global half. (3) `GET /v1/requests`, `rgt-vault requests approve|deny --latest` and the TUI confirmation show the authenticated requester (`requester_token_id`, `requester_agent`) and the time left (`expires_in`, `expires_at`); additive JSON fields. The override variable `RGT_VAULT_SECURITY_WEBHOOK_ALLOW_INSECURE_HTTP` (and `..._ALLOW_REMOTE`) take 1/true/yes/on, a typo is an error; a plain-http URL admitted because its name is `localhost` only dials loopback addresses even with allow_remote. Not done: the number-matching confirmation code (it needs a channel to the waiting agent, which the blocking request does not have).
- **A stale handle can no longer destroy a pending rotation (RGT-562, Go)**: `RotateMaster` (and `RotateDEK`) on a vault handle opened before another process rotated deleted that process's `keychain.json.new`, the only copy of a rotation whose epoch was already committed, and the vault then failed to open with `Rollback attack detected!` (`mv .prev key` did not repair it). Reproduced with the `testBeforeSwap` seam and in a kill -9 torture. Now the epoch is compared inside the rotation transaction, before anything is written, and a stale handle is refused with `ErrStaleHandle` ("this handle is stale: another process rotated keys ... re-open the vault") or, when a `.new` is waiting, `ErrRotationPending` ("another rotation is pending ... re-open the vault to complete it"); both also match `ErrInconsistent` (HTTP 503), and a stale handle is no longer called a rollback attack (a real rollback keeps its message and still fails closed). `keychain.json.new` is written exclusively (`keychain.Manager.Create` / the new `RewrapNew`) and removed only by the call that created it; a `.new` found at the start of a rotation is replaced only when `keychain.json` is proven to hold the committed state. New kill -9 / SIGSTOP torture tests of rotate + open + rotate-on-stale-handle for the file and keyring providers, see docs/concepts/key-rotation-recovery.md. Follow-ups from the review of the fix: (1) the rename of `keychain.json.new` after a commit (`installPending`, also Open's recovery) now holds the database write lock, re-reads the epoch and renames only a `.new` at that epoch, so a rotation paused before its rename can no longer install the uncommitted `.new` of a newer rotation (keychain at an epoch the database never reached, secrets lost); (2) `RotateMaster` wraps the DEK under the new master into `keychain.json.new` BEFORE the provider switches (new `vault.TwoPhaseRotator`: `NewMasterSecret` / `CommitMasterSecret`, implemented by the file and keyring providers), which closes the window in which a kill left a vault that only `mv <key>.prev <key>` could open; `RotateDEK` now also refuses when `keychain.json` does not unwrap under the current master (it used to re-key the vault under a master the previous kill had just switched to); the file provider's recovery hint keeps the current key before it moves `.prev` over it; DPAPI and TPM are two-phase too (they keep no previous secret, so a kill after their switch used to lose the vault); (3) a stale handle reloads its keys on its next call (a refused rotation, a refused write and a read that fails to decrypt while the key epoch moved mark it; reads and writes retry once) and `SetSecret` checks the database key epoch inside its write transaction (`store.SetSecretParams.ExpectKeyEpoch`, `store.ErrKeyEpochChanged`), so it can no longer store a secret under a retired DEK; (4) `provider seal file --force` takes `<key>.lock` also when the key does not exist yet and then creates it exclusively. (5) second review: `RotateMaster` removes its own `.new` only under the database write lock and never once the provider was asked to switch (a late remove could delete the `.new` of a `RotateDEK` that took the lock in between: unopenable vault, all secrets lost); `RotateDEK` reads the master under the lock; a recovery that meets a rotation in flight says `ErrRotationInProgress` ("another process is rotating keys; retry") after 2 s instead of "database is locked" after 5 s; the post-commit rename retries for the lock for up to 30 s and only renames a `.new` that unwraps under the master. (6) third review: a rotation whose commit failed no longer runs any cleanup after the lock (an unchanged epoch does not make the `.new` on disk its own: another rotation could have staged its own and switched the provider; the old cleanup then deleted the only wrap under the current master); the TPM provider's three-blob install records itself (`<priv>.rgt-installing`, renamed to `.rgt-installed` after the last rename) and is rolled back or forward by the next unseal or install under `<priv>.lock` (a kill between the renames left a private blob that no longer matched the public blob and no unseal worked); a committed rotation whose `.new` another process installed and which rotated again no longer breaks the handle (it reloads); Open retries for up to 15 s while another process's rotation holds the lock (a reload only 3 s, and the post-commit install retries only on a busy lock, with a pause).
- **Two concurrent first opens of a new vault no longer lose a secret (RGT-549, Go)**: both processes took the fresh-vault path and overwrote `keychain.json` with their own DEK, so all but the last writer's secrets became undecryptable (9/30 runs with the keyring provider, 11/30 with a fixed key). The fresh path (bootstrap of the master secret, DEK, `keychain.json`) now runs under a per-vault lock (`keychain.json.init.lock`) and re-checks once it holds it, and `keychain.json` is created exclusively (`keychain.Manager.Create`: the loser gets `ErrKeychainExists` and opens the winner's keychain; the file appears complete or not at all, also on a filesystem without hard links, where a complete temp file is renamed into place under the init lock). The same race also made one opener fail on the first database migrations (`duplicate column name`, `schema_migrations` primary key, `SQLITE_BUSY` on the WAL switch); migrations now run under `vault.db.migrate.lock` and the first connection retries a busy WAL switch for up to 5 s. Open of an existing vault takes no lock. The "keychain missing but the vault holds secrets" guard runs only under that lock, after a re-check (an earlier ordering made a legitimate loser fail). Tests: in-process, child-process, keyring-provider and kill -9 races, and a torture test (16 processes, random jitter, SIGKILL waves), `go test -race -count=5`.
- **A honeytoken now trips on set and revoke too, and is no oracle (RGT-548, RGT-555, Go)**: `revoke_secret` of a decoy answered `revoked ns/name` and wrote nothing; now every vault entry point that takes a secret name (lease, use, fingerprint, set, revoke) writes `HONEYTOKEN_TRIGGERED` (audit row and a `HONEYTOKEN_TRIGGERED` security event, coalesced per agent and decoy, its own `approval.EventHoneytoken` kind with its own webhook delivery budget) before the policy is consulted, also while the vault is frozen; a decoy `set` is refused, and a decoy lease, use or revoke is parked under `--require-approval` like a missing name, after the wire trips (table in docs/concepts/security-model.md). In the operator's `requests list` and the TUI the entry is flagged as a decoy (`decoy: true` in `GET /v1/requests`). `POST /v1/secrets/{ns}/{name}/use` and `/lease` used to answer `403 PermissionError "Honeytoken access detected: ns/name"`, which named the decoy. A hit now trips the wire and then answers exactly what the route would answer if the decoy did not exist (same status, class, message and headers): the route's own policy denial for an agent the policy denies, and the missing-name answer for an agent it allows (`404 SecretNotFoundError` on lease, use, fingerprint and the `secrets.use` capability; a `200` no-op on revoke), since a 403 for an allowed agent would single the decoy out. `set` cannot hide a decoy (it would have to store it) and stays a `403 PolicyDeniedError`. A fingerprint probe of a decoy from a denied namespace now trips the wire too (one lookup and one audit row, like any denied name), attributed to the calling agent. While frozen, the whole request body is read to find the name. The audit row and the offline CLI keep the explicit text. Breaking for clients that matched on `Honeytoken access detected` in an HTTP answer. Behaviour change: writing a secret under a decoy's name is refused (it used to be stored and then unreadable).
- **Log redaction missed some vault tokens (RGT-512 follow-up, Go)**: a token with seven or more underscores (about 1 in 100,000) was taken for a snake_case identifier and logged unredacted in a path or in free text. Every 43-character base64url run followed by `=` (the form the vault issues) is now redacted wherever it appears, whatever its characters; the identifier guard only applies to the unpadded form. The unpadded 43-character form without digits (not issued by the vault) is redacted when it has mixed case and the entropy of a random token. The regression test uses a fixed seed, the token that leaked, and a stress shape.
- **Every Go log line goes through the Redactor (RGT-512, Go)**: `go/internal/logging` is now wired into `server` (access log, panic recovery, error answers), `servecmd`, `mcp`, `approval` (`LogNotifier`), `gateway`, `hooks` and `totp`. Credentials (tokens, TOTP codes, master keys, secret values, `Authorization` values) are scrubbed and control characters in agent-controlled text (purposes, names, paths, error text) are encoded before a line is written, so neither can leak into or forge a log line. The access log carries method, path, status and duration only. New `serve --log-file PATH` (env `RGT_VAULT_LOG_FILE`) adds a JSON copy in a 0600 file that is never opened through a symlink and is reopened on SIGHUP (the TLS certificate reload still happens on the same signal), and `--log-level` (env `RGT_VAULT_LOG_LEVEL`). Without them the log still goes to stderr, now as `key=value` text (`time=… level=INFO msg="Starting HTTP server on …"`). `deploy/rgt-vault-go*.service` add `LogsDirectory=rgt-vault` / `LogsDirectoryMode=0750` (user-owned), and `deploy/logrotate.d/rgt-vault` now rotates with rename + create + SIGHUP instead of `copytruncate`, still as `su rgtvault adm`. The log file is not tamper-evident against the daemon user: see docs/guides/logging.md. Library change: `mcp.Server.SetLogger` takes a `*slog.Logger`; `servecmd.Env.Logger` is now `LogOutput io.Writer`.
- **Readable `rgt-vault audit` and an audit row per executed action (RGT-527, Go)**: `audit` prints an aligned table on a terminal (`--json`, or piped output, is unchanged byte for byte) with `--action`, `--agent`, `--secret`, `--since`, `--no-noise` and `--follow`; a filtered read over a full window says so. A new additive audit action `ACTION_EXECUTED` is written once for every HTTP action that was sent (action, `host:port`, status class, agent; never the path, query, header or secret), on `use` and on `secrets.use`; the agent is also in the hashed details. If that row cannot be written the result is withheld with the class `AuditFailureAfterSendError` (HTTP 500: the request was sent, do not retry). No existing audit row or hash input changes; the Python line still verifies the chain.
- **Destination allow-list for HTTP actions (RGT-523, Go, breaking)**: a new top-level `destinations:` section in the policy file binds each secret (`ns/name` or `ns/*`) to the hosts it may be sent to; an ABAC rule's `allowed_hosts:` can only narrow it. `http_get_with_auth`, `http_post_with_auth` and `openai_chat` refuse any other destination with 403 `DestinationRefusedError` before any DNS lookup or connection, re-check the dial and every redirect hop, and refuse cross-origin hops. A secret with no entry is refused. Each refusal writes an additive `DESTINATION_REFUSED` audit row and a de-duplicated security event. `serve --destinations=warn` (temporary, removed in the next release) sends requests for secrets without an entry while auditing them; it never relaxes a secret that has an entry. Before upgrading: add an entry for every secret used with an HTTP action (see docs/guides/migration.md). The Python line ignores both keys and does not enforce them.
- **Honey capabilities (RGT-30, Go)**: new `go/internal/honeycap`. Decoy capability names (5 defaults plus a `honey_capabilities` list in the policy file) are never granted. Any `/v1/capabilities/execute` call naming one writes a `HONEY_CAPABILITY_TRIGGERED` audit row and sends a Critical security alert (log plus `--security-webhook`, on its own delivery budget). The caller gets the same answer as for any unregistered name. Audit rows are capped per agent, alerts are de-duplicated per agent and name, and long names are clipped. Startup fails if a registered capability matches a honey name.
- **Ed25519 capability tokens, format v3 (RGT-35 design, RGT-46, Go)**: `captoken.Ed25519Verifier`, `Ed25519Signer` and key-file loaders, designed in `docs/design/asymmetric-tokens.md`. This is a new, additive format; v2 HMAC tokens are unchanged byte for byte. There is no `alg` field. The verifier refuses small-order and non-canonical public keys, and key files must be owned by the process user or root (private keys 0600). `NewHMACTokenVerifier` now refuses a PEM-encoded secret. Not yet reachable from `serve` (RGT-519).
- **DEK auto-rotation on usage thresholds (RGT-219)**: The Data Encryption Key now rotates automatically once it crosses `DEK_MAX_ENCRYPTIONS` (100M) or `DEK_MAX_BYTES` (512 GiB) — both far below the AES-256-GCM bounds in NIST SP 800-38D. Counters are durable (persisted in the `metadata` table via `get/increment/reset_dek_usage`) and survive restarts. Tallied on the `set_secret` write path only; the one-time legacy-migration bulk rewrite is deliberately excluded to avoid SQLite write-lock contention (documented in `python/vault.py`).
- **SSRF guard for outbound HTTP (RGT-109 Python, RGT-197 Go)**: The Ollama provider (`internal/llm/providers/ollama.py`) validates its `base_url`, and a new `go/internal/netguard` package guards the Go server/MCP/TUI HTTP clients. Both reject link-local / cloud-metadata addresses (169.254.0.0/16, fe80::/10) unconditionally, and non-loopback addresses unless remote access is explicitly opted in. The Go guard enforces at `net.Dialer.Control` (post-DNS, closing the DNS-rebinding window); the Python guard is a resolve-then-connect check with a documented residual TOCTOU gap.
- **Brute-force cap on capability-token verification (RGT-277)**: `execute_capability` now tracks failed credential verifications per agent in a dedicated `auth_failure_limiter` (100/hour). An agent at the cap is refused with `CAPABILITY_DENIED` before any further verification is attempted. Adds `RateLimiter.count()`/`record()` alongside the existing `allow()`.

### Changed
- **H4 follow-ups from the PR #60 review (RGT-513, Go)**: `GET /v1/audit?capability=` no longer reports `truncated` when the log holds exactly as many rows as the scan window (it fetches one row more than the window and flags only if that row exists); the auth middleware and `AuditHTTP` share one public-route helper (`handlers.PublicRoute`, on the path the router matches), so the fail-closed 401 of `AuditHTTP` cannot drift from the middleware (an encoded spelling such as `/%68ealthz` is no longer treated as `/healthz` there); `scripts/lint_systemd_units.sh` now enforces `UMask=0077`, `StateDirectoryMode=0700` and an empty `CapabilityBoundingSet=` for a unit that runs `rgt-vault serve` (program basename `rgt-vault`, quotes and path ignored, `serve` as any later word, so `rgt-vault --provider file serve` counts; the same test now also gates `APP_ENV=production`) (the RGT-427 comment claimed it did), with negative tests; a test pins that a CR/LF/TAB denial reason is stored escaped in the `APPROVAL_DENIED` row (read path and gated set). Not done: the optional owner-only permission check for the policy file and token store.
- **Design for non-bearer actions (RGT-539, proposal)**: `docs/design/actions-beyond-bearer.md` proposes other HTTP auth schemes (header template, Basic, SigV4, OAuth2 client credentials), a subprocess action with the secret in its environment, and a `git credential` helper: the exact contracts, what an agent can and cannot learn, how the trust boundary changes, abuse cases, a first slice (recommended: header template and Basic, plus a per-secret action allow-list and an approval prompt that shows the action and destination) and the decisions Will has to make. Nothing is implemented, and the issue stays open until those are decided.
- **Verified MCP setup docs (RGT-536)**: `docs/guides/mcp.md` lists all six tools with the token scope each needs, gives the `claude mcp add` command and the `.mcp.json` and Claude Desktop snippets, says how the token is supplied (the file named by `RGT_VAULT_TOKEN_FILE`; there is no `--token-file` flag and `mcp` never falls back to `operator.token`; the page previously said it did), lists every refusal text a model receives, documents the 130 s approval wait and the removal of `vault://policy`, and has a troubleshooting table. Checked with a scripted JSON-RPC client against the demo kit and with `claude mcp add|list|get` in a scratch home; no model was prompted and Claude Desktop was not run.
- **Python-era wording in `.github/SECURITY.md`, `.github/CONTRIBUTING.md` and the threat model**: supported versions now say the Go line is the only supported line, v0.4.0 is a pre-release that is not published yet, and the Python line is end-of-life with no fixes; the audit-chain guarantee names `rgt-vault verify-audit` and carries the anchoring caveat (a rewritten chain or dropped newest rows is not detected); the contributing guide describes the Go build, `go vet`, `go test -race`, `scripts/quickstart-check.sh` and `scripts/check_links.sh`; the threat model's link to SECURITY.md is fixed and its audit-chain row is split into "detected" and "not detected".
- **No 5 s pause on a terminal that does not answer (RGT-554, Go)**: bubbletea's `init()` asked the terminal for its background colour (OSC 11 plus a cursor-position request) in EVERY command and waited up to 5 s when nothing answered (some embedded terminals, CI pseudo-terminals). New `internal/quietterm` sets `TERM=dumb` during package initialisation, before bubbletea's `init()` (it imports only `os` and sorts early; the Go spec initialises ready packages in import-path order; removable with bubbletea v2), and `main`'s own `init()` puts `TERM` back; only `tui` now asks for the background colour, right before it starts. `version` and `token list` return in well under 0.5 s on a pty that never answers (pty test builds the binary and fails on the old behaviour), and a portable test reads `GODEBUG=inittrace=1` to assert that quietterm initialises before termenv, lipgloss and bubbletea. The demo kit's `TERM=dumb` workaround (`lib.sh`, `stage.sh`) and its README troubleshooting row are gone.
- **Per-vault keyring follow-ups (RGT-552, Go)**: the vault's keyring lock is now one file per vault id in `~/.config/rgt-vault/keyring-locks/`, so a `cp -r` copy of a vault shares the original's lock (with the registry disabled it stays `keyring.lock` next to `keychain.json`). A `keyring.own-entry` marker that names another vault or is empty is repaired by the next open of a vault with its own entry (a warning for the first case; a vault without an own entry also warns). `restore-previous` no longer claims "a leftover previous secret has been removed": it says "nothing to restore" and, if a previous secret is still in the keyring, that it is still kept. An open that lands during another process's rotation tells you to wait instead of to run `restore-previous`. The lock handling of `provider keyring migrate` and `restore-previous` is now tested against the real provider (re-check under the lock, lock shared with the verifying open, busy lock changes nothing), and so is the `RotateMasterSecret` lock guard. The lock is two files taken in a fixed order, `keyring.lock` beside `keychain.json` first (so builds from before this change still exclude this one) and then the per-vault-id file; the second is skipped with one warning per directory if `~/.config/rgt-vault` fails the secret-file checks, and an ordinary open then keeps a leftover `:prev` (a copy of the vault may be rotating) until the directory is fixed; a dangling symlink at the marker path is replaced; a `KeyringBackend` with a nil function panics instead of falling back to the real keyring. The marker repair no longer needs a vault directory that passes the secret-file checks, and the lock probe behind the recovery hint creates no files. The test seams for the keyring backend and lock waits are per-provider fields (`Backend`, `LockTimeout`, `ConfirmLockTimeout`), not process-wide setters.
- **README rewritten around the Go binary and the demo kit (RGT-530)**: `README.md` now describes what the Go `rgt-vault` is, has a quick start whose blocks CI runs (`scripts/quickstart-check.sh` now checks the top-level README instead of `go/README.md`, and requires its blocks to be a verbatim part of `docs/getting-started/quickstart.md`), lists what an agent can do today (the built-in actions and `lease`), says what is and is not guaranteed (lease scope, destination allow-list, kill switch, audit chain), carries the platform table from the providers guide and the status "security preview". The `pip install`, `bootstrap.py` and non-existent `rgt-vault policy create` / `rgt-vault mcp start` commands are gone, and so is the dead `docs/reference/` link. `go/README.md` is now a pointer plus developer notes (no maintenance-mode, six-month or cutover-plan text; v0.3.0 is no longer called the supported release). The GoReleaser release footer no longer says the Python line is supported for six months. The docs index lists the demo kit and the Windows service guide.
- **Audit chain wording (RGT-133)**: the README states that the audit log is tamper-evident only against edits made without rewriting the chain: the hashes are not keyed and the chain head is not anchored outside the database, so anyone who can write the vault's database or files can rewrite the history or drop the newest rows and `verify-audit` still says `OK`.
- **Capability errors say what went wrong (RGT-537, Go)**: a policy denial inside a capability handler (the lease of `secrets.use`) is now `403 PolicyDeniedError` instead of `500`, and its message names the purpose a policy author has to write, `capability:<name>`. A bad action parameter or a destination the SSRF guard refuses (private or internal address, plain `http://`, credentials in the URL) is `422 ActionRejectedError`; a missing or wrong-typed `secrets.use` payload field is `400` with a fixed message naming the field; an unknown action or secret is `404`; an exhausted rate limit is `429`. Real faults (an upstream error, a panic, a DNS failure) stay `500` with the generic text, and no handler text reaches the client. The same 422 applies to the HTTP actions on `POST /v1/secrets/{ns}/{name}/use`. A honey capability still answers exactly like an unregistered name. Two messages no longer name internals: execute without `--harness-key-file` says so (it named a Go struct field), and a wrong `operator` in an approve or deny body says "operator does not match the authenticated token" (it said "agent"). New section "Purposes used by capabilities" in docs/guides/policies.md.
- **`GET /v1/capabilities/list` means "what this agent can run" (RGT-537, Go, breaking)**: before, it asked the policy for a rule with `action: <capability name>`, which execution never checked, so an agent that had just run `secrets.echo` could see `[]`. Now a capability that leases no secret (`secrets.echo`) is listed unless a `deny` rule refuses it by name; `secrets.use` is listed when the policy lets the agent lease under the purpose `capability:secrets.use` (for the `namespace` asked about, or for some namespace). An `allow` rule with `action: <capability name>` no longer lists anything. Execution now enforces the same by-name `deny` (a `deny` rule for the agent and capability that covers every namespace and purpose): the call is refused with 403 and audited as `CAPABILITY_DENIED` with the reason `policy deny`. This is the only way the policy can stop a capability whose handler leases nothing; it never makes a capability need an `allow` rule.
- **CLI waits for approval (RGT-529, Go)**: `use`, `get`, `set`, `revoke` and `rotate` now wait up to 2m10s for the server's answer (the server's default approval timeout plus a margin) instead of failing after 30 s with `Client.Timeout exceeded`; `--timeout DURATION` or `RGT_VAULT_TIMEOUT` changes it, and a timeout error names the wait. Other commands keep 30 s. On a terminal, a call that takes more than 3 s prints one `still waiting` line. Ctrl-C or SIGTERM now cancels any waiting client call at once (exit 130, "cancelled; the request may still be pending approval on the server"). `requests approve --latest` / `requests deny --latest` (terminal only) show the one pending request (agent, secret, action, purpose, 2FA, waiting time) and ask `[y/N]` before acting on that id; they refuse without a terminal, with no request, or with several.
- **Storage**: Optimized `VaultManager._migrate_legacy_secrets` to avoid loading all records into memory, significantly improving startup time for vaults with large numbers of secrets.
- **Kanban tooling (RGT-89)**: `internal/program/_common.list_issues()` now paginates against the live Multica API (`offset`/`total`, bounded by `max_pages`) instead of a single capped fetch, so `get_issue` no longer returns `None` for identifiers sorting past the first page. Added `list_members()`.
- **WIP audit (RGT-99)**: Ready-staleness now excludes backlog and falls back to `updated_at` (Multica exposes no status-transition history — documented limitation); violation reports resolve real member names via `member_lookup()`.

### Deprecated
- **The Python implementation is end-of-life (RGT-530)**: The Python implementation is end-of-life as of 2026-11-26. It is frozen, receives no changes, and will be removed after Go parity is verified. This replaces the earlier "maintenance mode, EOL 2026-12-22" notices (RGT-164, RGT-165) in the top-level README and in `go/README.md`; those entries under [0.3.0] below are history.

### Fixed
- **TPM install record: its paths and its owner are no longer trusted (RGT-518 follow-up, Go)**: (1) anyone who could create a file in a shared blob directory could plant `<priv>.rgt-installing` plus backups owned by themselves (the old rule trusted the record's own owner) and have the owner's blobs replaced by theirs on the next unseal; backups and records are now trusted only when owned by this account, root, the blob directory's owner or the owner of the private blob in place, and an untrusted record is refused with nothing changed. (2) root's lock-file alignment followed a symlink swapped into the lock path (chmod/chown of another file); it now works on the opened descriptor only. (3, 4) the record's lines were used as paths: `new <any path>` deleted that path, and another spelling of the directory (a bind mount, a moved directory) made recovery act on the wrong vault or fail; lines are now mapped onto the provider's own priv/pub/pcrs by file name and a record naming anything else is refused whole. (5) root-owned backups (blobs sealed by sudo) are restored by the account that started the install. A record that names a blob twice, is empty, or whose blob names collide is refused whole and kept, and every doubt about the record or marker (cannot be examined, owner unknown) refuses instead of acting. (6) The manual recovery procedure is written down (`docs/guides/providers.md`), an immutable lock file (`chattr +i`) is locked read-only, and the refusal messages say what to do.
- **TPM: unseal vs install race, a kill inside the backup step, and open vs interrupted-rotation recovery (RGT-518 follow-up, Go)**: (1) `tpm2_load` reads the public and the private blob one after the other and `rotate` installs them with two renames, so an unseal between them loaded the new private blob with the old public one, which a TPM refuses (`tpm2_load failed`, the vault would not open until the install ended). The unseal now takes `<priv>.lock`, the lock installs hold, around `tpm2_load` (waits up to 30 s) and completes or rolls back an interrupted install under it; a lock file that is a symlink or FIFO fails closed, one the user cannot write is locked read-only, and a read-only blob directory loads without the lock with a warning. (2) `backupFile` created the backup name empty before linking the blob to it; a `kill -9` in between left an empty `<blob>.rgt-old-*` next to the install record, and the next recovery renamed it over the real blob, which was then gone for good (`tpm2_load failed` forever; seen 1 in 100 in the torture under load). The backup is now a hard link made straight to a fresh random name, recovery ignores empty backups, and refuses (keeping the record) when a blob is gone and no usable backup exists. (3) An open that loaded the old `keychain.json` under the new master after an interrupted rotation, and found no `.new` because another open had completed the recovery meanwhile, reported "master secret does not match this vault ... unable to unwrap DEK"; it now sees that the key epoch moved and reloads epoch and master (all providers; transient but it failed concurrent opens). Open also retries a rollback or unwrap failure while the epoch, the master secret or the key files are still changing (one more look, forward epochs only: an older database stays a rollback). (4) A master rotation read the old master before taking the database write lock; another rotation could switch the provider and die before its commit in between, and the first one then discarded that rotation's `keychain.json.new` (the only wrap under the new master) and, killed before its own switch, left the vault unopenable (`unable to unwrap DEK`). The rotation now reads the master again inside its transaction and stops as stale if it changed (TPM and DPAPI-style providers; the file and keyring providers hold a lock across it). (5) Recovery restores backups of any mode (0664 blobs, as Python's seal leaves them under umask 002, were skipped and stranded the vault), accepts those owned by the blob directory's or the install record's owner (root recovering the service account's install), and keeps the record with an error when every backup is rejected; root's lock file gets the blobs' owner; an account that cannot use the lock loads without it only while no install is recorded; Open's epoch recovery retries when another open already moved the epoch on. The torture kill harness covers the TPM install and backup kill points, each followed by six concurrent opens, and blob modes, a read-only blob directory and root through `sudo -n` (skipped without it). Master was affected by (1) to (4) since the two-phase install of RGT-562.
- **macOS Keychain: `-U` updates no longer hang, and the live tests run on a throw-away keychain (RGT-507, Go)**: `provider seal macos`, the macOS `keyring` writes and every rotation passed `-T /usr/bin/security` to `security add-generic-password`; with `-U` on an existing item that rewrites the item's ACL, and macOS asks for confirmation in a dialog. Where nobody can click it (a hosted CI runner, an ssh session, a daemon) the call never returned (`security add-generic-password failed: timed out`) and `securityd` blocked every other keychain request until the dialog was gone. The flag was redundant for new items and is removed; a timeout now names its likely cause. The live tests (`TestLiveMacOSKeychain`, `TestLiveKeyring`, `TestLiveKeyringTwoVaults`) create, unlock and delete a keychain file of their own and aim every `security` command at it, refuse any path that is not their own or is one of the machine's real keychains, check that the default keychain and search list are unchanged (restoring the list if `create-keychain` added the file to it), and fail within 15 s per call. New CI job `macos keychain` (macos-latest, not yet in the required aggregate). See `docs/guides/providers.md`.
- **A cancelled migration could return its connection to the pool with foreign keys OFF (RGT-563, Go)**: the runner switches `PRAGMA foreign_keys` off on the migration connection and put it back with an `ExecContext` after the transaction. When the migration's context was cancelled, `database/sql` rolls the transaction back from its own goroutine, so the `PRAGMA foreign_keys=ON` could run before that rollback had finished; inside a transaction the pragma is silently ignored, and the connection went back to the pool with foreign-key enforcement off for every later query on it (seen in CI as `foreign_keys = 0 after a cancelled migration`). The pragma is now restored only after the runner has seen the transaction end (Commit or Rollback returned nil), with a context that cannot be cancelled, and is read back (`PRAGMA foreign_keys` must be 1); in any other case (cancelled, `ErrTxDone`, a failed commit or restore, an interrupted `PRAGMA foreign_keys=OFF`) the connection is discarded instead of pooled. Nothing else in the store changes per-connection state after the connection is set up (`busy_timeout`, `journal_mode`, `synchronous` and `foreign_keys=ON` come from the DSN). The test now checks every pooled connection (a pool of four, all checked out at once) after a cancel or error at each step of a migration and after cancels at random moments; it fails on the old code at the first or second iteration.
- **Migration follow-ups from the review of PR #98 (RGT-563, Go)**: (1) the repair of an interrupted 0002 rebuild no longer drops a leftover `secrets_new` / `honeytokens_new` that holds a row the live table lacks (it used to drop it silently): it refuses with `cannot repair: leftover table secrets_new holds N row(s) that secrets does not` and leaves the file untouched; `secrets` missing while `secrets_new` exists now says so, with the row count. (2) A repair is no longer silent: every entry is logged as a WARNING when the vault opens, and one `SCHEMA_REPAIRED` audit row (agent `system`, additive; the chain still verifies) lists them. (3) A database written by a newer build (`schema_migrations` has a higher version than this build ships) is refused before anything is written (`database schema version N is newer than this build (knows up to M)`); before, it opened. (4) The "column already exists, skip the ALTER" repair now applies only to migrations 0001-0005 (a later migration that adds an existing column fails) and recognises `ALTER TABLE main.t ADD COLUMN`. (5) Tests: the claim that opening a current database takes no migration lock is now tested (held lock, and a pending migration waits for it), foreign keys are checked on the pooled connection after a failed and a cancelled migration, and the store tests run in 12 s instead of 50-90 s (scratch databases use `synchronous=OFF`; the crash-seam matrix runs the older start versions only with `RGT_STORE_LONG=1`; the concurrent kill test does 3 rounds unless `RGT_TORTURE_ROUNDS` says more).
- **File provider follow-ups (RGT-545, PR #67 follow-ups, Go)**: a master rotation refused because another process holds `<key>.lock` is now `409 KeyLockedError` with a fixed, path-free text ("another rgt-vault process holds the master key lock ... try again later") instead of a bare `500 internal server error`. The "refusing to rotate: `<key>.prev` exists" message gives advice that works: "re-open the vault" only when `<key>.prev.vault-id` names this vault (otherwise an open keeps the `.prev`, and the message says to check it and remove both files). A crash between writing `<key>.prev.vault-id` and creating `<key>.prev` left a stale record; the next open removes it (under the key lock, and not while a rotation elsewhere holds it). New tests for the lock in `seal file --force`, the lock being released after a failed `RotateMaster`, the `prevWarning` text, and a real second process holding `<key>.lock` (the CI matrix runs it on Windows too); the Windows CI job now fails if the reparse-point row of `TestLockRefusesReparseAndDir` is skipped. Leftovers of a crash beside the key are cleaned on the next open, under the key lock: the stale `.prev.vault-id` (only if `.prev` is still absent once the lock is taken) and the `.<key>.tmp-*` temp files of an interrupted rewrite. `captoken keygen` removes the private key if the public key cannot be written (now tested), and `captoken keygen --resume` writes the missing public key after a kill between the two writes. Docs: the 2FA hook and the vault's replay guard keep separate caches (the earlier "each would see the other's use as a replay" was wrong; a test pins it); the capability quickstart shows how `$BOT_TOKEN` is minted.
- **Schema migrations are atomic; a kill -9 mid-migration no longer breaks the next open (RGT-563, Go)**: each migration and its `schema_migrations` row now run in ONE transaction (`BEGIN IMMEDIATE`) under the existing `vault.db.migrate.lock`, so a process killed between two statements of a migration, or between a migration and its bookkeeping row, leaves the database exactly as it was. Before, such a kill left a half-migrated file and the next open failed with `no such column: is_current` or `duplicate column name` (CI hit it in `TestConcurrentTortureKill9`: an opener that was not killed failed). `PRAGMA foreign_keys` is switched off before the transaction and back on after it, with `PRAGMA foreign_key_check` before the commit; migration files may not contain `PRAGMA`, `VACUUM`, `ATTACH` or triggers (the runner refuses them). Databases already left half-migrated by an earlier build are repaired on open: a column that exists is not added again (0003, 0004, 0005), a `secrets` table already in the 0002 layout is recorded without re-running, leftover `secrets_new`/`honeytokens_new` tables are dropped; a layout that is neither before nor after 0002 fails with `cannot repair` and leaves the file untouched. The migration files are unchanged (still byte-equal to `python/`), an existing database at the latest schema is not modified, and opening a current database takes no lock. Tests: a statement-level crash seam (every boundary of every migration, from every historic schema version with data), real SIGKILL at every boundary, ten processes migrating one file while half of them are killed, repair of every partial state an old build could leave, foreign-key handling, and a statement splitter; they fail on the old runner. Recovery notes: docs/concepts/schema-migrations.md.
- **Intermittent Windows CI crash in `internal/server` (RGT-506, Go, tests only)**: `go test ./internal/server` on `windows-latest` died in roughly one run in eight (`exception dispatched below goroutine stack bottom`, earlier `found pointer to free object` and `traceback did not unwind completely`). Cause: a Go runtime bug on Windows/amd64 (golang/go#81238, backports #82977 for Go 1.26.13 and #82978 for 1.27.6): when a hardware fault is recovered, Windows writes the exception context below the goroutine stack, and on hosted runners with Intel AMX the context is about 11 KB against a 4 KB reserve, so it corrupts the heap. The trigger was `TestRouterRecoversHandlerPanic` (and the same step of the ASVS V7 test), which made a handler panic by dereferencing a nil `Vault`, a real access violation. Both tests now panic explicitly from `Handlers.Frozen`, which still proves the router's recover is wired (the test fails if the hook is not reached). No production code changed. Re-check when Go 1.26.13 is out: any other recovered hardware fault on a Windows runner can trigger the same bug.
- **Demo kit review fixes (RGT-529)**: `stage.sh`, `run-all.sh` and `teardown.sh --purge` no longer chmod, fill or delete a directory they did not create (`DEMO=<existing dir with files>` is refused; only an empty directory, a previous stage, or one holding just `.stamp`/`transcript.log` is accepted), the "not the home directory / `~/.secure-vault` / `~/.config/rgt-vault`" guard now resolves a symlinked `$HOME`, `assert_lacks` no longer prints the forbidden value, and a failed `stage.sh` stops the mock upstream and the server it started. The guard also refuses `.` / `..` path components, a relative `HOME`, an empty, forged or symlinked `.kit` (it now holds the directory's own path), a symlinked `.stamp`/`transcript.log` and a directory it cannot read. `run-all.sh` begins with `guards-test.sh`, which checks each of these. Go: Ctrl-C (or SIGTERM) at the `[y/N]` prompt of `requests approve|deny --latest` or at the TOTP prompt now cancels the prompt (exit 130, "cancelled; nothing was changed", terminal echo restored) instead of being swallowed; a cancelled prompt never approves.
- **LLM providers (RGT-107)**: `_http.post_json()` gained retry/backoff — Retry-After-aware on HTTP 429, bounded exponential backoff on 5xx/`URLError`. Groq opts in with `retries=3`.
- **LLM providers**: Mistral, Cohere, and Groq now guard against JSON-null response content producing a `Reply(text=None)`, returning a failed `Reply` with a logged error instead. Cohere now scans content blocks for the first `type=="text"` block rather than assuming `content[0]`.
- **Ollama provider**: `is_available()` narrowed its bare `except` to specific network/parse exceptions and now logs probe failures.
- **Import paths**: Fixed stale `scripts.*` imports (pre-dating the `scripts/`→`internal/` rename) in `internal/llm/{cli,healthcheck,kanban_review,pricing}.py` that had left those modules non-importable.

### Added
- **First Go release pipeline (RGT-532)**: `release.yml` refuses to release from a red commit (tag shape and branch, the latest run of every workflow on the commit green, `go mod tidy`, `go vet`, `go test -race -count=1`, `govulncheck`), builds the six targets (linux, darwin, windows x amd64, arm64) with a pinned GoReleaser and reproducible archives, `checksums.txt` (printed in the run summary) and an SPDX SBOM per archive, and creates a **draft pre-release**; the version is injected into `internal/buildinfo`, so `rgt-vault version` prints the tag. A release is started by pushing the `vX.Y.Z` tag **alone**; the Go module tag `go/vX.Y.Z` (needed by `go install ...@vX.Y.Z`, because the module lives in `go/`) is pushed afterwards, once the draft has been read, because a `go/` tag is public and permanent for Go. v0.4.0 ships as a pre-release "security preview". Runbook, rollback and release-notes template: `docs/development/releasing.md`.
- **Install commands are run in CI (RGT-532)**: `docs/getting-started/installation.md` documents the real archive names, tag-pinned download URLs, checksum verification and `go install github.com/WilliamHudspeth/rgt-vault/go/cmd/rgt-vault@v0.4.0`. `scripts/install-check.sh` and `.github/workflows/install-check.yml` extract those blocks and run them against a snapshot build on Linux (x86-64, arm64), macOS and Windows, and again against every published release.
- **There is no v0.3.0 Go release.** The only earlier Go release was an unpublished draft built from an in-memory stub; it was deleted. The first published Go release is v0.4.0 (pre-release). Signing, SBOM attestation, Homebrew, winget and apt remain with RGT-163.
- **Docs**: Added Postgres storage backend evaluation and design doc (`docs/architecture/postgres_storage.md`) with a read-only PoC in `python/storage/postgres.py`.
- **DPAPI Provider**: Implemented `rotate_secret()` to automate Windows DPAPI re-sealing for master key rotation.
- **Server API**: Added `GET /v1/capabilities/list` endpoint to allow agents to discover which capabilities they are authorized for under the current ABAC policy.
- **TPM Provider**: Automated `.priv`/`.pub` swap during master key rotation (`rotate_secret` implemented in `LinuxTPMProvider`).
- **Docs**: Added developer guidelines for SecureBuffer patterns (`docs/guides/secure-buffer-patterns.md`) to document partial zeroization best practices.
- **TUI Live Audit Log Streamer**: Added a real-time audit log viewer to the Go TUI (`modeAudit`). Press `a` from the dashboard to stream audit events directly from the server.
- **TUI Search-as-you-type secret browser**: Added interactive search filtering to the Go TUI (`modeSearch`). Press `/` from the dashboard to instantly filter secrets by name.

## [0.3.0] — 2026-06-24

Status: Capability security refactor merged to master.
See `capability-security.md`, `migration.md`, and
`BRANCH_SUMMARY.md` for the full design.

### Maintenance mode (Go-migration cutover, RGT-164)

- **Python line is now in maintenance mode (RGT-164).** The top-level
  `README.md` carries a prominent banner stating that the Python v0.2.x
  line receives bugfixes and security patches only; all new feature work
  lands in the [Go rewrite](go/) (`rgt-vault-server`, v0.3.0). The Go
  side now ships its own `go/README.md` declaring it the primary install
  path with a cutover plan (RGT-161 → RGT-165). Tracked by RGT-165 for
  the eventual EOL archive notice 6 months after v0.3.0 ships.

### End-of-life notice (RGT-165)

- **`eol.md` published at the repo root (RGT-165).** Sets the Python
  line's EOL date at **2026-12-22** (6-month soak from the maintenance
  notice on 2026-06-22). Documents the migration path, the
  [crypto parity gaps](docs/program/eol.md#crypto-parity-gaps) that the Go line must
  close before `v0.3.0` ships, and the "what users should do today"
  table (pin to `v0.2.x`; plan to migrate to the Go line once
  crypto-integration and persistence land).
- **Go line version bumped from `0.2.0` → `0.3.0`** in
  `go/internal/server/handlers/handlers.go` HealthCheck response. The
  Go line is now on its own version track (`0.3.x+`), distinct from
  the Python `0.2.x` line. (Bumped to `0.3.0`, not `1.0.0`, because
  the Store still doesn't encrypt-at-rest and the keychain manager
  is not yet ported from Python; `v1.0.0` should be reserved for a
  tagged release that closes those gaps.)
- **Top-level `README.md` maintenance banner now links to `eol.md`**
  so the EOL date is reachable from the repo root, not just from the
  Go line's README.
- **What this PR does NOT do** (intentionally — these are terminal-state
  ops that the user should approve explicitly):
  - The repo is **not yet archived** on GitHub. Archiving is
    irreversible and the Go line is not yet production-ready; the EOL
    date is 6 months out, so there's time.
  - **No `v0.3.0` git tag** has been created. Tagging should happen
    once Store crypto integration lands (RGT-145 / RGT-146).
  - The RGT-165 ticket's referenced doc
    `docs/architecture/agentic-patterns-and-go-migration.md` does not
    exist in the repo; the new `eol.md` is the canonical reference
    until the architecture doc is regenerated.

### Added

- **v2 capability tokens** in `rgt_vault/token.py`. JSON payload
  (`agent_id`, `capability`, `capability_version`,
  `context_bindings`, `exp`), HMAC-SHA256 signed, base64url
  envelope. Wire format versioned (`v: 2`) so future format
  versions can be detected and rejected by older verifiers.
- **`TokenVerifier` ABC** with `sign` and `verify`. The
  `HMACTokenVerifier` is the v1 implementation (shared secret
  trust anchor, min 32 bytes). `Ed25519TokenVerifier` is an
  architectural stub (`NotImplementedError`) for future
  deployment; the abstraction is in place so call sites do not
  change when Ed25519 verification lands.
- **`CapabilityRegistry`** in `rgt_vault/capabilities.py`.
  `register(name, handler, supported_versions, params_schema)`,
  `get`, `has`, `list`, `unregister`. Re-registration refuses
  loudly. Built-in capabilities registered automatically on a
  fresh `VaultManager`: `secrets.echo` (diagnostic) and
  `secrets.use` (lease a stored secret and run a v0.2 action
  against it — bridge for backwards compatibility).
- **`VaultManager.execute_capability(capability_name, payload,
  agent_id, capability_token, capability_version=1)`** — the new
  primary enforcement point. Pre-flight: freeze → token verify →
  agent/capability/version match → context binding → hook
  consult (capability path) → registry + version → payload
  validation → rate limit → handler invocation. All checks
  fail-closed. Writes `CAPABILITY_EXECUTED` /
  `CAPABILITY_DENIED` / `CAPABILITY_FAILED` audit rows that
  participate in the same hash chain as legacy rows.
- **`POST /v1/capabilities/execute`** HTTP endpoint. Body:
  `{capability, agent_id, capability_token, payload,
  capability_version}`. Bearer-token gated. 4xx/5xx mappings
  documented in the endpoint docstring and in
  `capability-security.md`. Handler exceptions are sanitized
  the same way `/use` does.
- **`GET /v1/capabilities`** HTTP endpoint. Read-only listing
  of the registered capabilities (name, description, supported
  versions, params schema). No handler bodies or secret
  material exposed.
- **Capability-shaped `HookRequest`** in `rgt_vault/hook.py`.
  New fields (`capability`, `capability_version`, `payload`,
  `token_metadata`) on the existing `HookRequest` dataclass;
  legacy secret-access calls still produce the old shape.
  `req.is_capability` is the canonical branch point.
- **TwoFactorHook v1/v2 token dispatch.** `TwoFactorHook.consult`
  peeks the payload's `v` field and dispatches to `_consult_v1`
  (legacy namespace-scoped tokens) or `_consult_v2` (new
  capability-scoped tokens). The shared secret and the
  replay-protection cache are shared between the two paths.
- **Capability audit row in the hash chain.** Every
  `execute_capability` call writes a `CAPABILITY_EXECUTED` row
  with `agent`, `capability`, `capability_version`, `hook`,
  `context_hash` (sha256 of the canonical payload, 16 chars).
  `context_hash` lets an operator correlate a row with a
  specific request without recording the payload contents.

### Changed

- **`VaultManager` constructor** takes two new optional
  parameters: `capability_registry` (defaults to a fresh
  registry with built-ins registered) and `token_verifier`
  (defaults to `None`; `execute_capability` raises if not
  configured — fail closed).
- **`VaultManager` now owns an `action_registry`.** The v0.2
  `ActionRegistry` (with `openai_chat`, `http_get_with_auth`,
  `http_post_with_auth`, `echo`) is built into the vault so
  the `secrets.use` bridge works in-process. The HTTP
  server's `build_app` may replace it with a larger registry.
- **`HookRequest`** extended with the new capability fields.
  Existing custom hooks that ignore the new fields continue
  to work for legacy secret-access calls. Hooks that want to
  gate the capability path branch on `req.is_capability`.
- **Webhook envelope** is uniform across both paths;
  capability requests add `capability`, `capability_version`,
  `payload`, and `token_metadata` fields.

### Deprecated

- **`VaultManager.set_secret`** docstring now carries a
  `.. deprecated::` directive pointing operators at the
  capability path. The method still works; it is removed in
  v0.4.
- **`VaultManager.lease_secret`** and **`VaultManager.execute`**
  are similarly marked in their docstrings. New code should
  register a capability and call `execute_capability`.

### Removed

- **`hook_from_config({"mode": "soar"})`** raises
  `ValidationError`. The `soar` mode is no longer accepted.
  SOAR products integrate through `webhook` mode (stand up a
  small fronting service that translates the SOAR's response
  shape to the vault's `{"decision": "allow"|"deny"|"freeze"}`
  JSON).
- **`WebhookHook(mode=...)`** parameter is gone. The hook
  always operates in the (only) webhook mode.

### Fixed

- **Duplicate `revoke_secret` method on `VaultManager`**
  (pre-existing bug; the second definition shadowed the
  hook-consulting one). Removed the dead second definition.

### Security

- **Default deny on the capability path.** A vault constructed
  with no `token_verifier` refuses every `execute_capability`
  call with `ValidationError("execute_capability requires a
  configured token_verifier; ...")`. Operators must
  intentionally wire a verifier.
- **Context binding enforcement.** Every key the token pins
  must appear in the request payload with the same value.
  A token with `context_bindings={"repo": "org/research"}`
  cannot be replayed against `{"repo": "org/PRODUCTION"}`.
- **Capability token replay protection.** `TwoFactorHook` (when
  configured) records the `token_id` (sha256 of the canonical
  payload) and refuses the same token twice. Bounded LRU;
  same trade-off as v0.2.
- **Capability audit rows never include plaintext secrets.**
  The `context_hash` is a sha256 of the canonical payload
  (so an operator can correlate without recording the
  payload contents), and the row never includes the secret
  material or the raw capability token.
- **Freeze (kill switch) applies to the capability path.**
  `execute_capability` checks `self.hook.frozen` before any
  token verification — a frozen vault refuses every
  capability call immediately, and the `freeze_file` +
  USR1 signal + admin-endpoint mechanisms from v0.2 all
  work without modification.

### Tests

- **`tests/test_token.py`** (20 tests): verifier unit tests
  (round-trip, expiration, signature tampering, context
  binding, malformed envelopes, HMAC vs wrong secret, Ed25519
  stub, error hierarchy).
- **`tests/test_capabilities.py`** (31 tests): registry +
  `execute_capability` unit tests (happy path, agent/cap/
  version mismatch, expired token, signature failure, context
  binding, payload validation, rate limit, handler exception
  path, freeze, hook consults, legacy compat, `secrets.use`
  bridge).
- **`tests/test_capability_integration.py`** (12 tests):
  end-to-end through the HTTP surface (auth, body, token,
  4xx mappings, registry listing), webhook hook integration
  with a stub harness, `soar` mode rejection, freeze file
  blocking capability execution, audit chain integrity
  across capability + legacy rows.

193 passed, 4 skipped in 149.65s (130 pre-existing + 63 new).

### Security (v0.2.1 hardening pass — see [AUDIT-v3.md](AUDIT-v3.md))

- **RGT-113: `VaultManager.set_secret` zeroizes the plaintext buffer
  immediately after encryption.** The value is copied into a mutable
  ``bytearray`` before encryption; the bytearray is wiped in a
  ``finally`` block so policy denials and exceptions cannot leave the
  plaintext in memory. The CLI ``set`` subcommand now reads stdin and
  ``--value-file`` into a bytearray and zeroizes it after the call.
- **P0-1 (v3): `MacOSKeychainProvider.seal_master_secret` no longer writes
  the master secret to a world-readable temp file and no longer crashes
  on non-UTF-8 random secrets.** The previous implementation used
  `tempfile.NamedTemporaryFile(delete=False)` (default umask = `0o644`)
  in the system temp dir, and called `master_secret.decode("utf-8")`
  which raised `UnicodeDecodeError` on the ~99 % of random 32-byte
  buffers that are not valid UTF-8. The seal-side fix mirrors the
  Linux TPM fix from the v0.2.0 audit: `tempfile.mkstemp` + explicit
  `chmod 0o600`, with the scratch dir pinned to a vault-controlled
  location and a fail-closed `PermissionError` if `chmod` is denied.
- **P1-1 (v3): HTTP server body-size cap.** A new
  `_BodySizeLimitMiddleware` rejects requests whose `Content-Length`
  exceeds 1 MiB (matching the existing 1 MiB response cap and the 1 MiB
  cap on stored secret values) with HTTP 413 *before* the bearer-token
  check runs, so an unauthenticated local user cannot OOM the loopback
  server with a multi-GB POST.
- **P2-1 (v3): `list_secrets` writes the `LIST_SECRETS` audit row
  inside the same transaction as the listing.** v0.2.0 explicitly
  deferred this (`P2-2`); v0.2.1 closes the gap so a crash between
  the listing and the audit call can no longer leave a list-unlogged.
  The audit chain stays consistent with the data view.

### Test
- RGT-1: open a test PR to verify Multica GitHub integration auto-links to this issue.

## [0.2.0] — 2026-06-16

### Security (v0.2.0 hardening pass — see [audit-v0.2.md](docs/audits/audit-v0.2.md))

- **P0-1: SSRF in built-in HTTP actions closed.** A new
  `_validate_outbound_url` gates every outbound HTTP request made by
  `http_get_with_auth`, `http_post_with_auth`, and the `base_url`
  parameter of `openai_chat`. Default-deny for loopback / link-local /
  RFC1918 / multicast / reserved addresses and any non-http(s) scheme.
  Operators who need to call a self-hosted LLM on a private network
  start the server with `--allow-private-network` (the CLI prints an
  explicit warning when this flag is enabled).
- **P0-2: Action exception messages no longer leak into HTTP responses.**
  The `/use` endpoint catches non-VaultError exceptions, logs the full
  traceback server-side, and returns an opaque error message. If a
  future action ever raises with the plaintext secret in its message,
  the secret no longer crosses the HTTP boundary in the response.
- **P0-4: Scheme allow-list and Host-header stripping.** `file://`,
  `gopher://`, etc. are now rejected. `_validate_headers` drops
  caller-supplied `Host:` headers so urllib sets the correct one.
- **P0-5: Response body cap.** Upstream responses are truncated at
  1 MiB and flagged with `truncated: true` in the result.
- **P1-1: `verify_audit_chain` now distinguishes empty from verified.**
  Empty log is vacuously verified; tamper still detected.
- **P1-2: `verify_audit_chain` walks the entire log.** Replaced the
  silent 10,000-row cap with a full-log walk via the new
  `StorageBackend.iter_audit_log()`. Verified by a 10,005-row test that
  tampers with the last entry.
- **P1-3/P1-4: `cmd_init` no longer prints existing bearer tokens.**
  First run prints; subsequent runs say "already exists, not
  re-printing" with an audit-id helper.
- **P1-5: `LinuxTPMProvider.seal_master_secret` uses `mkstemp` + `chmod 0600`**
  for the seal scratch file (matches the unseal-side fix from the prior
  pass).
- **P2-1: `revoke_secret` writes the audit row inside the same transaction**
  as the revoke. (Was: separate connection.)
- **P2-3: HTTP `/v1/audit?limit=N` capped at 1000** to prevent authenticated
  memory DoS.
- **P2-4: `set_secret` writes the audit row inside the same transaction**
  as the secret insert. Closes the orphan-write gap.

### Added
- **`_validate_outbound_url`, `_validate_headers`, `_effective_allow_private`**
  helpers in `rgt_vault/server/actions.py`.
- **`StorageBackend.iter_audit_log()`** for full-log audit verification.
- **`--allow-private-network` flag** on `rgt-vault serve` (with explicit
  stderr warning at startup).
- **`tests/test_server_hardening.py`** (18 tests): SSRF, exception
  sanitization, scheme allow-list, header Host stripping,
  `cmd_init` idempotency.
- **`tests/test_audit_v2_hardening.py`** (6 tests): chain verify on
  tamper, verify on orphan insert, verify walks the full log,
  `set_secret` atomic audit, `revoke_secret` atomic audit.
- **`audit-v0.2.md`** — the v0.2.0 audit document.

### Security (prior audit pass — see [audit-v0.1.md](docs/audits/audit-v0.1.md))

### Fixed
- **Audit-chain verification mismatch on null `secret_name`.** `log_audit`
  hashed a missing secret name as `''`, but `verify_audit_chain` reconstructed
  it as the string `"None"`, so any entry without a secret name
  (`SIMULATION_RUN`, list denials, and the new per-request `HTTP_API` lines)
  failed verification. The verifier now coerces `None -> ''` to match the
  writer.
- **LinuxTPMProvider was non-functional on modern tpm2-tools.** Found by
  running the suite against a real `/dev/tpmrm0`. Three concrete bugs
  were blocking end-to-end use:
  1. `tpm2_createpolicy -l sha256:0,sha256:7` was rejected with
     `Failed to parse PCR string` -- the tool requires `+` as the
     separator between `<bank>:<pcr>` items.
  2. `tpm2_create` / `tpm2_load` with the legacy transient handle
     `0x40000001` (no explicit primary) failed with
     `tpm:handle(1):value is out of range or is not correct for the
     context`. Replaced with an explicit `tpm2_createprimary -C o -G rsa
     -c primary.ctx` then `tpm2_create -C primary.ctx ...`.
  3. `tpm2_unseal -p pcr:sha256:0,7` (the multi-PCR shorthand) failed
     with `policy check failed` even when the PCR values had not drifted.
     Switched to the explicit policy-session pattern:
     `tpm2_startauthsession --policy-session` -> `tpm2_policypcr -l
     sha256:0+sha256:7` -> `tpm2_unseal -p session:...`.
- **`-G aes` removed from `tpm2_create`.** Modern tpm2-tools refuses the
  `-G` + `-i` combination; the algorithm is inferred from the input
  payload.
- **`-T /dev/tpmrm0` removed from all tpm2 invocations.** The explicit
  TCTI form occasionally fails to instantiate when invoked via
  `subprocess.run`; tpm2-tools' built-in TCTI auto-discovery is more
  reliable.
- **PCR list is now persisted alongside the sealed blobs** as
  `<basename>.pcrs` so the unseal path can reconstruct the same policy
  the seal path used. Without this, any change to the provider's
  hardcoded PCR list would silently break previously-sealed blobs.

### Security (audit pass — see [audit-v0.1.md](docs/audits/audit-v0.1.md))

- **P0-1: LinuxTPMProvider no longer exposes plaintext master secret via
  the temp file written by `tpm2_unseal`.** The unseal target file is now
  created via `tempfile.mkstemp` in the same directory as the sealed blobs
  and chmod-ed to 0600 explicitly. Previously, `NamedTemporaryFile` left
  the file at the process umask (typically 022 → 0644), world-readable
  during the window between `tpm2_unseal` writing and Python reading it.
- **P0-2: `KeyringProvider` fails closed on missing keyring entry.**
  Previously, a missing master-secret entry caused the provider to
  *silently generate* a new one — which would render the existing vault
  permanently unreadable, since the DEK is wrapped under the previous
  master. Now raises `MasterSecretUnavailableError` with recovery
  guidance. The bootstrap path is moved to an explicit
  `bootstrap_master_secret` step that runs only on first-time init (no
  keychain.json present).
- **P0-3: `rotate_dek` is atomic.** A new
  `StorageBackend.bulk_rewrite_active_secrets` helper wraps the entire
  multi-row re-encryption in a single SQLite transaction. A crash
  mid-rotation leaves either the old DEK or the new DEK in effect; never
  a mix.
- **P0-4: `StorageBackend.set_secret` is atomic.** The
  UPDATE-supersede-INSERT sequence is wrapped in `BEGIN IMMEDIATE` so
  concurrent writers for the same name serialize cleanly.
- **P0-5: `StorageBackend.get_secret` is atomic with its audit-log
  write.** A new `_append_audit_in_tx` helper writes the audit entry
  inside the same transaction as the read; if the audit write fails,
  the read rolls back too.
- **P1-1: CLI plaintext from stdin / `--value-file`, never from argv.**
  `rgt-vault set NAME` no longer accepts the plaintext value as a
  positional argument — it must come from stdin
  (`echo SECRET | rgt-vault set NAME -`) or from `--value-file PATH`.
  Argv is visible to other local users via `/proc/<pid>/cmdline`.
- **P1-2: `_migrate_legacy_secrets` is atomic.** Same bulk-rewrite
  pattern as `rotate_dek`; a mid-migration crash leaves no
  half-upgraded rows.
- **P1-3: `keychain.json` is chmod 0600 after writing.** Both
  `initialize_dek` and `rewrap_dek` lock the file down explicitly.
- **P1-4: `rotate_master_key` refuses providers that don't implement
  `rotate_secret`.** Pre-checks capability *before* incrementing the
  key epoch, raising `RotateNotSupportedError`. Previously, a rotation
  on DPAPI/TPM/Keychain would bump the epoch and leave the vault in an
  inconsistent state on restart.
- **P1-5: `cmd_get` emits a zeroization-bypass warning to stderr**, and
  `llm_guide.py` no longer overstates the zeroization guarantee when
  the caller uses the `get` subcommand.
- **P2-6: Migration 0002 no longer manipulates `PRAGMA foreign_keys`**.
  Connection-level PRAGMAs belong in the storage layer's per-connection
  setup, not in migration files.

### Added

- **Local HTTP server (`rgt-vault serve`).** A new optional `[server]` extra
  (FastAPI + uvicorn) exposes the vault over loopback HTTP so non-Python
  clients — LLM agents in Ollama/llama.cpp/vLLM, scripts — can use it.
  Bearer-token auth (loopback-only `127.0.0.1:8765` by default); every request
  is gated through the existing ABAC engine / rate limiter / honeytokens and
  recorded (token id, never the token) in the hash-chained audit log.
  Endpoints: set, list, use, revoke, rotate, audit, audit/verify,
  policy/simulate. **Plaintext never crosses the HTTP boundary** — `/use` runs
  a registered server-side action (`openai_chat`, `http_get_with_auth`,
  `http_post_with_auth`, `echo`) against the leased buffer and returns only the
  result. New `rgt-vault init` mints the token file. Importing `rgt_vault` does
  not require FastAPI; the server layer raises a clear `ImportError` with
  install instructions if the extra is missing. `tests/test_server.py` and
  `tests/test_actions.py` add 20 hermetic tests (FastAPI TestClient, no socket).
- **`MasterSecretUnavailableError`**, **`RotateNotSupportedError`**,
  **`VaultImportError`** exception subclasses (all `VaultError`) for
  caller-friendly error handling.
- **`MasterSecretProvider.bootstrap_master_secret()`** — explicit
  create-if-missing hook for providers whose backing store supports it.
- **`StorageBackend.bulk_rewrite_active_secrets(rewrite_fn)`** —
  atomic multi-row re-encryption helper used by `rotate_dek` and the
  legacy migration.
- **`tests/test_audit_fixes.py`** — 11 new tests covering each P0/P1
  finding above (provider fail-closed, transaction wrappers, atomic
  rotation, keychain 0600, rotate-master-key pre-check, LinuxTPM temp
  file 0600).
- **`tests/test_cli.py`** — 4 new tests for stdin / `--value-file`
  value sources and the `cmd_get` zeroization-bypass warning.
- **`audit-v0.1.md`** — the full production-readiness audit (P0–P3
  findings, dependency map, security-boundary map, call graph, grading).
- **CLI parity.** `rgt-vault` now exposes `set`, `get`, `list`, `revoke`,
  `fingerprint`, `rotate {master,dek}`, `verify-audit`, `audit`, and
  `simulate` subcommands with a `--provider {keyring,platform}` selector
  (closes the "CLI parity" roadmap item). `--db` and `--policy` are global
  options. The default provider is `keyring` (Secret Service / Credential
  Manager) for local development convenience; production deployments
  should pass `--provider platform` to use the sealed TPM/DPAPI/Keychain
  backend.
- **`RGT_VAULT_DEBUG=1` env var** dumps a full Python traceback to stderr
  when the CLI catches an unexpected error, on top of the always-printed
  `<ExceptionType>: <message>` summary.
- **`tests/test_cli.py`** with 16 hermetic tests for every subcommand
  (uses a stub `KeyringProvider` so the test suite never touches the
  developer's real OS keyring).
- **`tests/test_decryption_errors.py`** (8 tests) enforcing that the public
  crypto and vault paths raise only `DecryptionError` /
  `ValidationError` / `ChecksumError` (all `VaultError` subclasses) for any
  failure mode -- never the raw `cryptography.exceptions.InvalidTag` or a
  bare `ValueError`, so callers can't distinguish "wrong key" from
  "tampered ciphertext" via the exception type.
- **`tests/test_migration_atomicity.py`** verifying that a failing
  migration file rolls back its bookkeeping row (the migration will be
  retried on next startup rather than silently skipped).
- **`tests/test_tpm_live.py`** with 4 hermetic-ish integration tests
  against a real `/dev/tpmrm0` (auto-skipped if the device is not
  readable). Covers seal/unseal round-trip, PCR-list persistence, full
  `VaultManager.set_secret` / `.execute` / `verify_audit_chain`, and
  `rotate_dek` through the TPM provider.

### Fixed

- **LinuxTPMProvider was non-functional on modern tpm2-tools.** Found by
  running the suite against a real `/dev/tpmrm0`. Three concrete bugs
  were blocking end-to-end use:
  1. `tpm2_createpolicy -l sha256:0,sha256:7` was rejected with
     `Failed to parse PCR string` -- the tool requires `+` as the
     separator between `<bank>:<pcr>` items.
  2. `tpm2_create` / `tpm2_load` with the legacy transient handle
     `0x40000001` (no explicit primary) failed with
     `tpm:handle(1):value is out of range or is not correct for the
     context`. Replaced with an explicit `tpm2_createprimary -C o -G rsa
     -c primary.ctx` then `tpm2_create -C primary.ctx ...`.
  3. `tpm2_unseal -p pcr:sha256:0,7` (the multi-PCR shorthand) failed
     with `policy check failed` even when the PCR values had not drifted.
     Switched to the explicit policy-session pattern:
     `tpm2_startauthsession --policy-session` -> `tpm2_policypcr -l
     sha256:0+sha256:7` -> `tpm2_unseal -p session:...`.
- **`-G aes` removed from `tpm2_create`.** Modern tpm2-tools refuses the
  `-G` + `-i` combination; the algorithm is inferred from the input
  payload.
- **`-T /dev/tpmrm0` removed from all tpm2 invocations.** The explicit
  TCTI form occasionally fails to instantiate when invoked via
  `subprocess.run`; tpm2-tools' built-in TCTI auto-discovery is more
  reliable.
- **PCR list is now persisted alongside the sealed blobs** as
  `<basename>.pcrs` so the unseal path can reconstruct the same policy
  the seal path used. Without this, any change to the provider's
  hardcoded PCR list would silently break previously-sealed blobs.

### Changed

- **`crypto.decrypt` is now a single, type-stable entry point.** It
  raises :class:`DecryptionError` (a `VaultError`) for *any* failure --
  truncated token, wrong AAD, wrong key, tampering -- and validates that
  the `dek` is exactly 32 bytes and the `aad` is bytes/bytearray. The
  internal `AES256GCMWrapper.unwrap` still raises `InvalidTag` (it's the
  low-level helper); the public path no longer leaks the underlying
  library's exception type to callers.
- **Storage `ChecksumError` is now a `VaultError` subclass.** Previously
  `StorageBackend.get_secret` raised a bare `ValueError` on checksum
  mismatch; now it raises `ChecksumError`, which the CLI / API surface
  can map to a single error category.
- **Migration runner is transactional.** Each migration's `executescript`
  + bookkeeping INSERT now run inside a `BEGIN` / `COMMIT` pair with a
  `ROLLBACK` on exception. A failed migration leaves the database in the
  same state as before the attempt (closes the "Migration atomicity"
  roadmap item).
- **`get_fingerprint` docstring** documents the deliberate decision to
  *not* policy-gate fingerprint reads (the ciphertext fingerprint leaks
  no plaintext) and *not* rate-limit them (per the "Audit log noise
  reduction" roadmap item).
- **`Unsupported DEK version` now raises `ValidationError`** instead of a
  bare `ValueError`, consistent with the other public-API error types.

### Removed

- The `PRAGMA foreign_keys=off` / `=on` directives embedded in
  migration `0002_namespace.sql` (P2-6).

## [0.1.0] — 2026-06-16

### Fixed
- **Default vault path crashed.** Platform providers return raw `bytes` while
  the KDF expected a `MasterSecret`; `VaultManager` now normalizes either form
  (`_normalize_master`). The default `VaultManager()` and the CLI now run.
- **`execute()` leaked a plaintext `str`.** Callbacks now receive the mutable
  `bytearray` the vault zeroizes, instead of an immutable `str` copy that
  lingered in memory. **Breaking:** callback signature is now `(bytearray)`.
- **Wheel installs shipped no migrations.** Added `package-data`/`MANIFEST.in`
  so `*.sql` migration files are included; `pip install .` now works (not only
  editable installs).
- **CLI `simulate` was broken** (missing `action` argument; always printed
  ALLOWED). It now evaluates correctly, prints the reason, and runs without a
  master-secret provider. Added `--action`.
- **Audit hash-chain write race.** Read-previous-hash and insert are now a
  single `BEGIN IMMEDIATE` transaction, serialized by a process lock, so
  concurrent writers cannot fork the chain.
- Replaced deprecated `datetime.utcnow()` with timezone-aware UTC.
- **`llm_guide.py` was a latent `SyntaxError`** — a nested `"` in an example
  terminated the guide string early. The module now imports.
- **`import_data` raised an unhandled `TypeError`** on non-list collections
  (e.g. `{"secrets": None}`), found by fuzzing; it now raises `ValueError`.

### Added
- `cross-vault import guard`: exports carry their `vault_id`; importing into a
  different vault is refused instead of silently producing undecryptable data.
- `MasterSecretProvider.rotate_secret()` in the base ABC (raises
  `NotImplementedError` for providers without automated rotation).
- Apache-2.0 `LICENSE`, `SECURITY.md` (threat model + disclosure),
  `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `.gitignore`, issue/PR templates.
- `tests/conftest.py` with a keyring-free in-memory provider; new
  `tests/test_hardening.py` covering normalization, zeroization, audit-chain
  concurrency, and the cross-vault import guard.
- **CI/CD & supply chain:** GitHub Actions matrix (Ubuntu/macOS/Windows ×
  Python 3.9/3.11/3.12/3.13) running tests+coverage, ruff, mypy, bandit, a
  wheel build that asserts migrations are packaged, plus CodeQL, OpenSSF
  Scorecard, and Dependabot.
- **Property/fuzz tests** (`tests/test_fuzz.py`, Hypothesis) over `decrypt`,
  DEK unwrap, and `import_vault`.
- **Benchmarks** (`benchmarks/bench.py`) and a Performance table in the README.
- **Formal threat model** (`docs/threat-model.md`) and Mermaid architecture
  diagrams; `ROADMAP.md` and `release-checklist.md`.
- Tooling config in `pyproject.toml` (ruff/mypy/bandit/pytest/coverage) and a
  richer `[dev]` extra; project URLs.

### Changed
- Pinned dependencies (`cryptography>=44.0.0`, `keyring>=24`, `PyYAML>=6`);
  added project metadata, classifiers, and a `rgt-vault` console entry point.
- Documentation corrected to match the implementation: AES-256-GCM (not
  AES-128/Fernet), accurate rotation semantics, partial-zeroization and
  partial-rollback caveats, working quickstart and examples.
- Positioned the first release as **`v0.1.0` Security Preview** (not production)
  and removed any maturity overstatement.
- The legacy-migration test is now hermetic (mocks the keyring) so it no longer
  writes to the real OS credential store / requires it in CI.

### Removed
- Dead `refactor.py` (a no-op that leaked a hardcoded local path).
- Committed build/cache artifacts (`agent_vault.egg-info/`, `.pytest_cache/`).- **Local freeze signal (kill switch).** Touching `~/.config/rgt-vault/freeze` immediately blocks all secret access and capability execution.
- **Background FileWatcher (RGT-45).** A daemon thread now monitors the freeze kill switch and proactively wipes the DEK from memory upon detection.
- **SecureBuffer & AuditHook (RGT-112, RGT-33, RGT-44).** Refactored legacy secret migration to use mlock pinned memory (SecureBuffer) and defined the stable AuditHook abstract base class.
- **Audit Hooks & Redaction (RGT-114, RGT-28).** execute_capability is now wrapped in a strict policy enforcer, and LogRedactionHook strips all secrets from agent memory logs.
- **TTL-based Capability Leases (RGT-29).** ABAC policies now support a `ttl` field for execute grants, controlling the lifetime of the capability authorization.
- **MCP Server (RGT-27).** Added a Model Context Protocol (MCP) server that securely wraps VaultManager and exposes capabilities as LLM tools.
