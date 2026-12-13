# Logging (operations)

`rgt-vault serve` writes one log, and every line of it goes through the hardened logger in
`go/internal/logging` (RGT-512): credentials are scrubbed and control characters are encoded before a line is
written, so an agent cannot plant a token in the log or forge a log line. This page is the operator's guide: where
the log goes, how to put it in a file, how to rotate it, and what the file does **not** protect against.

For the design (the two logging planes, the audit chain, the field vocabulary) see
[Logging policy](../architecture/logging-policy.md). The audit log (`rgt-vault audit`) is a separate, tamper-evident
record inside the vault; this page is about the operational process log.

## What you get by default

Nothing changes for a default install: the log goes to **stderr** (the systemd journal under the shipped units) as
one readable `key=value` line per record:

```text
time=2026-12-12T10:00:00.123Z level=INFO msg="Starting HTTP server on 127.0.0.1:8765"
time=2026-12-12T10:00:03.456Z level=WARN msg=http_request component=http http_method=GET http_path=/v1/secrets http_status=401 duration_ms=0.4
```

- Startup and shutdown lines keep their wording (`Starting HTTP server on …`, `Token file: …`), so scripts that
  wait for them keep working. The leading `WARNING:` / `ERROR:` of a message also sets the record's `level`.
- Each request writes one `http_request` record: method, path, status, duration. **Never** a query string, a header
  (so no `Authorization`), a cookie, a request or response body, a client address or a token. A credential a client
  puts in the *path* (`/v1/x/secret=…`, `Bearer …`, `totp_code=…`) is scrubbed to `[REDACTED]`.
- Errors carry an `incident_id` that is also in the error response, so a client report can be matched to its line.
- Security events (bad or replayed TOTP codes, lockouts, honey capability probes) are `WARN` records with the
  `event` (`APPROVAL_BAD_CODE`, …), `agent`, `operator` and a server-built `detail`. They are also in the audit chain.

## Flags

| Flag | Env | Meaning |
|---|---|---|
| `--log-level LEVEL` | `RGT_VAULT_LOG_LEVEL` | `debug`, `info` (default), `warn` or `error`. Applies to stderr and the file. |
| `--log-file PATH` | `RGT_VAULT_LOG_FILE` | **Also** write the log as JSON lines to `PATH`. Optional; stderr keeps its copy. |

With `--log-file`:

- The file is created with mode **0600**, opened `O_NOFOLLOW` (a symlink at the path is refused, nothing is written
  through it), and a missing directory is created 0700. A path that is a directory, a FIFO or a device is refused. An
  existing file with a looser mode is tightened to 0600, but a file **owned by another user** is refused (it would
  stay readable by its owner whatever its mode).
- The log **directory** must be owned by the daemon user or root, must not be group- or world-writable, and must not
  carry a POSIX ACL (Linux; an ACL grants write access the mode bits do not show). Its **parents** must be owned by
  the daemon user or root and not group- or world-writable, with two exceptions: a root-owned *sticky* directory
  (`/tmp`), and, for the **immediate parent only**, exactly `/var/log` (root-owned, group below gid 1000, not
  world-writable: `root:syslog 0775` on Ubuntu). Symlinks on the path, including those met while resolving another
  link, must be owned by the daemon user or root. `/var/log/rgt-vault` from `LogsDirectory=` (0750, owned by the
  service user) passes.
- The check and the open are one decision: the directory is opened by handle, must be the very directory that was
  checked (same device and inode) and still pass the owner and mode rules, and the file is created relative to that
  handle (`O_NOFOLLOW`). A directory swapped in after the check is refused; one swapped in later cannot redirect the open.
  The same happens on every reopen.
- **Residual risk, stated plainly:** the group that can write `/var/log` is *not* a trust boundary (ordinary users are
  in `adm`, `plugdev`, `docker`, and on macOS `staff`). Its members can rename `/var/log/rgt-vault` away or put
  another directory in its place: logging then stops at the next reopen (the stranger's directory is refused), but
  they cannot read the log, which stays 0600 in a 0750 directory owned by the daemon. If that matters, point
  `--log-file` into a directory below one only root can write, or ship logs off-host. On macOS, the BSDs and NFSv4 file systems ACLs
  are **not checked at all** (their ACLs do not show in the mode bits and the check reads the Linux xattr only), so
  there keep the log directory out of any shared parent.
- A refused directory gets an error naming it: for the log directory itself, `chmod go-w DIR` (or `chown` it to the
  daemon user, or let systemd make it with `LogsDirectory=`); a refused parent is never "fixed" by changing a system
  directory. Your own `~/logs` with a umask of 002 (mode 0775) is refused: `chmod 750 ~/logs`.
- Records are single-line JSON with `time` (UTC, RFC 3339 nano), `level`, `msg` and typed fields (`component`,
  `http_method`, `http_path`, `http_status`, `duration_ms`, `incident_id`, `event`, `agent`, …).
- **SIGHUP reopens the file** (`logging.FileWriter.Reopen`): rename or remove the active file, send SIGHUP, and the
  daemon writes to a new file at the same path. If the reopen fails (the directory is gone, the path is a symlink)
  the daemon keeps writing to the file it already has and logs the failure to stderr.
- The same SIGHUP still reloads the TLS certificate when `--tls-cert` is set (see [TLS](tls.md)); one signal does
  both. With neither TLS nor `--log-file`, SIGHUP is logged and ignored. SIGUSR1/SIGUSR2 (the kill switch) are not
  touched. SIGHUP is caught from the very start of the process (a rotation that fires while the vault is still
  opening is replayed once the handler is attached, not fatal).
- **Windows has no SIGHUP**: `--log-file` works there, but the file is never reopened, so it cannot be rotated by an
  external tool while the daemon runs; rotate it by restarting the service, or use the stderr/service log.
- Values a client controls (the request path, the method, error text, event details) are cut to a few hundred bytes
  **before** they are scrubbed (`…[TRUNCATED n]`), so a 16 KB URL cannot be used to burn CPU in the log, and a
  43/44-character token-looking path segment is replaced by `[REDACTED]`.

## systemd and rotation

`deploy/rgt-vault-go.service` and `deploy/rgt-vault-go-file.service` set

```ini
LogsDirectory=rgt-vault
LogsDirectoryMode=0750
```

so systemd creates `/var/log/rgt-vault`, owned by the service user (`rgtvault`), mode 0750, and makes it writable
despite `ProtectSystem=strict` (so `ReadWritePaths=` stays the state directory). The directory is **user-owned on
purpose**: the daemon creates its own log file, which a `root:adm 0750` directory would not allow. Nothing is written
there until you add `--log-file /var/log/rgt-vault/rgt-vault.log` to `ExecStart` (an `override.conf` is the clean
way: `systemctl edit rgt-vault-go`, then `systemctl restart rgt-vault-go`). The file is 0600, so to read it use
`sudo -u rgtvault less /var/log/rgt-vault/rgt-vault.log`, or the journal.

Install the rotation policy and nothing else:

```bash
sudo install -m 0644 deploy/logrotate.d/rgt-vault /etc/logrotate.d/rgt-vault
sudo logrotate --debug /etc/logrotate.d/rgt-vault      # dry run
```

`deploy/logrotate.d/rgt-vault` rotates daily and keeps 90 days. The method is **rename + create + SIGHUP**:
logrotate renames the file, creates an empty one (`create 0600 rgtvault adm`), and its `postrotate` asks systemd to
send SIGHUP to the unit's main process (`systemctl kill -s HUP --kill-whom=main`, for `rgt-vault-go.service` and
`rgt-vault-go-file.service`; edit the loop if your unit has another name). The daemon reopens the path. If the signal
cannot be sent, `postrotate` writes an error to the journal (`logger -t rgt-vault-logrotate`): a daemon that missed the
HUP keeps writing to the renamed file. Two rules keep the user-owned directory safe:

- The files are rotated as the service user (`su rgtvault adm`), never as root in that directory: a root-run
  rotation, or a root `chown`/`chmod` on a glob there, follows symlinks the daemon user can plant and so changes the
  owner or mode of an arbitrary file. The policy has no `chown`/`chmod`; the daemon makes its own file 0600. (logrotate
  itself runs the `postrotate` script as root whatever `su` says, which is why it only signals through systemd and
  touches no file.)
- There is no `copytruncate`: it loses the lines written between the copy and the truncate, and leaves the daemon
  holding the old file. (Releases before RGT-512 had no reopen and used it; the daemon now reopens on SIGHUP.)

`delaycompress` keeps the newest archive uncompressed for one cycle, so a line written between the rename and the
reopen is still in a plain file.

## What the file does not protect against

**The log file is not tamper-evident.** The daemon user owns the directory, so a process running as `rgtvault` (the
daemon itself, if it is compromised) can edit or delete the live file and **its own archives**. Redaction protects
what is *written*; it does nothing for what can be *erased afterwards*. If you need a record the daemon cannot
alter, use one of:

- **journald** (the default): the daemon keeps writing the same records to stderr, so the journal always holds a copy
  that root-owned `journald` stores and, with `Seal=yes` (`deploy/journald.conf.d/rgt-vault.conf`), seals. The
  `rgtvault` user can neither read nor modify stored journal segments. This is why `--log-file` *adds* a file
  instead of replacing stderr.
- **off-host shipping**: `systemd-journal-upload`, or rsyslog/syslog-ng with TLS, to a collector the host cannot write.
- **a root-owned archive directory** fed by a root-run copy job that reads the files without following symlinks
  (and never `chown`s or `chmod`s anything in the daemon-owned directory).

The audit chain (`rgt-vault audit`, `verify-audit`) is the tamper-evident record of *security decisions*; a deleted
log file does not delete it.

## Writing to the log from your own code

Packages log through `logging.For("component")`, which returns the process logger tagged with the component, and
`logging.AsLogf(logger)` adapts it to the printf-style hooks that remain (`approval.LogNotifier.Logf`,
`server.StackOptions.Logf`). `rgt-vault serve` installs the hardened logger as the `slog` default, so these (and any
stray `log.Printf`) all reach the same Redactor. A test installs it with `logtest.Install(t, &buf)`
(`go/internal/logging/logtest`).

The Redactor works on shape, not on meaning: it removes `key=value` pairs whose key names a credential, `Bearer …`
and `Authorization:` values, URL passwords, PEM keys, `otpauth://` URIs and bare 43/44-character vault tokens after
`=` or `:`. A bare token that is a path segment (`/v1/x/<token>`) is deliberately left alone, so paths stay readable:
do not put a credential in a log message, and do not put it in a URL path.

Two limits to know. A path segment is removed from a logged *path* when it is a vault token (44 characters ending in
`=`; or an unpadded 43-character string that mixes upper case, lower case and digits with high entropy), but an
ordinary 43-character secret name such as `stripe-live-key-billing-svc-2024-eu-west-1a` stays readable. And the
security-event details are server-built `key=value` text: `token=<short id>` and `secret=<ns/name>` are logged as
`token_id=` and `secret_name=` (public identifiers), but a *future* free-text detail that contains `?secret=…` or
`token=…` with a non-id value would be redacted (the Redactor treats those keys as credentials), so build details
with those two keys only for ids and names.
