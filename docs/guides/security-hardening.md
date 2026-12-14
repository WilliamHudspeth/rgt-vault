# Security hardening: process memory (Go line)

`rgt-vault serve` keeps the DEK, the KEK, the master secret while it is read,
and the plaintext of a secret while it is leased, in process memory. This page
lists what the Go server does about that, what you can still do yourself, and
what none of it can promise. The research behind it is
[go-memory-hygiene.md](../research/go-memory-hygiene.md) (RGT-32); the changes
are RGT-514 (OS controls), RGT-515 (wiping) and RGT-517 (one DEK copy).

None of this changes a file format, a derived key or a ciphertext.

## 1. No core dumps, no same-user memory reads (Linux)

At start-up, before the vault is opened, `serve` calls:

- `prctl(PR_SET_DUMPABLE, 0)`: the kernel then writes no core dump for the
  process, and `/proc/<pid>/mem`, `/proc/<pid>/environ`, `ptrace` and
  `process_vm_readv` need `CAP_SYS_PTRACE` instead of "same uid". A script that
  runs as the same user (for example an agent that escaped its sandbox on your
  account) can no longer read the keys out of the daemon, even where Yama's
  `ptrace_scope` is 0 or the reader is the daemon's own parent.
- `setrlimit(RLIMIT_CORE, 1)`, **soft and hard**: a second line. **0 is not
  enough:** with a `core_pattern` that pipes to a handler (Ubuntu's apport,
  systemd-coredump) a limit of 0 is ignored by the kernel, a limit of 1 is not.
  RGT-32 measured a dump with `RLIMIT_CORE=0` on such a host (apport) and none
  with 1. The soft limit is the one the kernel checks and the one children
  inherit, so it is set too (a shell's default of soft 0 / hard unlimited would
  otherwise stay soft 0). If a parent already fixed the hard limit at 0 it
  cannot be raised without privilege: that is logged as a `WARNING` (dumpable=0
  still stops a dump) and the units therefore say `LimitCORE=1`, not 0.

The log says so on every start: `memory hardening on: PR_SET_DUMPABLE=0,
RLIMIT_CORE=1/1 (soft/hard)`. A step that fails (a seccomp profile that forbids
`prctl`) is a `WARNING` and the daemon keeps running.

**What still works.** `TestServeHardeningEndToEnd` runs the real binary with the
hardening on and checks that it reads its key file (through the same `secfile`
reader as a systemd credential; a real root-owned credential needs root and was
not exercised), opens the vault, creates its 0600 log file, answers `/healthz`
and notices the freeze file appearing and disappearing. Why it keeps working:
only the *files inside* `/proc/<pid>` change owner (to root), and a process may
always read its own `/proc/self`. `dumpable` is reset by `exec` for an ordinary
program, so a hook or helper that `serve` starts later is a normal process
(reasoned from the kernel's behaviour, not tested).

**What stops working: debugging.** `dlv attach`, `gdb -p`, `strace -p`, `gcore`
and the kernel's own crash dump need the process to be dumpable. For a debugging
session, opt out:

```
rgt-vault serve --no-memory-hardening ...
# or
RGT_VAULT_NO_MEMORY_HARDENING=1 rgt-vault serve ...
```

The opt-out is logged as a `WARNING` on every start that uses it. Do not leave
it on in production.

**When it matters.** The same-user protection is worth something only where that
user cannot also read the master secret directly: with `--provider file` under
your own account, or a Secret Service keyring that any process of the session
can ask, a same-uid attacker can get the key without touching the daemon's
memory. Run the daemon as its own account (the units do) and keep the master
key out of reach of the accounts you are defending against.

**When it matters.** The same-user protection is worth something only where that
user cannot also read the master secret directly: with `--provider file` under
your own account, or a Secret Service keyring that any process of the session
can ask, a same-uid attacker can get the key without touching the daemon's
memory. Run the daemon as its own account (the units do) and keep the master
key out of reach of the accounts you are defending against.

**What it is not.** Root, or a debugger started as root, still reads the
process. A kernel exploit still does. Code that read the process before the
call (it is the first thing `Run` does, before the vault is opened) is not
stopped. It does nothing about swap: see the unit.

### systemd

`deploy/rgt-vault-go.service` and `deploy/rgt-vault-go-file.service` add:

| Directive | Why |
|---|---|
| `LimitCORE=1` | No core file, for both a file and a piped `core_pattern` (apport, systemd-coredump ignore 0 but honour 1). **Not 0:** with a hard limit of 0 the daemon cannot raise its own soft limit to 1, and a transient unit with `LimitCORE=0` was seen to core-dump through apport while `LimitCORE=1` was not. It matters when the in-process hardening is opted out or cannot run. |
| `MemorySwapMax=0` | The service's cgroup may not swap (cgroup v2, systemd 232 or newer). On a cgroup v1 host systemd logs that it is ignored; then disable swap for the host or encrypt it. |

`ProtectProc=invisible` and `ProcSubset=pid` were already there: processes of
other users are hidden from the daemon's `/proc`. `scripts/lint_systemd_units.sh` fails a unit that
runs `rgt-vault serve` without `LimitCORE=1` and `MemorySwapMax=0`.

### Other platforms: not implemented

- **macOS.** `ptrace(PT_DENY_ATTACH)` exists but is deliberately **not** used: it
  makes the process exit when a debugger attaches, it is a debugger-evasion
  technique that security tools flag, and it does not stop a core dump. Not
  implemented, unverified (no macOS host in this run).
- **Windows.** There is no per-process switch with the same effect for a reader
  running as the same user. Running the service as its own account (see
  [windows-service.md](windows-service.md)) keeps other accounts out. Crash
  dumps are a Windows Error Reporting setting (the `LocalDumps` registry key).
  Not implemented, unverified.

## 2. Wiping what Go lets us wipe (RGT-515)

All secret buffers are cleared with one helper, `internal/memwipe.Wipe`
(`clear` plus `runtime.KeepAlive`). New in this change: `kdf.Derive` wipes the
Argon2id output, the 64-byte HKDF-SHA512 binding material and the expanded
nonce before it returns (on every path); the TOTP secret file and the harness
HMAC key are read into one buffer sized from the file (`secfile.OpenSecret`
no longer goes through `io.ReadAll`, which leaves chunk copies; this also covers
the master key file), decoded into the verifier's own key and wiped; the
`two_factor` hook's configured secret has its conversion buffer wiped (the hook
keeps one copy for its lifetime, as it needs it); `totp.NewReplayGuardedVerifierBytes` takes `[]byte` so the secret is
never turned into a string on the way.

**What this does not and cannot do.** Be careful with the word "wipe":

- Go copies. A `string(b)` conversion, `append` growth, `json.Marshal`, an
  `io.Reader` buffer and a growing goroutine stack each leave a copy that no
  code of ours can reach. A string is immutable and cannot be wiped at all.
- Libraries keep state of their own: `crypto/aes` expands the key into a
  schedule, `x/crypto/hkdf` keeps its pseudo-random key inside the reader, and
  `x/crypto/argon2` fills (and drops, unwiped) a block matrix of `MemoryCost`
  KiB (256 MiB by default).
- A wiped buffer is only as good as the moment: a swap file, a hibernation image
  or a core dump taken *before* the wipe contains the secret.

The measured effect (RGT-32): without these changes a scan of process memory
after `Close` still found the KEK 3-4 times and the Argon2 output 1-5 times.
The honest summary is "fewer copies, shorter lifetime", not "no copies". The
experimental `runtime/secret` package (RGT-516, a separate decision) is the only
route we know that reaches the library-internal copies.

## 3. One DEK copy and a cached cipher (RGT-517)

The vault used to hold its own `[]byte` copy of the DEK next to the
keychain manager's, and every encrypt or decrypt built a new AES-GCM cipher and
left its key schedule on the heap. Now `keychain.Manager` holds the only DEK
byte copy; the vault keeps one `crypto.Cipher` (the AES-GCM AEAD) per DEK, built
when the DEK is installed (open, reload after another process rotated, DEK
rotation) and shared by all requests. It is safe for concurrent use: Seal and
Open of a GCM value take their own nonce and output buffer. A rotation, or the
stale-handle reload, replaces the cipher and wipes the old key bytes; `Close`
drops the cipher and wipes the Manager's copy.

What this does **not** give you, measured: an AES-256 key schedule contains the
raw key, and the stdlib builds two per cipher (`aes.NewCipher`, then
`cipher.NewGCM` copies it by value into the GCM). Neither can be zeroed from
outside. A live process therefore holds the Manager's copy plus one live
schedule, and every build (open, DEK rotation, stale reload) leaves one garbage
schedule until the allocator reuses it: the DEK was found 3 times in memory. The
change replaces "two schedules per operation" with "a bounded number per DEK",
not erasure.
