# Running rgt-vault at boot on Windows

`rgt-vault serve` starts at boot as a **scheduled task** that runs as `SYSTEM`, with the master key sealed by
**DPAPI** (`--provider platform`). This was run end to end on the lab's Windows 11 Pro 25H2 VM on 2026-11-30:
the task started after a VM reboot, the server opened the vault, and a `use` call succeeded (evidence at the
end).

**Why a scheduled task and not `sc.exe create`.** `serve` is an ordinary console program. It does not answer the
Windows service control manager (there is no service-handler code in the repository), so `sc.exe` cannot manage
it. A wrapper such as NSSM or WinSW might work; it has not been tried and is not supported here.

**Why DPAPI and not the keyring.** The default `keyring` provider uses Credential Manager, which needs an
interactive logon session. A task at boot has none: the open fails with `A specified logon session does not
exist` (error 1312). DPAPI works without a logon.

**What DPAPI protects here.** `provider seal dpapi` seals the master secret with the *machine* scope, so the blob
works for any account on this machine, `SYSTEM` included, and for nobody on another machine or a copied disk.
It also means any local account that can **read the blob file** can unseal it. The ACLs below are therefore
part of the protection, not decoration. Administrators and `SYSTEM` can always read it; that is the limit of
this provider (see the threat model in [providers.md](providers.md#threat-model)).

## Install

Run PowerShell **as Administrator**. Paths are the defaults of the install script; use your own and pass them
as parameters (the test run used a throw-away folder and port).

**1. The binary and the state folder.** Put `rgt-vault.exe` in `C:\Program Files\rgt-vault\`, where only
Administrators, SYSTEM and TrustedInstaller can write. This matters: the task runs the program as SYSTEM at every
boot, so whoever can replace it gets SYSTEM. The install script refuses an exe (or a folder above it) that a
non-administrator could change or rename. Then make the state folder, mark it as the vault's and lock it to
`SYSTEM` and Administrators:

```powershell
$d = 'C:\ProgramData\rgt-vault'
New-Item -ItemType Directory $d -ErrorAction Stop | Out-Null          # stops if it exists: see below
New-Item -ItemType File "$d\.rgt-vault-state" -ErrorAction Stop | Out-Null   # the script refuses a folder without it
icacls $d /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'
```

Do not reuse a folder that already exists unless you made it yourself from this elevated prompt: a standard user
who created it **owns** it, and an owner can always rewrite its ACL, so no `icacls` command locks the owner out.
The install script refuses a state folder (or anything in it) that is not owned by SYSTEM, Administrators or
TrustedInstaller, that contains a link, or that is inside a user profile; it replaces the folder's ACL exactly
(owner Administrators, no inheritance, SYSTEM and Administrators only, whatever explicit entries were there)
and, if the folder does not exist, creates it and the marker for you.

`*S-1-5-18` is `SYSTEM` and `*S-1-5-32-544` is Administrators (the SIDs work on every language of Windows).
Without this step the folder inherits the parent's entries. On the test VM `C:\` gave `BUILTIN\Users` read
access and `Authenticated Users` modify access, and a new folder under it inherited both.

**2. Seal the master key.** `--generate` makes a new 32-byte key and never prints it:

```powershell
$S = 'C:\ProgramData\rgt-vault'
$env:VAULT_DPAPI_BLOB = "$S\sealed.bin"
& 'C:\Program Files\rgt-vault\rgt-vault.exe' provider seal dpapi --generate --system-service --out $env:VAULT_DPAPI_BLOB
```

The blob file is created with a protected ACL. `--system-service` (use it when the scheduled task of step 4 will read
the blob) grants only `SYSTEM` and Administrators; without it the ACL grants you and `SYSTEM`, which is right when you
run `serve` yourself but is refused by a `serve` running as `SYSTEM` (see below). Keep an offline backup of the
vault *and* know that the blob only opens on this machine: if the machine is lost, so is the vault, unless you
also keep the key some other way (see "Back up" below).

**3. Policy and vault.** Write a policy (`policy.yaml`, see [policies.md](policies.md); without one every
request is denied). Then:

```powershell
$x = 'C:\Program Files\rgt-vault\rgt-vault.exe'
& $x --provider platform --db "$S\vault.db" --policy "$S\policy.yaml" init `
    --token-store "$S\tokens.json" --operator-token-file "$S\operator.token"
& $x --provider platform --db "$S\vault.db" --policy "$S\policy.yaml" token --store "$S\tokens.json" `
    mint --agent myagent --out "$S\myagent.token"
```

`init` writes `tokens.json` (hashes only), `operator.token` and, with `--harness-key-file`, an HMAC key. Each of
these, `token mint --out` and `enroll-2fa --out` is created with a **protected DACL: full control for the
creating user and `SYSTEM`, nothing inherited, nobody else**. Give an agent its token by copying the file to
the agent's account and granting that one account read access (`icacls file /grant 'DOMAIN\agent:R'`).

**4. Register the task.** `deploy\windows\install-rgt-vault-task.ps1` does it (the system's execution policy
blocks unsigned scripts by default; `-ExecutionPolicy Bypass` here affects only this one process):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File deploy\windows\install-rgt-vault-task.ps1 -Start
```

It checks the exe, the policy file and the blob (a link, a foreign owner or a write entry for a non-administrator on
the file, its folder or a folder above it stops it, with the reason and the safe default path; UNC paths are refused;
`-SkipExeAclCheck` skips the exe check, prints a warning and is for throw-away machines only) and the state folder
(see step 1), replaces the folder ACL exactly, then registers the task `rgt-vault`: trigger *at startup* (`-StartDelaySeconds N` delays
it), account `SYSTEM`, restart on failure (60 times, a minute apart: a task that fails 60 times in a row stays
stopped, so watch `serve.log`), no time limit, and the equivalent of

```
cmd /c set "VAULT_DPAPI_BLOB=C:\ProgramData\rgt-vault\sealed.bin"&& set APP_ENV=production&&
    "C:\Program Files\rgt-vault\rgt-vault.exe" serve --provider platform --db ...\vault.db --policy ...\policy.yaml
    --token-store ...\tokens.json --host 127.0.0.1 --port 8765 >> ...\serve.log 2>&1
```

The environment variable is set for that process only; no machine-wide variable is created. Extra `serve`
flags (`--require-approval --totp-secret-file ...`, TLS) go in `-ExtraServeArgs`; each is quoted, and a path with
`& | ^ % < >` or a quote is refused because the line passes through `cmd.exe`. `-Start` starts it now and waits
for `/healthz`.

**5. Use it.** From any account that holds a token:

```powershell
$env:RGT_VAULT_TOKEN_FILE = "$S\myagent.token"
'a secret value' | & $x set DEMO --namespace demo --purpose setup
& $x use DEMO --namespace demo --action echo --purpose check
```

## What `serve` does with the files

At every start `serve` checks the token store (with `--legacy-shared-token`, also the legacy token files); `init`
checks the operator token the same way when the file already exists. A file whose DACL is protected, has no
inherited entry, is owned by the account running `serve`, `SYSTEM` or Administrators, and names only those three is
left alone. Anything else (inherited entries, Users, Everyone, Authenticated Users, Guests, another account, a deny
entry, an unprotected DACL, whatever the access) is replaced by a protected DACL. This is close to the rule the
`secfile` reader applies to key files (current user, SYSTEM, Administrators), but not identical: `secfile` also
tolerates deny and inherit-only entries, `serve` rewrites them, and a file owned by anyone else makes `serve`
fail with a `takeown` hint, as `secfile` refuses it. The replacement depends on who runs `serve`:

- an ordinary account: that account and `SYSTEM`;
- `SYSTEM` (the scheduled task): `SYSTEM` and Administrators. The administrator who ran `init` keeps access
  through the Administrators group, **from an elevated prompt**; a non-elevated shell no longer reads
  `tokens.json` after the first start. (`operator.token` is not touched by `serve`; it keeps the DACL `init`
  gave it.)

`vault.db`, its `-wal` and `-shm` files and the log file (`--log-file`) hold ciphertext only, but they get the same
protected DACL as defence in depth (RGT-550): whenever `init` or `serve` opens the database, and whenever the log
file is opened or reopened, `rgt-vault` makes each of them owner-only by the rules above (the account running it
and `SYSTEM`; `SYSTEM` and Administrators when it runs as `SYSTEM`). A folder that `rgt-vault` creates itself (the
database's or the log file's, when it did not exist) gets the same protected DACL with entries that files and
subfolders inherit, so SQLite's `-wal` and `-shm`, which it creates lazily, are owner-only from the moment they
exist. A folder that already exists (such as the state folder from step 1) is **not** touched: its ACL is yours to
set, and the files in it are restricted one by one. Two consequences. An account that could read `vault.db` only
through the folder's ACL (a second operator account, a backup agent) can no longer open it: grant it access
file by file, or run `serve` as that account. And a vault made from an elevated prompt (the files are owned by
Administrators) and then served by the `SYSTEM` task is rewritten to `SYSTEM` and Administrators at the first start,
like `tokens.json`. A `vault.db` **owned by an ordinary account** is different: `serve` as `SYSTEM` rewrites the ACL,
then refuses to start because the owner could change it back (`... is owned by PC\user, not by you, SYSTEM or
Administrators`); from an elevated prompt run `takeown /a /f <file>` (`/a` makes Administrators the owner; without it
the owner is you, which `SYSTEM` does not accept either) and start again. `keychain.json` is not
restricted (it holds the wrapped data key, not a secret by itself) and keeps the state folder's ACL. That is why
step 1 matters. `serve` does not touch `sealed.bin`, `operator.token`, the harness key or the TOTP secret; they
keep the DACL they were created with, but the DPAPI provider now refuses a `sealed.bin` whose ACL names any other
account (see below).

**The DPAPI blob is checked when it is read (RGT-551).** The blob is sealed with the machine scope, so any local
account that can read the file can unseal it. `--provider platform` therefore reads `sealed.bin` through the same
check as a key file: the owner must be you, `SYSTEM` or Administrators, the DACL must exist, and every allow entry
may name only **the account that runs `serve`**, `SYSTEM` or Administrators (Users, Everyone, Authenticated Users and
any other account are refused). The threat model is a standard local account that can read the file; `serve` cannot
tell such an account from the administrator who sealed the blob, so a named entry for the sealing user is refused
when `serve` runs as someone else, in particular as `SYSTEM`. **This can refuse an existing install**, and it does
refuse every install made by the steps of an earlier version of this guide: `provider seal dpapi` run from an
elevated prompt writes `you:(F) SYSTEM:(F)`, and the scheduled task runs as `SYSTEM`, for which `you` is "another
account". The same goes for a blob made by an older build, copied by hand into `C:\ProgramData`, or restored from a
backup (it keeps the folder's ACL, usually with `Users:(RX)`). The error names the file and the account. To repair:

```powershell
# a task that runs as SYSTEM (what the guide sets up): SYSTEM and Administrators only
& 'C:\Program Files\rgt-vault\rgt-vault.exe' provider repair-acl --system-service C:\ProgramData\rgt-vault\sealed.bin
# a serve you run yourself: you and SYSTEM only
& 'C:\Program Files\rgt-vault\rgt-vault.exe' provider repair-acl C:\ProgramData\rgt-vault\sealed.bin
```

`--system-service` also makes Administrators the owner of the file (a `SYSTEM` `serve` refuses a blob owned by anyone
else): run it from an **elevated** prompt; from any other it fails and changes nothing, instead of printing success for
a blob the task would refuse. `deploy\windows\install-rgt-vault-task.ps1` now does the first for the blob it is given.
Plain `icacls` needs two steps, because `icacls /inheritance:r /grant:r ...` removes only the *inherited* entries and
leaves an explicit one for the sealing user. Do them in this order (the other way round, `icacls /reset` first makes the
file inherit the folder's `Users:(RX)` for a moment, and anyone who reads it then can unseal it); the first command
makes the owner-only set, the second removes the sealer (`whoami` is the account that is running, that is, the one that
sealed it; checked on the lab VM from PowerShell and from a `.bat` file; at a `cmd.exe` prompt write
`for /f %i in ('whoami') do icacls ...\sealed.bin /remove:g %i`):

```powershell
icacls C:\ProgramData\rgt-vault\sealed.bin /inheritance:r /grant:r '*S-1-5-18:F' '*S-1-5-32-544:F'
icacls C:\ProgramData\rgt-vault\sealed.bin /remove:g (whoami)
```

(or `provider seal dpapi --force --system-service` again with the same key, `--master-file`).
`RGT_VAULT_INSECURE_KEY_ACL=1` accepts the blob anyway with a warning, for diagnosis only.

## Who can read what (the boundary)

The account that ran steps 2 and 3 keeps **full control** of `sealed.bin`, `operator.token`, `harness.key`,
`totp.secret` and the agent tokens it minted (they were created for that user and SYSTEM). Machine-scope DPAPI
means anyone who reads `sealed.bin` can unseal it. So an agent that runs as that same account, or as any
Administrator, is inside the boundary and can open the vault directly. For the boundary to mean anything:

- run agents as **separate, non-administrator accounts**, and give each only its own token file
  (`icacls file /grant 'DOMAIN\agent:R'`);
- after setup, take your own account out of the files you do not need to read as that user. Run this from an
  **elevated** prompt (verified on the lab VM on 2026-11-30):

  ```powershell
  $f = "$S\sealed.bin"
  icacls $f /inheritance:r /grant:r '*S-1-5-18:F' '*S-1-5-32-544:F' /remove:g (whoami)
  icacls $f /setowner Administrators
  ```

  `(whoami)` is `DOMAIN\user` as Windows knows it; `$env:USERDOMAIN` can be wrong (it said `WORKGROUP` on the
  lab VM, and `icacls /remove:g` then silently processed 0 files). `/grant:r` alone does **not** remove your own
  entry, and as long as you own the file you can re-grant yourself, which is why `/setowner` is part of it.

What this does and does not do. After those two commands a **non-elevated** process of the same user, such as an
agent started from your normal prompt, cannot read the file, cannot `icacls /grant` itself back and cannot
`/setowner` it (on the VM: `Access to the path … is denied`, `Failed processing 1 files`). Administrators and
`SYSTEM` keep full control, so an elevated prompt reads it again. The installing account therefore stays inside the
boundary whenever it is elevated, and any agent that runs as an administrator, elevated or able to elevate without
a prompt, is inside it too. For a real boundary run agents as separate standard accounts.

## Operate

| Task | Command |
|---|---|
| Status | `Get-ScheduledTask rgt-vault \| Get-ScheduledTaskInfo` and `Invoke-RestMethod http://127.0.0.1:8765/healthz` |
| Log | `Get-Content C:\ProgramData\rgt-vault\serve.log -Tail 30` (tokens are never logged) |
| Restart | `Stop-ScheduledTask rgt-vault; Start-ScheduledTask rgt-vault` |
| Remove | `install-rgt-vault-task.ps1 -Remove` (keeps the folder and the vault) |
| Upgrade | stop the task, replace `rgt-vault.exe`, start the task |

After a reboot the server needs a short while: in the test, the task started 11 s after boot and the server
was listening about 50 s after boot, while the first start on a running machine took a few seconds. The cause
was not investigated and is not claimed. To see where the time goes, compare the task's `LastRunTime`
(`Get-ScheduledTaskInfo`), the process's `CreationDate` (`Get-CimInstance Win32_Process -Filter
"Name='rgt-vault.exe'"`) and the timestamp of the `Starting HTTP server` line in `serve.log`; `-StartDelaySeconds`
delays the whole task. A client that starts at boot should retry `/healthz`. `serve.log` is appended to and never
rotated: stop the task, move the file, start the task.

**Kill switch (RGT-540).** Add `--freeze-file C:\ProgramData\rgt-vault\freeze\frozen` to the task's `serve`
arguments; creating that file freezes every vault operation and agent call, deleting it unfreezes (Windows has no
freeze signals). At start `serve` checks the directory (RGT-553): it must exist, must not be a reparse point, and
the directory and every folder above it must be owned by you, `SYSTEM`, Administrators or TrustedInstaller; the
directory's ACL must not give any other account the right to add files, delete files, delete or rename it, or
change its ACL or owner (an account that can only read it, such as `Users:(RX)`, is fine), and no folder above it may let another account
delete, rename or re-permission it. An entry that only applies to what is made in the folder later (inherit-only
`(OI)(IO)`) counts when files inherit it and it grants delete, `WRITE_DAC` or ownership: the freeze file made later
carries it. A drive root (`C:\`) is refused (stock `C:\` gives Authenticated Users Modify on what is made in it),
a conditional allow entry counts as an allow entry, and if the freeze file already exists its own ACL is checked too. Otherwise `serve` refuses to start and names the account, because whoever can write there can
delete the file and lift the freeze; `--allow-writable-freeze-dir` accepts it with a warning. Create the `freeze`
folder yourself and give write access only to Administrators and SYSTEM (for example
`icacls C:\ProgramData\rgt-vault\freeze /inheritance:r /grant:r "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-18:(OI)(CI)F"`).
The task runs as `SYSTEM`, so it can
still look the file up. If `serve` runs as another account, grant that account read (`RX`)
too: a freeze file `serve` cannot check counts as present, so the vault would stay frozen. See
[Security model](../concepts/security-model.md#kill-switch-freeze).

**Back up** `vault.db`, `keychain.json` and `sealed.bin` together. The blob only opens on this machine; to be
able to restore on another machine, seal a copy of the key yourself beforehand
(`provider seal file --generate` gives a key file you can store offline, then `provider seal dpapi
--master-file`).

## Evidence (lab VM `windows-pro`, Windows 11 Pro 25H2, user `tester`)

Two runs on 2026-11-30, both with throw-away folders and port 18765 that were removed afterwards.

**Run 1, files as created** (`init`, `token mint --out`, `enroll-2fa --out`, `provider seal dpapi`), from `icacls`:

```
sealed.bin      WINPRO\tester:(F)   NT AUTHORITY\SYSTEM:(F)
tokens.json     WINPRO\tester:(F)   NT AUTHORITY\SYSTEM:(F)
operator.token  WINPRO\tester:(F)   NT AUTHORITY\SYSTEM:(F)
harness.key     WINPRO\tester:(F)   NT AUTHORITY\SYSTEM:(F)
demo.token      WINPRO\tester:(F)   NT AUTHORITY\SYSTEM:(F)
totp.secret     WINPRO\tester:(F)   NT AUTHORITY\SYSTEM:(F)
```

**Run 2, the script as it is now** (exe in `C:\Program Files\rgt541-test\`, state in
`C:\ProgramData\rgt541-test\`):

- The install script refused: an exe in a user-writable folder (`WINPRO\tester has FullControl`), a state folder
  without `.rgt-vault-state`, and an extra argument containing `&`. It accepted the exe under `Program Files`.
- After the task had run `serve` as `SYSTEM`: `tokens.json` was `SYSTEM:(F)`, `Administrators:(F)` (re-written, the
  user's entry is gone); `operator.token`, `demo.token` and `sealed.bin` were unchanged (`tester:(F)`, `SYSTEM:(F)`).
- Reboot: boot 06:57:29, task `Running` (last run 06:57:45, with `-StartDelaySeconds 5`), `rgt-vault.exe` ran as
  `NT AUTHORITY\SYSTEM` from 06:58:06, `Starting HTTP server` at 06:58:14, `/healthz` `{"status":"ok"}`, and
  `use DEMO_KEY --action echo` returned `"ok": true, "secret_len": 28`, `"leaked_secret": false`. The secret was
  stored before the reboot, so the vault and the DPAPI blob survived it.

The first run of the earlier version of the script (boot 06:24:37, listening about 50 s after boot) gave the same
result.

### RGT-550, RGT-551, RGT-553 (2026-12-13, same VM, run as the administrator `tester`)

`rgt-vault.exe` before (master at 9326736) and after, `provider seal dpapi --generate`, `init`, then `serve --log-file`
running so that SQLite's `-wal` and `-shm` exist. In a folder that already existed (`C:\ProgramData\rgt550-*`, default
ACL, so `Users:(RX)` is inherited), `icacls` lists:

```
before   vault.db, -wal, -shm, serve.log   SYSTEM:(I)(F)  Administrators:(I)(F)  Users:(I)(RX)
after    vault.db, -wal, -shm, serve.log   SYSTEM:(F)  WINPRO\tester:(F)
         sealed.bin                         SYSTEM:(F)  WINPRO\tester:(F)
```

In a folder the tool created itself (`...\rgt550-fresh\state`, which did not exist) the folder is
`SYSTEM:(OI)(CI)(F)  WINPRO\tester:(OI)(CI)(F)` and the same four files show the same two entries. A one-shot
scheduled task run as `NT AUTHORITY\LOCAL SERVICE` could open the old `vault.db` (`READ OK`) and got `DENIED` on every
new file and on the blob. The DPAPI blob: a hand-copied blob (inherited `Users:(RX)`) was accepted by the old build,
and the new build exited with `DPAPI blob refused: ... an ACE grants access to BUILTIN\Users (BU)`; with
`RGT_VAULT_INSECURE_KEY_ACL=1` it started with two warnings; after
`icacls loose.bin /inheritance:r /grant:r '*S-1-5-18:F' '*S-1-5-32-544:F'` it started. Freeze folder: the old build
accepted `C:\ProgramData\rgt550-after` (`Users:(CI)(WD,AD,WEA,WA)`) with the note "restrict the directory's ACL
yourself"; the new build refused it (`directory ... lets BUILTIN\Users (BU) write to it`), accepted it with a warning
under `--allow-writable-freeze-dir`, and accepted a folder with only `SYSTEM:(OI)(CI)(F)` and
`Administrators:(OI)(CI)(F)` (its ancestors `C:\ProgramData` and `C:\` passed the ancestor check on Windows 11 25H2).
The new Go tests (`secfile`, `store`, `logging`, `providers`, `server`, `servecmd`) pass on the VM; the failures that
remain there (`TestExec*`, the real Credential Manager and keyring-race tests in `providers`, `TestCLIEndToEnd`) are the
same on the unchanged master build.

**Run under `SYSTEM` (2026-12-13, review of the change above).** `serve` started by a one-shot scheduled task as
`NT AUTHORITY\SYSTEM` against a blob sealed by the elevated `tester` (`WINPRO\tester:(F)  SYSTEM:(F)`): refused (`an ACE
grants access to WINPRO\tester`). After `icacls <blob> /inheritance:r /grant:r '*S-1-5-18:F' '*S-1-5-32-544:F'` + `icacls <blob> /remove:g (whoami)` (from PowerShell and from a batch file), after `provider repair-acl --system-service`, and for a blob made
by `provider seal dpapi --system-service` (`SYSTEM:(F)  Administrators:(F)`) it listened. With only `icacls /inheritance:r
/grant:r` the explicit `tester:(F)` entry stayed. `install-rgt-vault-task.ps1 -Start` turned `SYSTEM:(F) tester:(F)` into
`SYSTEM:(F) Administrators:(F)`, the task ran and `/healthz` answered; `vault.db` was then `SYSTEM:(F) Administrators:(F)`.
`--freeze-file C:\x` (drive root, stock `C:\` has `Authenticated Users:(OI)(CI)(IO)(M)`) and a folder with
`Users:(OI)(IO)(M)` were refused; the same folder with that entry removed started. A `vault.db` owned by a temporary local
account made `SYSTEM` refuse (`owned by WINPRO\rgt550std ... takeown /a /f`); `takeown /f` alone made `tester` the owner,
which `SYSTEM` also refuses, hence `/a`.
