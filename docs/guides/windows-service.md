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

**1. The binary and the state folder.** Put `rgt-vault.exe` where only Administrators can write
(`C:\Program Files\rgt-vault\`). Make the state folder and lock it to `SYSTEM` and Administrators:

```powershell
New-Item -ItemType Directory 'C:\ProgramData\rgt-vault' | Out-Null
icacls 'C:\ProgramData\rgt-vault' /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'
```

`*S-1-5-18` is `SYSTEM` and `*S-1-5-32-544` is Administrators (the SIDs work on every language of Windows).
Without this step the folder inherits the parent's entries. On the test VM `C:\` gave `BUILTIN\Users` read
access and `Authenticated Users` modify access, and a new folder under it inherited both.

**2. Seal the master key.** `--generate` makes a new 32-byte key and never prints it:

```powershell
$S = 'C:\ProgramData\rgt-vault'
$env:VAULT_DPAPI_BLOB = "$S\sealed.bin"
& 'C:\Program Files\rgt-vault\rgt-vault.exe' provider seal dpapi --generate --out $env:VAULT_DPAPI_BLOB
```

The blob file is created with a protected ACL that grants only you and `SYSTEM`. Keep an offline backup of the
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

It re-applies the folder ACL of step 1, then registers the task `rgt-vault`: trigger *at startup*, account
`SYSTEM`, restart on failure (3 times, a minute apart), no time limit, and the equivalent of

```
cmd /c set "VAULT_DPAPI_BLOB=C:\ProgramData\rgt-vault\sealed.bin"&& set APP_ENV=production&&
    "C:\Program Files\rgt-vault\rgt-vault.exe" serve --provider platform --db ...\vault.db --policy ...\policy.yaml
    --token-store ...\tokens.json --host 127.0.0.1 --port 8765 >> ...\serve.log 2>&1
```

The environment variable is set for that process only; no machine-wide variable is created. Extra `serve`
flags (`--require-approval --totp-secret-file ...`, TLS) go in `-ExtraServeArgs`. `-Start` starts it now and
waits for `/healthz`.

**5. Use it.** From any account that holds a token:

```powershell
$env:RGT_VAULT_TOKEN_FILE = "$S\myagent.token"
'a secret value' | & $x set DEMO --namespace demo --purpose setup
& $x use DEMO --namespace demo --action echo --purpose check
```

## What `serve` does with the files

At every start `serve` checks the token store and the operator token. A file whose DACL is already a protected
one that names only `SYSTEM`, the account running `serve` and individual user accounts is left alone (so a
`SYSTEM` task does not lock out the Administrator who ran `init`). Anything else is replaced by a protected
DACL for the account running `serve` and `SYSTEM`: inherited entries and group entries (Administrators, Users,
Everyone, Authenticated Users) are removed. An unprotected file copied in from a profile folder is repaired
this way.

`vault.db` and `keychain.json` are not secrets in themselves (the data is encrypted) and keep the state
folder's ACL. That is why step 1 matters.

## Operate

| Task | Command |
|---|---|
| Status | `Get-ScheduledTask rgt-vault \| Get-ScheduledTaskInfo` and `Invoke-RestMethod http://127.0.0.1:8765/healthz` |
| Log | `Get-Content C:\ProgramData\rgt-vault\serve.log -Tail 30` (tokens are never logged) |
| Restart | `Stop-ScheduledTask rgt-vault; Start-ScheduledTask rgt-vault` |
| Remove | `install-rgt-vault-task.ps1 -Remove` (keeps the folder and the vault) |
| Upgrade | stop the task, replace `rgt-vault.exe`, start the task |

After a reboot the server needs a short while: in the test, the task started 11 s after boot and the server
was listening about 50 s after boot (the first start, on a quiet machine, took a few seconds; the cause of the
slower boot-time start was not investigated). A client that starts at boot should retry `/healthz`.

**Back up** `vault.db`, `keychain.json` and `sealed.bin` together. The blob only opens on this machine; to be
able to restore on another machine, seal a copy of the key yourself beforehand
(`provider seal file --generate` gives a key file you can store offline, then `provider seal dpapi
--master-file`).

## Evidence (2026-11-30, lab VM `windows-pro`, Windows 11 Pro 25H2, user `tester`)

Throw-away folder `C:\rgt541-test\state`, port 18765, removed afterwards. Files as created by `init`,
`token mint --out` and `enroll-2fa --out`, from `icacls`:

```
sealed.bin      WINPRO\tester:(F)   NT AUTHORITY\SYSTEM:(F)
tokens.json     WINPRO\tester:(F)   NT AUTHORITY\SYSTEM:(F)
operator.token  WINPRO\tester:(F)   NT AUTHORITY\SYSTEM:(F)
harness.key     WINPRO\tester:(F)   NT AUTHORITY\SYSTEM:(F)
demo.token      WINPRO\tester:(F)   NT AUTHORITY\SYSTEM:(F)
totp.secret     WINPRO\tester:(F)   NT AUTHORITY\SYSTEM:(F)
```

After the task had run `serve` as `SYSTEM`, `tokens.json`, `operator.token` and `demo.token` still showed the
same two entries. The folder after `install-rgt-vault-task.ps1`:

```
C:\rgt541-test\state  BUILTIN\Administrators:(OI)(CI)(F)   NT AUTHORITY\SYSTEM:(OI)(CI)(F)
```

Reboot: boot time 06:15:33, then `Restart-Computer -Force`; new boot 06:24:37; the task `rgt-vault` was
`Running` (started 06:24:48); `rgt-vault.exe` ran as `NT AUTHORITY\SYSTEM`; `/healthz` answered
`{"status":"ok"}`; `use DEMO_KEY --action echo` returned `"ok": true, "secret_len": 27` and
`"leaked_secret": false`. The secret had been stored before the reboot, so the vault and the DPAPI blob
survived it.
