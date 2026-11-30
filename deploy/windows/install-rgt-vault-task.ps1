#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Runs `rgt-vault serve` at boot as a scheduled task (SYSTEM) with the DPAPI
  master-key provider. Guide: docs/guides/windows-service.md (RGT-541).

.DESCRIPTION
  Prerequisite (once, before this script): the vault exists and the DPAPI blob
  is sealed, see the guide, steps 2-4. This script only
    1. locks the state folder to SYSTEM and Administrators (no inheritance),
    2. registers the task: trigger "at startup", account SYSTEM, restart on
       failure (3 tries, 1 minute apart), no time limit,
    3. optionally starts it now.
  `serve` is a console program, not a Windows service (it does not speak the
  service control protocol), so a scheduled task is the supported way. The
  task appends stdout/stderr to <StateDir>\serve.log (tokens are never logged).

  -Remove unregisters the task (the state folder and the vault are kept).

.EXAMPLE
  .\install-rgt-vault-task.ps1 -Start
  .\install-rgt-vault-task.ps1 -Remove
#>
[CmdletBinding()]
param(
    [string]$Exe      = 'C:\Program Files\rgt-vault\rgt-vault.exe',
    [string]$StateDir = 'C:\ProgramData\rgt-vault',
    [string]$Policy   = '',                 # default: <StateDir>\policy.yaml
    [string]$Blob     = '',                 # default: <StateDir>\sealed.bin
    [string]$TaskName = 'rgt-vault',
    [int]$Port        = 8765,
    [string[]]$ExtraServeArgs = @(),        # e.g. '--require-approval','--totp-secret-file','C:\...\totp.secret'
    [switch]$Start,
    [switch]$Remove
)
$ErrorActionPreference = 'Stop'

if ($Remove) {
    if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
        Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
        "Removed task '$TaskName'. $StateDir and the vault are untouched."
    } else { "No task '$TaskName'." }
    return
}

if (-not $Policy) { $Policy = Join-Path $StateDir 'policy.yaml' }
if (-not $Blob)   { $Blob   = Join-Path $StateDir 'sealed.bin' }
foreach ($p in @($Exe, $Policy, $Blob, (Join-Path $StateDir 'vault.db'), (Join-Path $StateDir 'tokens.json'))) {
    if (-not (Test-Path -LiteralPath $p)) { throw "missing: $p (run the guide's steps 1-4 first)" }
}

# 1. The folder: SYSTEM and Administrators only, inherited entries removed.
#    (Each secret file also carries its own owner + SYSTEM DACL.)
icacls $StateDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
if ($LASTEXITCODE -ne 0) { throw "icacls failed on $StateDir" }

# 2. The task. cmd /c sets VAULT_DPAPI_BLOB for this process only; no machine-wide variable.
$serve = @('serve', '--provider', 'platform', '--db', "`"$StateDir\vault.db`"", '--policy', "`"$Policy`"",
           '--token-store', "`"$StateDir\tokens.json`"", '--host', '127.0.0.1', '--port', $Port) + $ExtraServeArgs
$cmdline = "/c set `"VAULT_DPAPI_BLOB=$Blob`"&& set APP_ENV=production&& `"$Exe`" $($serve -join ' ') >> `"$StateDir\serve.log`" 2>&1"
$action    = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\cmd.exe" -Argument $cmdline -WorkingDirectory $StateDir
$trigger   = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$settings  = New-ScheduledTaskSettingsSet -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) `
             -ExecutionTimeLimit ([TimeSpan]::Zero) -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
             -MultipleInstances IgnoreNew
Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings `
    -Description 'rgt-vault serve (DPAPI master key), RGT-541' -Force | Out-Null
"Registered task '$TaskName' (at startup, as SYSTEM)."

# 3. Optionally start it now.
if ($Start) {
    Start-ScheduledTask -TaskName $TaskName
    for ($i = 0; $i -lt 30; $i++) {
        try { $r = Invoke-RestMethod "http://127.0.0.1:$Port/healthz" -TimeoutSec 2; "healthz: $($r | ConvertTo-Json -Compress)"; return } catch { Start-Sleep 1 }
    }
    throw "the server did not answer on port $Port in 30 s; read $StateDir\serve.log"
}
