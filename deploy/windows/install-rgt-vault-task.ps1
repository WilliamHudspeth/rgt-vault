#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Runs `rgt-vault serve` at boot as a scheduled task (SYSTEM) with the DPAPI
  master-key provider. Guide: docs/guides/windows-service.md (RGT-541).

.DESCRIPTION
  Prerequisite (once, before this script): the vault exists and the DPAPI blob
  is sealed, see the guide, steps 1-3. This script
    1. REFUSES unless the program that SYSTEM will run at every boot cannot be
       replaced by an ordinary user (see below),
    2. REFUSES unless the state folder, its parents and everything in it are
       owned by SYSTEM, Administrators or TrustedInstaller, contain no link,
       and are not inside a user profile; it CREATES the folder (and the
       marker file .rgt-vault-state) when it does not exist,
    3. replaces the DPAPI blob's ACL exactly (SYSTEM and Administrators only;
       rgt-vault refuses a blob that names any other account, RGT-551) and
       the state folder's ACL, exactly: owner Administrators, no
       inheritance, SYSTEM and Administrators only (any explicit entry that
       was there is gone),
    4. registers the task: trigger "at startup", account SYSTEM, restart on
       failure (60 tries, 1 minute apart), no time limit,
    5. optionally starts it now.

  Why the refusals: the task runs -Exe as SYSTEM, with -Policy, -Blob and the
  state folder as inputs. Anyone who can write to those, or rename a folder
  above them, or who OWNS the state folder (an owner can always rewrite its
  ACL, so locking it with icacls does not lock the owner out), gets SYSTEM or
  the vault at the next boot. The safe defaults are C:\Program Files\rgt-vault
  for the exe and C:\ProgramData\rgt-vault for the state.

  `serve` is a console program, not a Windows service (it does not speak the
  service control protocol), so a scheduled task is the supported way. The
  task appends stdout/stderr to <StateDir>\serve.log, which is not rotated
  (stop the task and move it when it is large). Tokens are never logged.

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
    [string[]]$ExtraServeArgs = @(),        # e.g. '--require-approval','--totp-secret-file','C:\Program Files\x\totp.secret'
    [int]$StartDelaySeconds = 0,            # delay after boot before the task starts
    [switch]$Start,
    [switch]$Remove,
    [switch]$SkipExeAclCheck                # DIAGNOSIS ONLY: tests on a throw-away machine
)
$ErrorActionPreference = 'Stop'
$Marker = '.rgt-vault-state'

function Fail($msg) { throw "install-rgt-vault-task: $msg" }

if ($Remove) {
    if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
        Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
        "Removed task '$TaskName'. The state folder and the vault are untouched."
    } else { "No task '$TaskName'." }
    return
}

# ---- 0. Arguments end up in a `cmd /c` line: no cmd metacharacters, no UNC paths. ----
$bad = '[&|^%<>"\r\n]'
foreach ($p in @($Exe, $StateDir, $Policy, $Blob) + $ExtraServeArgs) {
    if ($p -match $bad) { Fail "'$p' contains one of & | ^ % < > or a quote or newline, which cannot be passed safely through cmd.exe" }
}
foreach ($p in @($Exe, $StateDir, $Policy, $Blob)) {
    if ($p -and $p -match '^\\\\') { Fail "'$p' is a network (UNC) path: administrators of another machine are not trusted here. Use a local path." }
}
if ($TaskName -notmatch '^[A-Za-z0-9._-]+$') { Fail "-TaskName may only contain letters, digits, . _ -" }
if ($Port -lt 1 -or $Port -gt 65535) { Fail "-Port must be 1-65535" }
function Quote([string]$s) { '"' + ($s -replace '(\\+)$', '$1$1') + '"' }   # a trailing backslash before the closing quote must be doubled

$Exe = [System.IO.Path]::GetFullPath($Exe)
$StateDir = [System.IO.Path]::GetFullPath($StateDir).TrimEnd('\')
if (-not $Policy) { $Policy = Join-Path $StateDir 'policy.yaml' }
if (-not $Blob)   { $Blob   = Join-Path $StateDir 'sealed.bin' }
$Policy = [System.IO.Path]::GetFullPath($Policy); $Blob = [System.IO.Path]::GetFullPath($Blob)
$ci = [System.StringComparison]::OrdinalIgnoreCase
function Inside([string]$path, [string]$dir) { $path.StartsWith($dir.TrimEnd('\') + '\', $ci) }

# ---- 1. Helpers: who may modify a path? ----
$trusted = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')  # SYSTEM, Administrators, TrustedInstaller
$GenericBits = 0x10000000 -bor 0x40000000                                                                   # GenericAll, GenericWrite
$FullWrite = [int](0x2 -bor 0x4 -bor 0x10 -bor 0x100 -bor 0x10000 -bor 0x40 -bor 0x40000 -bor 0x80000 -bor $GenericBits)  # data, append, EA, attributes, delete, delete-child, DACL, owner
$StructWrite = [int](0x10000 -bor 0x40 -bor 0x40000 -bor 0x80000 -bor $GenericBits)                                      # delete, delete-child, DACL, owner (rename/replace a folder)
$RootWrite = [int](0x40 -bor 0x40000 -bor 0x80000 -bor $GenericBits)                                                      # on a drive root only delete-child matters
function Sid($identity) {
    # $identity is an IdentityReference (ACE) or a string (Get-Acl .Owner); either becomes a SID string.
    try {
        if ($identity -is [string]) {
            if ($identity -match '^S-1-') { return $identity }
            $identity = New-Object System.Security.Principal.NTAccount($identity)
        }
        $identity.Translate([System.Security.Principal.SecurityIdentifier]).Value
    } catch { "$identity" }
}
function Test-Untrusted([string]$path, [int]$mask) {
    # Describes the first reason a non-trusted account could modify $path, or $null: a link, a foreign owner, an allow entry.
    $item = Get-Item -LiteralPath $path -Force
    if ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) { return "it is a symbolic link or junction ($($item.Target))" }
    $acl = Get-Acl -LiteralPath $path
    if ((Sid $acl.Owner) -notin $trusted) { return "the owner is $($acl.Owner)" }
    foreach ($ace in $acl.Access) {
        if ($ace.AccessControlType -ne 'Allow') { continue }
        if ($ace.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly) { continue }  # applies to children only
        $sid = Sid $ace.IdentityReference
        if ($sid -in $trusted -or $sid -eq 'S-1-3-0') { continue }                                                  # CREATOR OWNER
        if ([int]$ace.FileSystemRights -band $mask) { return "$($ace.IdentityReference) has $($ace.FileSystemRights)" }
    }
    return $null
}
function Assert-Safe([string]$path, [string]$what, [string]$advice) {
    # $path (a file or a folder) and every folder above it must not be replaceable by a non-administrator.
    $why = Test-Untrusted $path $FullWrite
    if ($why) { Fail "$what $path can be changed by a non-administrator ($why). $advice" }
    $dir = if ((Get-Item -LiteralPath $path -Force).PSIsContainer) { $path } else { Split-Path $path -Parent }
    if ($dir -ne $path) {
        $why = Test-Untrusted $dir $FullWrite
        if ($why) { Fail "the folder $dir (holding $what $path) can be changed by a non-administrator ($why). $advice" }
    }
    $up = Split-Path $dir -Parent
    while ($up -and (Split-Path $up -Parent)) {   # every folder above, below the drive root
        $why = Test-Untrusted $up $StructWrite
        if ($why) { Fail "the folder $up can be renamed or re-permissioned by a non-administrator ($why), which would let that user swap $what $path. $advice" }
        $up = Split-Path $up -Parent
    }
    $root = [System.IO.Path]::GetPathRoot($path)
    $why = Test-Untrusted $root $RootWrite
    if ($why -and $why -notmatch '^the owner is') {
        Write-Warning "the drive root $root lets a non-administrator rename top-level folders ($why), which would let that user swap $what $path. Run `icacls $root` and tighten it, or use a volume whose root only administrators can change."
    }
}

# ---- 2. The program SYSTEM will run, and the files it is given. ----
if (-not (Test-Path -LiteralPath $Exe -PathType Leaf)) { Fail "missing: $Exe" }
foreach ($p in @($Policy, $Blob)) {
    if (-not (Inside $p $StateDir) -and -not (Test-Path -LiteralPath $p -PathType Leaf)) { Fail "missing: $p" }
}
$safe = "Put the program under C:\Program Files\rgt-vault\ (only SYSTEM, Administrators and TrustedInstaller can write there) and run this script again."
if ($SkipExeAclCheck) {
    Write-Warning "-SkipExeAclCheck: NOT checking who can replace $Exe. Anyone who can write it gets SYSTEM at the next boot. Diagnosis only."
} else {
    Assert-Safe $Exe 'the program' "Refusing to run it as SYSTEM at boot. $safe"
}
foreach ($f in @(@($Policy, 'the policy file'), @($Blob, 'the DPAPI blob'))) {
    if (-not (Inside $f[0] $StateDir)) { Assert-Safe $f[0] $f[1] "It is outside the state folder, so it must be somewhere only administrators can write; or move it into $StateDir." }
}

# ---- 3. The state folder. ----
$userRoots = @($env:USERPROFILE, (Join-Path $env:SystemDrive 'Users')) +
    @(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\*' -ErrorAction SilentlyContinue | ForEach-Object { $_.ProfileImagePath }) | Where-Object { $_ }
foreach ($r in $userRoots) {
    $r = [System.Environment]::ExpandEnvironmentVariables($r).TrimEnd('\')
    if ($StateDir -ieq $r -or (Inside $StateDir $r) -or (Inside $r $StateDir)) {
        Fail "$StateDir is inside or above a user profile ($r): its owner could keep control of it. Use a folder only for the vault, such as C:\ProgramData\rgt-vault"
    }
}
if ($StateDir -ieq [System.IO.Path]::GetPathRoot($StateDir).TrimEnd('\')) { Fail "$StateDir is a drive root" }
$existed = Test-Path -LiteralPath $StateDir
if ($existed) {
    if (-not (Test-Path -LiteralPath (Join-Path $StateDir $Marker) -PathType Leaf)) {
        Fail "$StateDir exists but has no $Marker file: this script replaces the folder's ACL and will not do that to a folder it was not told is the vault's. If it is, create the marker: New-Item -ItemType File '$(Join-Path $StateDir $Marker)' -ErrorAction Stop"
    }
    # The owner of a folder can always rewrite its ACL, whatever icacls grants or removes: only a trusted owner is acceptable.
    foreach ($item in @(Get-Item -LiteralPath $StateDir -Force) + @(Get-ChildItem -LiteralPath $StateDir -Force -Recurse)) {
        if ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) { Fail "$($item.FullName) is a symbolic link or junction: remove it. A link inside the state folder could point the server's log or files elsewhere." }
        $owner = (Get-Acl -LiteralPath $item.FullName).Owner
        if ((Sid $owner) -notin $trusted) {
            Fail "$($item.FullName) is owned by $owner, not by SYSTEM, Administrators or TrustedInstaller. A standard user who made the folder keeps control of it. Move it away, and let this script create the state folder (or create it yourself from an elevated prompt) and restore the vault into it."
        }
    }
}
$parent = Split-Path $StateDir -Parent
$up = $parent
while ($up -and (Split-Path $up -Parent)) {
    $why = Test-Untrusted $up $StructWrite
    if ($why) { Fail "the folder $up can be renamed or re-permissioned by a non-administrator ($why), which would let that user swap $StateDir." }
    $up = Split-Path $up -Parent
}
if (-not $existed) {
    New-Item -ItemType Directory -Path $StateDir -ErrorAction Stop | Out-Null
}
# Exactly: owner Administrators, protected, SYSTEM and Administrators with full control. Nothing explicit survives.
$sec = New-Object System.Security.AccessControl.DirectorySecurity
$sec.SetOwner((New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')))
$sec.SetAccessRuleProtection($true, $false)
foreach ($s in @('S-1-5-18', 'S-1-5-32-544')) {
    $sec.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
        (New-Object System.Security.Principal.SecurityIdentifier($s)), 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
}
Set-Acl -LiteralPath $StateDir -AclObject $sec -ErrorAction Stop
if (-not $existed) { New-Item -ItemType File -Path (Join-Path $StateDir $Marker) -ErrorAction Stop | Out-Null }
foreach ($p in @($Policy, $Blob, (Join-Path $StateDir 'vault.db'), (Join-Path $StateDir 'tokens.json'))) {
    if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { Fail "missing: $p (the guide's steps 2-3 create it; if $StateDir was just created by this script, put the vault files into it and run again)" }
}
# The DPAPI blob (RGT-551): SYSTEM reads it, and rgt-vault refuses a blob whose ACL names any other account, because the machine
# scope lets whoever can read it unseal it. An explicit entry for the account that sealed it survives the folder's ACL replacement
# above, and `icacls /inheritance:r` does not remove explicit entries, so the DACL is replaced exactly: protected, SYSTEM and
# Administrators only, owner Administrators (the owner was checked above when the blob is inside the state folder).
$bsec = New-Object System.Security.AccessControl.FileSecurity
$bsec.SetOwner((New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')))
$bsec.SetAccessRuleProtection($true, $false)
foreach ($s in @('S-1-5-18', 'S-1-5-32-544')) {
    $bsec.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
        (New-Object System.Security.Principal.SecurityIdentifier($s)), 'FullControl', 'Allow')))
}
Set-Acl -LiteralPath $Blob -AclObject $bsec -ErrorAction Stop

# ---- 4. The task. cmd /c sets VAULT_DPAPI_BLOB for this process only; no machine-wide variable. ----
$serve = @('serve', '--provider', 'platform', '--db', (Quote "$StateDir\vault.db"), '--policy', (Quote $Policy),
           '--token-store', (Quote "$StateDir\tokens.json"), '--host', '127.0.0.1', '--port', "$Port") +
         @($ExtraServeArgs | ForEach-Object { if ($_ -match '[\s\\]') { Quote $_ } else { $_ } })
# (The line must not start with a quote: cmd /c would then strip the first and last quote of the whole line.)
$cmdline = '/c set "VAULT_DPAPI_BLOB=' + $Blob + '"&& set APP_ENV=production&& ' + (Quote $Exe) + ' ' + ($serve -join ' ') + ' >> ' + (Quote "$StateDir\serve.log") + ' 2>&1'
$action    = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\cmd.exe" -Argument $cmdline -WorkingDirectory $StateDir
$trigger   = New-ScheduledTaskTrigger -AtStartup
if ($StartDelaySeconds -gt 0) { $trigger.Delay = 'PT' + $StartDelaySeconds + 'S' }
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$settings  = New-ScheduledTaskSettingsSet -RestartCount 60 -RestartInterval (New-TimeSpan -Minutes 1) `
             -ExecutionTimeLimit ([TimeSpan]::Zero) -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
             -MultipleInstances IgnoreNew
Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings `
    -Description 'rgt-vault serve (DPAPI master key), RGT-541' -Force | Out-Null
"Registered task '$TaskName' (at startup, as SYSTEM)."

# ---- 5. Optionally start it now. ----
if ($Start) {
    Start-ScheduledTask -TaskName $TaskName
    for ($i = 0; $i -lt 60; $i++) {
        try { $r = Invoke-RestMethod "http://127.0.0.1:$Port/healthz" -TimeoutSec 2; "healthz: $($r | ConvertTo-Json -Compress)"; return } catch { Start-Sleep 1 }
    }
    Fail "the server did not answer on port $Port in 60 s; read $StateDir\serve.log"
}
