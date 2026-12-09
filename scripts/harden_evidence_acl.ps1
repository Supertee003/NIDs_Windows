# harden_evidence_acl.ps1 - make the evidence directory tamper-resistant.
#
# D1 (2026-12-09): D:\AEGIS\logs inherited Modify for NT AUTHORITY\Authenticated
# Users, so any signed-in user could rewrite or delete alert and forensic lines.
# Tamper evidence is worthless if the store is writable by every user.
#
# This script:
#   1. records the ACL it found (before.txt) so the change can be reviewed,
#   2. disables inheritance and removes the Authenticated Users grant,
#   3. grants SYSTEM and Administrators FullControl, Users and Authenticated
#      Users read/execute only,
#   4. applies the same to the files already in the directory (icacls /T),
#   5. re-reads the ACL and the file count and fails if Users can still write.
#
# Run elevated:
#   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\harden_evidence_acl.ps1
[CmdletBinding()]
param(
    [string]$Path = 'D:\AEGIS\logs',
    [string]$EvidenceDir = 'D:\NIDs_Windows\admin-evidence\acl-hardening'
)

$ErrorActionPreference = 'Stop'
function Step($m) { Write-Output ("[{0}] {1}" -f (Get-Date -Format 'HH:mm:ss'), $m) }

$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'This script must run elevated (Administrator).'
}
if (-not (Test-Path -LiteralPath $Path)) { throw "evidence directory not found: $Path" }

New-Item -ItemType Directory -Force -Path $EvidenceDir | Out-Null
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$before = Join-Path $EvidenceDir "acl-before-$stamp.txt"
$after = Join-Path $EvidenceDir "acl-after-$stamp.txt"

Step "recording the current ACL to $before"
& icacls $Path | Out-File -FilePath $before -Encoding utf8
$filesBefore = (Get-ChildItem -LiteralPath $Path -File -ErrorAction SilentlyContinue).Count
Step "files in place: $filesBefore"

Step 'disabling inheritance and removing the Authenticated Users grant'
& icacls $Path /inheritance:r | Out-Null
& icacls $Path /remove:g "NT AUTHORITY\Authenticated Users" | Out-Null

Step 'granting SYSTEM and Administrators full control, readers read-only'
& icacls $Path /grant:r "NT AUTHORITY\SYSTEM:(OI)(CI)F" | Out-Null
& icacls $Path /grant:r "BUILTIN\Administrators:(OI)(CI)F" | Out-Null
& icacls $Path /grant:r "BUILTIN\Users:(OI)(CI)RX" | Out-Null
& icacls $Path /grant:r "NT AUTHORITY\Authenticated Users:(OI)(CI)RX" | Out-Null

Step 'applying the same ACL to the existing files'
& icacls "$Path\*" /T /C /Q /inheritance:r | Out-Null
& icacls "$Path\*" /T /C /Q /grant "NT AUTHORITY\SYSTEM:(F)" | Out-Null
& icacls "$Path\*" /T /C /Q /grant "BUILTIN\Administrators:(F)" | Out-Null
& icacls "$Path\*" /T /C /Q /grant "BUILTIN\Users:(RX)" | Out-Null
& icacls "$Path\*" /T /C /Q /grant "NT AUTHORITY\Authenticated Users:(RX)" | Out-Null

Step 'verifying no writer ACE remains for ordinary users'
& icacls $Path | Out-File -FilePath $after -Encoding utf8
$text = Get-Content -LiteralPath $after -Raw
$bad = @()
foreach ($line in ($text -split "`r?`n")) {
    if ($line -match 'Authenticated Users.*\((M|F|W|D)\)' -or $line -match 'BUILTIN\\Users.*\((M|F|W|D)\)') {
        $bad += $line.Trim()
    }
}
if ($bad.Count -gt 0) { throw ("ACL still grants write to ordinary users:`n" + ($bad -join "`n")) }

$filesAfter = (Get-ChildItem -LiteralPath $Path -File -ErrorAction SilentlyContinue).Count
$report = Join-Path $EvidenceDir "acl-report-$stamp.json"
@{
    path         = $Path
    files_before = $filesBefore
    files_after  = $filesAfter
    before       = $before
    after        = $after
    finished_at  = (Get-Date).ToString('o')
} | ConvertTo-Json | Set-Content -LiteralPath $report -Encoding utf8
Step "ACL hardened; report $report"
Step 'ACL_OK'
