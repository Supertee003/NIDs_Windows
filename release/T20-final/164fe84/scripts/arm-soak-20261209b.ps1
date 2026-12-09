# arm-soak-20261209b.ps1 - replace the failed window's monitor with one for the
# DRAIN-CADENCE-001 window and run one pass. Elevated only.
#
# The previous task (AegisSoakMonitor_20261209) watches the window that already
# failed at 0.68 h; it is removed so only one monitor writes verdicts.
[CmdletBinding()]
param(
    [string]$OldTask = 'AegisSoakMonitor_20261209',
    [string]$TaskName = 'AegisSoakMonitor_20261209b',
    [string]$MonitorScript = 'D:\NIDs_Windows\admin-evidence\e5-soak-20261209b\soak-monitor.ps1',
    [int]$EveryMinutes = 20
)

$ErrorActionPreference = 'Stop'
$dir = 'D:\NIDs_Windows\admin-evidence\e5-soak-20261209b'
function Step($m) { Write-Output ("[{0}] {1}" -f (Get-Date -Format 'HH:mm:ss'), $m) }

$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'This script must run elevated (Administrator).'
}

Step "removing the failed window's monitor task $OldTask"
& schtasks.exe /Delete /TN $OldTask /F 2>&1 | Out-Null

Step "registering $TaskName every $EveryMinutes minutes"
$action = "powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$MonitorScript`""
& schtasks.exe /Create /F /TN $TaskName /TR $action /SC MINUTE /MO $EveryMinutes /RU SYSTEM /RL HIGHEST | Out-Null
if ($LASTEXITCODE -ne 0) { throw "schtasks /Create exited $LASTEXITCODE" }

& schtasks.exe /Query /TN $TaskName /V /FO LIST | Out-File -FilePath (Join-Path $dir 'task-definition.txt') -Encoding utf8

Step 'running one monitor pass now'
& schtasks.exe /Run /TN $TaskName | Out-Null
Start-Sleep -Seconds 20
$report = Join-Path $dir 'soak.json'
if (Test-Path -LiteralPath $report) {
    $doc = Get-Content -LiteralPath $report -Raw | ConvertFrom-Json
    Step ("monitor report: verdict={0} elapsed={1} h" -f $doc.verdict, $doc.elapsed_hours)
} else {
    Step 'WARN: the first monitor pass wrote no report yet'
}

# Only one monitor may write a verdict; confirm the old one is gone. Compare the
# CSV task-name column exactly: `AegisSoakMonitor_20261209` is a prefix of
# `AegisSoakMonitor_20261209b`, so a substring match is a false positive.
$names = & schtasks.exe /Query /FO CSV /NH 2>$null |
    ForEach-Object { ($_ -split ',"')[1] } |
    ForEach-Object { $_.Trim('"') }
if ($names -contains $OldTask) { throw "old task $OldTask is still registered" }

Step 'ARM OK'
