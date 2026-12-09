# arm-soak-20261209.ps1 — keep the host awake and schedule the window monitor.
# Elevated only (a scheduled task and a power scheme change are machine state).
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\arm-soak-20261209.ps1
#
# It writes the previous power settings and the task definition into
# admin-evidence/e5-soak-20261209/ so the host can be put back afterwards.
[CmdletBinding()]
param(
    [string]$TaskName = 'AegisSoakMonitor_20261209',
    [string]$MonitorScript = 'D:\NIDs_Windows\admin-evidence\e5-soak-20261209\soak-monitor.ps1',
    [int]$EveryMinutes = 20
)

$ErrorActionPreference = 'Stop'
$dir = 'D:\NIDs_Windows\admin-evidence\e5-soak-20261209'
New-Item -ItemType Directory -Force -Path $dir | Out-Null
function Step($m) { Write-Output ("[{0}] {1}" -f (Get-Date -Format 'HH:mm:ss'), $m) }

$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'This script must run elevated (Administrator).'
}

# ---- 1. record the current sleep policy, then keep the host awake ----------
Step 'recording the current power policy'
& powercfg /q SCHEME_CURRENT SUB_SLEEP 2>&1 | Out-File -FilePath (Join-Path $dir 'power-before.txt') -Encoding utf8

Step 'disabling standby and hibernate timeouts (AC)'
& powercfg /change standby-timeout-ac 0
& powercfg /change hibernate-timeout-ac 0
& powercfg /q SCHEME_CURRENT SUB_SLEEP 2>&1 | Out-File -FilePath (Join-Path $dir 'power-after.txt') -Encoding utf8

# ---- 2. schedule the monitor ---------------------------------------------
Step "registering $TaskName every $EveryMinutes minutes"
$action = "powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$MonitorScript`""
& schtasks.exe /Create /F /TN $TaskName /TR $action /SC MINUTE /MO $EveryMinutes /RU SYSTEM /RL HIGHEST | Out-Null
if ($LASTEXITCODE -ne 0) { throw "schtasks /Create exited $LASTEXITCODE" }

& schtasks.exe /Query /TN $TaskName /V /FO LIST | Out-File -FilePath (Join-Path $dir 'task-definition.txt') -Encoding utf8
if ($LASTEXITCODE -ne 0) { throw "schtasks /Query exited $LASTEXITCODE" }

Step 'running one monitor pass now'
& schtasks.exe /Run /TN $TaskName | Out-Null
Start-Sleep -Seconds 20
$report = Join-Path $dir 'soak-20261209.json'
if (Test-Path -LiteralPath $report) {
    $doc = Get-Content -LiteralPath $report -Raw | ConvertFrom-Json
    Step ("monitor report: verdict={0} elapsed={1} h" -f $doc.verdict, $doc.elapsed_hours)
} else {
    Step 'WARN: the first monitor pass wrote no report yet'
}

# ---- 3. restore instructions ---------------------------------------------
@"
Restore after the window (elevated):
  schtasks /Delete /TN $TaskName /F
  powercfg /change standby-timeout-ac <value from power-before.txt>
  powercfg /change hibernate-timeout-ac <value from power-before.txt>
"@ | Set-Content -LiteralPath (Join-Path $dir 'RESTORE.txt') -Encoding utf8

Step 'ARM OK'
