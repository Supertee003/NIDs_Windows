# arm-soak-20261217-fresh.ps1 - arm the FRESH E5 soak window after the
# e5-soak-20261215 disposition (contract-void). Elevated only.
#
# Design (Phase 9 / owner-approved plan v3 WS3):
#   * unique window ID   : e5-soak-20261217-fresh
#   * unique output dir  : admin-evidence\e5-soak-20261217-fresh (own latch)
#   * unique latch path  : <dir>\failure-latch.json  (never shared)
#   * explicit start     : arm time (honest observation window; daemon keeps
#     running - the observed binary is the unchanged deployed 02f1f19c bundle)
#   * fail-closed        : every 20-min pass is checker + guard with the same
#     semantics pinned by tests/tools/test_soak_monitor_guard.py
#   * official closure   : a pass returning exit 0 writes soak-24h-final.json
#     (copy of that pass's check JSON), logs "SOAK PASS" in monitor.log and
#     deletes the task (self-cleanup, SYSTEM context).
# No tracked-source changes: the window dir lives under admin-evidence/ and the
# task only writes there.

$ErrorActionPreference = 'Stop'
$win   = 'e5-soak-20261217-fresh'
$dir   = "D:\NIDs_Windows\admin-evidence\$win"
$task  = 'AegisSoakMonitor_20261217F'
$repo  = 'D:\NIDs_Windows'

$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'This script must run elevated (Administrator).'
}

function Step($m) { Write-Output ("[{0}] {1}" -f (Get-Date -Format 'HH:mm:ss'), $m) }

New-Item -ItemType Directory -Force -Path $dir | Out-Null
$start = (Get-Date).ToString('yyyy-MM-ddTHH:mm:ss')

Step "window $win start=$start"

# --- 1. first pass: records the baseline snapshot at arm time ---
Step 'first checker pass (--baseline auto)'
& python "$repo\tools\host_soak_check.py" --start $start --hours 24 --loss-budget 0 `
    --shed-budget 0 --baseline auto --baseline-out "$dir\soak.baseline.json" `
    --json "$dir\soak-first-pass.json"
if ($LASTEXITCODE -ne 2 -and $LASTEXITCODE -ne 0) { throw "first pass exited $LASTEXITCODE" }

# --- 2. per-trigger pass (one ops_soak_monitor invocation per task fire) ---
$passCmd = @"
@echo off
cd /d $repo
powershell.exe -NoProfile -ExecutionPolicy Bypass -File tools\ops_soak_monitor.ps1 -Start $start -Baseline "$dir\soak.baseline.json" -OutDir "$dir" -Hours 24 -LossBudget 0 -ShedBudget 0 -Latch "$dir\failure-latch.json" >> "$dir\monitor.log" 2>&1
if %ERRORLEVEL% EQU 0 (
  powershell.exe -NoProfile -Command "`$latest = Get-ChildItem '$dir' -Filter 'check-*.json' | Sort-Object LastWriteTime -Descending | Select-Object -First 1; Copy-Item `$latest.FullName '$dir\soak-24h-final.json' -Force"
  echo %date% %time% SOAK PASS: fresh window closed clean; soak-24h-final.json written >> "$dir\monitor.log"
  echo %date% %time% SOAK PASS - window closed, task self-removing >> "$dir\soak-24h-final.log"
  schtasks.exe /Delete /TN $task /F
)
"@
Set-Content -Path "$dir\task-pass.cmd" -Value $passCmd -Encoding ASCII

Step "registering $task every 20 minutes (SYSTEM)"
& schtasks.exe /Create /F /TN $task /TR "cmd /c `"$dir\task-pass.cmd`"" /SC MINUTE /MO 20 /RU SYSTEM /RL HIGHEST | Out-Null
if ($LASTEXITCODE -ne 0) { throw "schtasks /Create exited $LASTEXITCODE" }
& schtasks.exe /Query /TN $task /V /FO LIST | Out-File -FilePath "$dir\task-definition.txt" -Encoding utf8

# --- 3. one immediate pass so the arm is proven today ---
Step 'running one monitor pass now'
& schtasks.exe /Run /TN $task | Out-Null
Start-Sleep -Seconds 25
if (Test-Path "$dir\monitor.log") { Step (Get-Content "$dir\monitor.log" -Raw) }

# --- 4. one-monitor invariant ---
$names = & schtasks.exe /Query /FO CSV /NH 2>$null | ForEach-Object { ($_ -split ',"')[1] }
$dupe = @($names) | Where-Object { $_ -match 'SoakMonitor' }
Step ("registered soak tasks: " + ($dupe -join ', '))
if (@($dupe).Count -ne 1) { Step 'WARN: more than one soak task registered' }

Step 'ARMED — window closes itself at >= 24.0 h clean; official closure artifact = soak-24h-final.json + SOAK PASS line'
