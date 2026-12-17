# arm-soak-20261217-postboot.ps1 - arm the post-kernel-refresh E5 soak window.
#
# The e5-soak-20261217-fresh window was SUPERSEDED (preflight found the kernel
# services loading stale driver images; the machine rebooted at 14:50:58 with
# the owner-signed drivers now loaded — preflight-postboot.json PASS, all
# bindings). This window qualifies the FULL current stack: user-mode 02F1F19C
# + wfp 38EE33DE + minifilter C1CFA83D from the owner-signed bundle.
#
#   * unique window ID   : e5-soak-20261217-postboot
#   * unique output dir  : admin-evidence\e5-soak-20261217-postboot (own latch)
#   * explicit start     : arm time
#   * fail-closed        : 20-min passes, same semantics as
#     tests/tools/test_soak_monitor_guard.py
#   * official closure   : a pass with verdict PASS and elapsed >= 24 h writes
#     soak-24h-final.json, logs "SOAK PASS" and deletes the task.

$ErrorActionPreference = 'Stop'
$win   = 'e5-soak-20261217-postboot'
$dir   = "D:\NIDs_Windows\admin-evidence\$win"
$task  = 'AegisSoakMonitor_20261217PB'
$repo  = 'D:\NIDs_Windows'

$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'This script must run elevated (Administrator).'
}
function Step($m) { Write-Output ("[{0}] {1}" -f (Get-Date -Format 'HH:mm:ss'), $m) }

New-Item -ItemType Directory -Force -Path $dir | Out-Null
$start = (Get-Date).ToString('yyyy-MM-ddTHH:mm:ss')
Step "window $win start=$start"

# --- 1. baseline pass at arm time ---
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
  powershell.exe -NoProfile -Command "`$v = Get-Content '$dir\monitor.log' -Tail 5; if (`$v -match 'verdict=PASS') { `$latest = Get-ChildItem '$dir' -Filter 'check-*.json' | Sort-Object LastWriteTime -Descending | Select-Object -First 1; Copy-Item `$latest.FullName '$dir\soak-24h-final.json' -Force; echo %date% %time% SOAK PASS: postboot window closed clean; soak-24h-final.json written >> '$dir\monitor.log'; echo %date% %time% SOAK PASS - window closed >> '$dir\soak-24h-final.log'; schtasks.exe /Delete /TN $task /F } else { echo %date% %time% pass exit 0 but verdict not PASS - window continues >> '$dir\monitor.log' }"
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
if (Test-Path "$dir\monitor.log") { Step (Get-Content "$dir\monitor.log" -Tail 3 -Raw) }

# --- 4. one-monitor invariant ---
$names = & schtasks.exe /Query /FO CSV /NH 2>$null | ForEach-Object { ($_ -split ',"')[1] }
$dupe = @($names) | Where-Object { $_ -match 'SoakMonitor' }
Step ("registered soak tasks: " + (@($dupe) -join ', '))
if (@($dupe).Count -ne 1) { Step 'WARN: more than one soak task registered' }

Step 'ARMED — closes itself at >= 24.0 h clean (verdict PASS); official closure = soak-24h-final.json + SOAK PASS line'
