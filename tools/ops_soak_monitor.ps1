# ops_soak_monitor.ps1 - one scheduled/looped soak check against an explicit window.
#
# This script used to hard-code the 2026-12-03 baseline path (inside a .manus
# worktree) and that window's start timestamp, so a new 24 h window could not be
# monitored and the old one could be re-checked by accident. Both are now
# required parameters and are forwarded verbatim: this file never chooses a
# budget, a start time or a baseline on its own.
#
# Usage (one check):
#   powershell -NoProfile -ExecutionPolicy Bypass -File tools\ops_soak_monitor.ps1 `
#       -Start 2026-12-08T16:41:48 -Baseline D:\...\soak-20261208.baseline.json `
#       -OutDir D:\...\e5-soak-20261208
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Start,
    [Parameter(Mandatory = $true)][string]$Baseline,
    [string]$OutDir = '',
    [double]$Hours = 24,
    [int]$LossBudget = 0,
    [int]$ShedBudget = 0,
    [string]$Latch = ''
)

$ErrorActionPreference = 'Stop'
if (-not (Test-Path -LiteralPath $Baseline)) { throw "baseline not found: $Baseline" }
$pythonCommand = Get-Command python.exe -ErrorAction SilentlyContinue
$python = if ($pythonCommand) { $pythonCommand.Source } else { $null }
$checker = Join-Path $PSScriptRoot 'host_soak_check.py'
$guard = Join-Path $PSScriptRoot 'soak_monitor_guard.py'
$baseline = $Baseline
$start = $Start
$outDir = if ($OutDir) { $OutDir } else { Split-Path -Parent $baseline }
$floor = [int64]10737418240
$latch = if ($Latch) { $Latch } else { Join-Path (Split-Path -Parent $baseline) 'failure-latch.json' }

function Write-FallbackLatch([string]$Reason) {
  $temp = "$latch.$PID.tmp"
  try {
    if (Test-Path -LiteralPath $latch) { return }
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $latch) | Out-Null
    $record = [ordered]@{
      schema_version = 1
      soak_start = $start
      first_failure_at = (Get-Date).ToString('o')
      first_failure = @{ reasons = @($Reason) }
    }
    $text = ($record | ConvertTo-Json -Depth 8) + "`n"
    [System.IO.File]::WriteAllText($temp, $text, [System.Text.UTF8Encoding]::new($false))
    try { [System.IO.File]::Move($temp, $latch) } catch {
      if (-not (Test-Path -LiteralPath $latch)) { throw }
    }
    return $null
  } catch {
    try { Remove-Item -LiteralPath $temp -Force -ErrorAction SilentlyContinue } catch {}
    return "fallback latch persistence failed: $($_.Exception.GetType().Name): $($_.Exception.Message)"
  }
}

try {
  New-Item -ItemType Directory -Force -Path $outDir | Out-Null
} catch {
  $failure = "monitor output directory unavailable: $($_.Exception.GetType().Name): $($_.Exception.Message)"
  Write-Output $failure
  $fallbackError = Write-FallbackLatch $failure
  if ($fallbackError) { Write-Output $fallbackError }
  exit 1
}
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$json = Join-Path $outDir "check-$stamp.json"
$meta = Join-Path $outDir "check-$stamp.meta.txt"
$guardMeta = Join-Path $outDir "guard-$stamp.json"

$checkerExit = 1
try {
  if (-not $python) { throw 'python.exe was not found by the scheduled task' }
  & $python $checker --start $start --hours $Hours --loss-budget $LossBudget --shed-budget $ShedBudget --baseline $baseline --json $json 2>&1 | Out-File -FilePath $meta -Encoding utf8
  $checkerExit = $LASTEXITCODE
} catch {
  Write-Output "checker invocation failed: $($_.Exception.GetType().Name): $($_.Exception.Message)"
  try { $_ | Out-File -FilePath $meta -Encoding utf8 -Append } catch {}
  $checkerExit = 1
}

$free = $null
try {
  $volume = Get-Volume -DriveLetter C -ErrorAction Stop
  if ($null -eq $volume -or $null -eq $volume.SizeRemaining) { throw 'C: free-space measurement unavailable' }
  $free = [int64]$volume.SizeRemaining
} catch {
  Write-Output "disk measurement failed: $($_.Exception.Message)"
}
@(
  "checked_at=$(Get-Date -Format o)",
  "gate_exit=$checkerExit",
  "start=$start",
  "hours=$Hours",
  "loss_budget=$LossBudget",
  "shed_budget=$ShedBudget",
  "baseline=$baseline",
  "disk_free_bytes=$free",
  "disk_floor_bytes=$floor",
  "disk_floor_ok=$($null -ne $free -and $free -ge $floor)",
  "report=$json",
  "guard=$guardMeta",
  "latch=$latch"
) | ForEach-Object { try { Add-Content -Path $meta -Value $_ -Encoding utf8 } catch {} }

try {
  $guardArgs = @(
    $guard,
    '--exit-code', [string]$checkerExit,
    '--report', $json,
    '--disk-free-bytes', [string]$free,
    '--disk-floor-bytes', [string]$floor,
    '--expected-start', $start,
    '--latch-file', $latch
  )
  & $python @guardArgs 2>&1 | Out-File -FilePath $guardMeta -Encoding utf8
  $guardExit = $LASTEXITCODE
  if ($guardExit -ne 0) {
    $fallbackError = Write-FallbackLatch "soak guard returned failure (exit $guardExit); see $guardMeta"
    if ($fallbackError) { Write-Output $fallbackError }
    Write-Output "Soak guard failed (exit $guardExit); see $guardMeta"
    exit 1
  }
} catch {
  $failure = "soak guard could not run: $($_.Exception.GetType().Name): $($_.Exception.Message)"
  try { $failure | Out-File -FilePath $guardMeta -Encoding utf8 -Append } catch {}
  $fallbackError = Write-FallbackLatch $failure
  if ($fallbackError) { Write-Output $fallbackError }
  exit 1
}
exit 0
