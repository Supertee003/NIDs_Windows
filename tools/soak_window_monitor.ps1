# soak_window_monitor.ps1 - keep one 24 h window honest without a live agent.
#
# Every interval it runs tools\ops_soak_monitor.ps1 (checker + fail-closed
# guard + exclusive latch) for the window it was given, then reads the verdict
# from that check's own JSON. It closes the window itself:
#
#   PASS        -> writes soak-24h-final.json and exits 0
#   FAIL        -> writes failure-<stamp>.json and exits 3
#   IN_PROGRESS -> sleeps IntervalMinutes and checks again
#
# It never changes a threshold. Start, baseline, hours and both budgets are
# parameters and are forwarded verbatim to the checker and the guard.
#
# Usage:
#   powershell -NoProfile -ExecutionPolicy Bypass -File tools\soak_window_monitor.ps1 `
#       -Start 2026-12-08T16:41:48 -Baseline D:\...\soak-20261208.baseline.json `
#       -OutDir D:\...\e5-soak-20261208 -Hours 24 -LossBudget 0 -ShedBudget 0
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Start,
    [Parameter(Mandatory = $true)][string]$Baseline,
    [Parameter(Mandatory = $true)][string]$OutDir,
    [double]$Hours = 24,
    [int]$LossBudget = 0,
    [int]$ShedBudget = 0,
    [int]$IntervalMinutes = 20,
    [int64]$DiskFloorBytes = 10737418240,
    [switch]$Once
)

$ErrorActionPreference = 'Stop'
$py = (Get-Command python.exe -ErrorAction SilentlyContinue).Source
if (-not $py) { throw 'python.exe not found' }
if (-not (Test-Path -LiteralPath $Baseline)) { throw "baseline not found: $Baseline" }
$ops = Join-Path $PSScriptRoot 'ops_soak_monitor.ps1'
if (-not (Test-Path -LiteralPath $ops)) { throw "monitor not found: $ops" }
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$log = Join-Path $OutDir 'monitor.log'
$latch = Join-Path $OutDir 'failure-latch.json'

$started = [datetime]::Parse($Start)
$deadline = $started.AddHours($Hours)
$hardStop = $started.AddHours($Hours + 2)

function Note([string]$text) {
    $line = '{0} {1}' -f (Get-Date -Format 'yyyy-MM-ddTHH:mm:ss'), $text
    Add-Content -LiteralPath $log -Value $line -Encoding utf8
    Write-Output $line
}

Note ("monitor start={0} hours={1} loss_budget={2} shed_budget={3} baseline={4}" -f `
    $Start, $Hours, $LossBudget, $ShedBudget, $Baseline)

while ($true) {
    $before = Get-Date
    $rc = 1
    try {
        & powershell -NoProfile -ExecutionPolicy Bypass -File $ops `
            -Start $Start -Baseline $Baseline -OutDir $OutDir -Hours $Hours `
            -LossBudget $LossBudget -ShedBudget $ShedBudget -Latch $latch |
            Out-Null
        $rc = $LASTEXITCODE
    } catch {
        Note ("ops_soak_monitor invocation failed: {0}" -f $_.Exception.Message)
        $rc = 1
    }

    $free = $null
    try { $free = [int64](Get-PSDrive C).Free } catch { }
    $check = Get-ChildItem -LiteralPath $OutDir -Filter 'check-*.json' -File -ErrorAction SilentlyContinue |
        Where-Object { $_.LastWriteTime -ge $before.AddSeconds(-2) } |
        Sort-Object LastWriteTime -Descending | Select-Object -First 1
    $verdict = $null
    $elapsed = $null
    if ($check) {
        try {
            $report = Get-Content -LiteralPath $check.FullName -Raw | ConvertFrom-Json
            $verdict = $report.verdict
            $elapsed = $report.elapsed_hours
        } catch { }
    }
    Note ("check verdict={0} exit={1} elapsed_h={2} disk_free={3} file={4}" -f `
        $verdict, $rc, $elapsed, $free, $(if ($check) { $check.Name } else { 'MISSING' }))

    if ($rc -eq 0 -and $verdict -eq 'PASS') {
        Copy-Item -LiteralPath $check.FullName -Destination (Join-Path $OutDir 'soak-24h-final.json') -Force
        Note 'SOAK PASS: 24 h window closed clean; soak-24h-final.json written'
        exit 0
    }
    if ($rc -eq 3 -or $verdict -eq 'FAIL') {
        $fail = Join-Path $OutDir ("failure-{0}.json" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
        if ($check) { Copy-Item -LiteralPath $check.FullName -Destination $fail -Force }
        Note "SOAK FAIL: checker/guard failure; record $fail"
        exit 3
    }
    if ($rc -ne 0 -and $rc -ne 2) {
        Note ("SOAK FAIL: ops_soak_monitor exited {0} (guard/latch failure)" -f $rc)
        exit 3
    }
    if ($null -ne $free -and $free -lt $DiskFloorBytes) {
        Note ("SOAK FAIL: C: free {0} below floor {1}" -f $free, $DiskFloorBytes)
        exit 3
    }
    if ((Get-Date) -gt $hardStop) {
        Note 'SOAK FAIL: hard stop reached without a final verdict'
        exit 3
    }
    if ($Once) { exit $rc }

    $remaining = ($deadline - (Get-Date)).TotalMinutes
    $sleep = if ($remaining -gt 0) { [math]::Min($IntervalMinutes, [math]::Max(1, $remaining + 2)) } else { $IntervalMinutes }
    Start-Sleep -Seconds ([int]($sleep * 60))
}
