# e5-redeploy-20261212.ps1 - one elevated orchestration for the 2026-12-12
# redeploy + #72 lifecycle proof + new soak arm. Runs from an elevated prompt.
#
# Steps:
#   1. swap the minifilter driver (source 981de9c ring fix, test-signed Valid)
#   2. canonical bundle deploy (deploy_runtime_bundle.ps1 - fail-closed,
#      makes its own backup, waits for zero-loss health)
#   3. #72 postcondition proof on the NEW binary: stop (timed, budget 90 s),
#      pipe-release probe, start, repeat; results as JSON
#   4. capture the fresh soak baseline (counters at zero, new generation)
#   5. arm AegisSoakMonitor_20261212 (every 20 min, 24 h window)
#   6. pause Windows Update for 7 days (the 06:29 reboot voided the last
#      window; reversible via Settings at any time)
[CmdletBinding()]
param(
    [string]$Stage = 'D:\aegis-tmp\stage-final-20261212-20261212-192914',
    [string]$SourceCommit = '44d8c0156f302e0b0bc13f3b279df56510c3c1a7',
    [string]$EvidenceRoot = 'D:\NIDs_Windows\admin-evidence\e5-soak-20261212'
)
$ErrorActionPreference = 'Stop'
$repo = 'D:\NIDs_Windows'
function Step($m) { Write-Output ("[{0}] {1}" -f (Get-Date -Format 'HH:mm:ss'), $m) }

$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'must run elevated'
}
New-Item -ItemType Directory -Force -Path $EvidenceRoot | Out-Null
Start-Transcript -Path (Join-Path $EvidenceRoot 'redeploy-transcript.txt') -Force | Out-Null

function WaitSvc([string]$name, [string]$want, [int]$seconds) {
    $deadline = (Get-Date).AddSeconds($seconds)
    while ((Get-Date) -lt $deadline) {
        $text = (& sc.exe query $name 2>$null | Out-String)
        if ($text -match "STATE\s+:\s+\d+\s+$want") { return $true }
        Start-Sleep -Milliseconds 500
    }
    return $false
}

# --- 1. minifilter driver swap --------------------------------------------
Step 'stopping AegisMinifilter for driver swap'
& sc.exe stop AegisMinifilter | Out-Null
if (-not (WaitSvc 'AegisMinifilter' 'STOPPED' 60)) { throw 'AegisMinifilter did not stop' }
$drvDst = Join-Path $env:WINDIR 'System32\drivers\aegis_minifilter.sys'
$drvBackup = Join-Path $EvidenceRoot 'backup-drivers'
New-Item -ItemType Directory -Force -Path $drvBackup | Out-Null
if (-not (Test-Path (Join-Path $drvBackup 'aegis_minifilter.sys'))) { Copy-Item $drvDst (Join-Path $drvBackup 'aegis_minifilter.sys') -Force }
Copy-Item (Join-Path $Stage 'aegis_minifilter.sys') $drvDst -Force
$sig = (Get-AuthenticodeSignature $drvDst).Status
Step ("minifilter driver swapped signature={0}" -f $sig)
if ($sig -ne 'Valid') { throw 'swapped minifilter driver is not signature-Valid' }

# --- 2. canonical bundle deploy --------------------------------------------
Step 'running deploy_runtime_bundle.ps1 (fail-closed)'
& powershell -NoProfile -ExecutionPolicy Bypass -File "$repo\scripts\deploy_runtime_bundle.ps1" `
    -Stage $Stage -SourceCommit $SourceCommit -HeadSha (git -C $repo rev-parse HEAD) `
    -EvidenceRoot $EvidenceRoot
if ($LASTEXITCODE -ne 0) { throw "deploy_runtime_bundle.ps1 exited $LASTEXITCODE" }

# --- 3. #72 postcondition proof on the NEW binary ---------------------------
Step '#72 proof: bounded stop x2 + pipe release'
$proof = [ordered]@{ source_commit = $SourceCommit; runs = @() }
$probe = "$repo\tools\probe_pipe_owner.py"
foreach ($round in 1, 2) {
    $run = [ordered]@{ round = $round }
    $t0 = Get-Date
    & sc.exe stop AegisNids | Out-Null
    $ok = $false
    while (((Get-Date) - $t0).TotalSeconds -lt 90) {
        if ((Get-Service AegisNids).Status -eq 'Stopped') { $ok = $true; break }
        Start-Sleep -Milliseconds 500
    }
    $run.stop_seconds = [math]::Round(((Get-Date) - $t0).TotalSeconds, 1)
    $run.stopped_in_budget = $ok
    $run.pipe_after_stop = (& python $probe aegis_control 2>&1 | Out-String).Trim()
    if ($ok) {
        & sc.exe start AegisNids | Out-Null
        $run.restarted = (WaitSvc 'AegisNids' 'RUNNING' 90)
        Start-Sleep -Seconds 5
    } else {
        $run.restarted = $false
        break
    }
    $proof.runs += [pscustomobject]$run
}
$proof | ConvertTo-Json -Depth 5 | Out-File (Join-Path $EvidenceRoot 'stop-proof-20261212.json') -Encoding utf8
Step ('#72 proof recorded: ' + (($proof.runs | ForEach-Object { "r$($_.round)=$($_.stop_seconds)s" }) -join ' '))

# --- 4. fresh soak baseline -------------------------------------------------
Step 'capturing fresh soak baseline (counters at zero, new generation)'
$baseline = Join-Path $EvidenceRoot 'soak.baseline.json'
$py = 'python'
$null = & $py "$repo\tools\host_soak_check.py" --start (Get-Date -Format 'yyyy-MM-ddTHH:mm:ss') --baseline-out $baseline 2>$null
if (-not (Test-Path $baseline)) { throw 'baseline capture failed' }
Step 'baseline written'

# --- 5. arm the new soak window ---------------------------------------------
$startIso = (Get-Item $baseline).LastWriteTime.ToString('yyyy-MM-ddTHH:mm:ss')
Step "arming AegisSoakMonitor_20261212 start=$startIso"
$prior = @('AegisSoakMonitor_20261211', 'AegisSoakMonitor_20261209', 'AegisSoakMonitor_20261209b', 'AegisSoakFinalize_20261206')
foreach ($t in $prior) {
    $prev = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    $out = & "$env:SystemRoot\System32\schtasks.exe" /Delete /TN $t /F 2>&1
    $ErrorActionPreference = $prev
    Step ("removed/absent: {0}" -f $t)
}
$launcher = Join-Path $EvidenceRoot 'monitor-launch.cmd'
@"
@echo off
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$repo\tools\soak_window_monitor.ps1" -Start "$startIso" -Baseline "$baseline" -OutDir "$EvidenceRoot" -Hours 24 -LossBudget 0 -ShedBudget 0 -IntervalMinutes 20
"@ | Out-File -LiteralPath $launcher -Encoding ascii
$prev = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
$out = & "$env:SystemRoot\System32\schtasks.exe" /Create /F /TN 'AegisSoakMonitor_20261212' /TR $launcher /SC MINUTE /MO 20 /RU SYSTEM /RL HIGHEST 2>&1
$ErrorActionPreference = $prev
if ($LASTEXITCODE -ne 0) { throw "schtasks create failed: $($out -join ' ')" }
& "$env:SystemRoot\System32\schtasks.exe" /Run /TN 'AegisSoakMonitor_20261212' | Out-Null
Start-Sleep -Seconds 40
$check = Get-ChildItem $EvidenceRoot -Filter 'check-*.json' | Sort-Object LastWriteTime -Descending | Select-Object -First 1
if ($check) {
    $doc = Get-Content $check.FullName -Raw | ConvertFrom-Json
    Step ("first monitor pass: verdict={0} elapsed={1} h" -f $doc.verdict, $doc.elapsed_hours)
}
Step 'ARM OK'

# --- 6. pause Windows Update for 7 days -------------------------------------
Step 'pausing Windows Update for 7 days (keep the host up for the window)'
$ux = 'HKLM:\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings'
$pauseUntil = (Get-Date).AddDays(7).ToString('yyyy-MM-ddTHH:mm:ssZ')
Set-ItemProperty -Path $ux -Name PauseUpdatesExpiryTime -Value $pauseUntil
Set-ItemProperty -Path $ux -Name PauseFeatureUpdatesEndTime -Value $pauseUntil
Set-ItemProperty -Path $ux -Name PauseQualityUpdatesEndTime -Value $pauseUntil
Set-ItemProperty -Path $ux -Name PauseUpdatesStartTime -Value (Get-Date).ToString('yyyy-MM-ddTHH:mm:ssZ')
Step ("updates paused until " + $pauseUntil)

Step 'ALL DONE — window e5-soak-20261212 ARMED on source 981de9c'
Stop-Transcript | Out-Null
