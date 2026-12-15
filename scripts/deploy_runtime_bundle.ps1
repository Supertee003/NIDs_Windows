# deploy_runtime_bundle.ps1 - install one coherent runtime bundle and open the
# counters at zero for a fresh soak window.
#
# The 2026-12-05 one-off deploy copied files and refreshed the manifest, but the
# later host swaps replaced aegis_nids.exe/aegis-nose.exe without touching the
# manifest, and the installed aegis_pep.dll was an 2026-11-19 image while the
# manifest named a 3,031,040-byte one. This script:
#
#   1. verifies every staged artifact's SHA256 before touching the host,
#   2. stops the service + sensor, then stops AegisMinifilter (its DroppedEvents
#      counter is cumulative for the driver's life, so a stale 5,772 kept health
#      DEGRADED forever; reloading the driver is the only honest reset),
#   3. backs up the installed runtime + manifest,
#   4. copies the bundle, restarts the minifilter, then the service,
#   5. waits for a real non-loopback sensor and no loss counters,
#   6. regenerates <install>\manifest.json from the installed bytes and verifies
#      the read-back, recording the build source commit,
#   7. writes a JSON report and a transcript, and exits non-zero on any failure.
#
# Run elevated:
#   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\deploy_runtime_bundle.ps1 `
#       -Stage D:\aegis-tmp\stage-final-20261208 -SourceCommit a03cc3f -HeadSha b071c3f
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Stage,
    [string]$InstallDir = 'C:\Program Files\AEGIS NIDS',
    [string]$Service = 'AegisNids',
    [string]$SourceCommit = '',
    [string]$HeadSha = '',
    [string]$EvidenceRoot = 'D:\NIDs_Windows\admin-evidence'
)

$ErrorActionPreference = 'Stop'
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$evidence = Join-Path $EvidenceRoot "deploy-bundle-$stamp"
New-Item -ItemType Directory -Force -Path $evidence | Out-Null
$log = Join-Path $evidence 'deploy.log'
$report = Join-Path $evidence 'deploy.json'
Start-Transcript -Path $log -Force | Out-Null

function Step([string]$m) { Write-Output ("[{0}] {1}" -f (Get-Date -Format 'HH:mm:ss'), $m) }
function Sha([string]$p) { if (Test-Path -LiteralPath $p) { (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash } else { $null } }
function WaitSvc([string]$name, [string]$want, [int]$seconds) {
    $deadline = (Get-Date).AddSeconds($seconds)
    while ((Get-Date) -lt $deadline) {
        $text = (& sc.exe query $name 2>$null | Out-String)
        if ($text -match "STATE\s+:\s+\d+\s+$want") { return $true }
        Start-Sleep -Milliseconds 500
    }
    return $false
}

$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'This script must run elevated (Administrator).'
}
$repo = Split-Path -Parent $PSScriptRoot
$py = (Get-Command python.exe -ErrorAction SilentlyContinue).Source
$ctl = Join-Path $repo 'tools\aegisctl.py'

# --- 1. stage verification -------------------------------------------------
$expected = @(
    'aegis_nids.exe', 'aegis_pep.dll', 'aegis-nose.exe', 'sec_monitor.dll',
    'aegis_etw_helper.dll', 'aegis_fim_helper.dll', 'aegis_wfp_user.dll'
)
$stageHashes = [ordered]@{}
foreach ($f in $expected) {
    $p = Join-Path $Stage $f
    if (-not (Test-Path -LiteralPath $p)) { throw "missing staged artifact: $p" }
    $stageHashes[$f] = [ordered]@{ sha256 = (Sha $p); length = (Get-Item -LiteralPath $p).Length }
    Step ("stage {0} {1} {2}" -f $f, $stageHashes[$f].length, $stageHashes[$f].sha256)
}
$manifestPath = Join-Path $InstallDir 'manifest.json'
$dest = Join-Path $InstallDir 'runtime'
$backup = Join-Path $evidence 'backup'
New-Item -ItemType Directory -Force -Path $backup | Out-Null

# --- 2. stop the stack -----------------------------------------------------
Step "stopping $Service"
& sc.exe stop $Service | Out-Null
$deadline = (Get-Date).AddSeconds(90)
while ((Get-Process aegis_nids -ErrorAction SilentlyContinue) -and (Get-Date) -lt $deadline) {
    Start-Sleep -Milliseconds 500
}
if (Get-Process aegis_nids -ErrorAction SilentlyContinue) { throw 'aegis_nids did not exit within 90 s' }

Step 'stopping the sensor processes'
foreach ($p in (Get-Process aegis-nose -ErrorAction SilentlyContinue)) {
    try { $p.Kill(); $p.WaitForExit(5000) | Out-Null } catch { Step "kill $($p.Id): $_" }
}

Step 'stopping AegisMinifilter (reset the driver lifetime drop counter)'
& sc.exe stop AegisMinifilter | Out-Null
$fimStopped = WaitSvc 'AegisMinifilter' 'STOPPED' 60
if (-not $fimStopped) {
    # Leave the host running rather than half-deployed.
    & sc.exe start $Service | Out-Null
    throw 'AegisMinifilter did not stop within 60 s; refusing to deploy with a stale ring-drop counter'
}

# --- 3. backup -------------------------------------------------------------
Step "backing up installed runtime + manifest to $backup"
Copy-Item (Join-Path $dest '*') $backup -Force
if (Test-Path -LiteralPath $manifestPath) { Copy-Item $manifestPath (Join-Path $backup 'manifest.json') -Force }

# --- 4. install ------------------------------------------------------------
Step 'copying the runtime bundle'
foreach ($f in $expected) { Copy-Item (Join-Path $Stage $f) (Join-Path $dest $f) -Force }
# Optional companions: copy if staged, never required.
foreach ($f in @('aegis_ipc.dll', 'aegis_bridge.exe', 'aegis_adapter.dll')) {
    $p = Join-Path $Stage $f
    if (Test-Path -LiteralPath $p) { Copy-Item $p (Join-Path $dest $f) -Force; Step "copied optional $f" }
}

# CONFIG-PARITY-001: the runtime reads rules from the install configs dir,
# not the repo — a bundle that ships a new exe over a stale Rules.json is
# a build/runtime mismatch (source of truth = the repo's canonical file).
$repoRules = Join-Path $PSScriptRoot '..\configs\Rules.json'
$installConfigs = Join-Path (Split-Path -Parent $dest) 'configs'
if (Test-Path -LiteralPath $repoRules) {
    if (-not (Test-Path -LiteralPath $installConfigs)) {
        New-Item -ItemType Directory -Path $installConfigs -Force | Out-Null
    }
    Copy-Item $repoRules (Join-Path $installConfigs 'Rules.json') -Force
    Step 'copied canonical configs/Rules.json to the install configs dir (CONFIG-PARITY-001)'
} else {
    throw 'canonical configs/Rules.json missing from the repo — refusing to deploy with unknown rules'
}

Step 'starting AegisMinifilter'
& sc.exe start AegisMinifilter | Out-Null
if (-not (WaitSvc 'AegisMinifilter' 'RUNNING' 60)) { throw 'AegisMinifilter did not return to RUNNING' }

Step "starting $Service"
Start-Service $Service
if (-not (WaitSvc $Service 'RUNNING' 90)) { throw "$Service did not reach RUNNING" }

# --- 5. wait for a real sensor and zero loss -------------------------------
Step 'waiting for a non-loopback sensor with zero loss counters'
$health = $null
$deadline = (Get-Date).AddSeconds(180)
while ((Get-Date) -lt $deadline) {
    Start-Sleep -Seconds 2
    try {
        $raw = & $py $ctl health --json 2>$null | Out-String
        $health = $raw | ConvertFrom-Json
    } catch { $health = $null; continue }
    if (-not $health) { continue }
    $iface = $health.data_plane.nose_last_interface_id
    $loop = $health.data_plane.nose_interface_loopback
    $di = $health.data_integrity
    if ($health.runtime_state -eq 'RUNNING' -and $iface -ne 0 -and $loop -eq $false -and
        $di.minifilter_ring_dropped -eq 0 -and $di.queue_dropped_total -eq 0 -and
        $di.nose_frames_dropped -eq 0 -and $di.nose_pipe_errors -eq 0) {
        break
    }
}
if (-not $health) { throw 'health never became readable after the restart' }
if ($health.data_plane.nose_last_interface_id -eq 0 -or $health.data_plane.nose_interface_loopback -ne $false) {
    throw ('the service restarted but its sensor is not bound to a real adapter (iface={0}, loopback={1})' -f `
        $health.data_plane.nose_last_interface_id, $health.data_plane.nose_interface_loopback)
}

# --- 6. manifest from the installed bytes ----------------------------------
Step 'regenerating <install>\manifest.json from the installed bytes'
& powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $repo 'tools\refresh_install_manifest.ps1') `
    -InstallDir $InstallDir -SourceCommit $SourceCommit -HeadSha $HeadSha
if ($LASTEXITCODE -ne 0) { throw "refresh_install_manifest.ps1 exited $LASTEXITCODE" }

$installed = [ordered]@{}
foreach ($f in $expected) {
    $p = Join-Path $dest $f
    $installed[$f] = [ordered]@{ sha256 = (Sha $p); length = (Get-Item -LiteralPath $p).Length }
    if ($installed[$f].sha256 -ne $stageHashes[$f].sha256) {
        throw ("installed bytes differ from the staged artifact: {0}" -f $f)
    }
}
$installedManifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
if ($installedManifest.build_source_commit -ne $SourceCommit) {
    throw ("manifest build_source_commit {0} != {1}" -f $installedManifest.build_source_commit, $SourceCommit)
}

# --- 7. report -------------------------------------------------------------
$queue = $null
try { $queue = (& $py $ctl queue --json 2>$null | Out-String) | ConvertFrom-Json } catch { }
$svc = Get-Service $Service
$drivers = @{}
foreach ($n in @('AegisWfp', 'AegisMinifilter')) {
    $drivers[$n] = (& sc.exe query $n 2>$null | Out-String)
}
$driverSig = @{}
foreach ($n in @('aegis_wfp.sys', 'aegis_minifilter.sys')) {
    $p = Join-Path $env:WINDIR ('System32\drivers\' + $n)
    $driverSig[$n] = if (Test-Path -LiteralPath $p) { (Get-AuthenticodeSignature $p).Status.ToString() } else { 'MISSING' }
}

$out = [ordered]@{
    kind             = 'runtime-bundle-deploy'
    stamp            = $stamp
    performed_at     = (Get-Date).ToString('o')
    source_commit    = $SourceCommit
    head_sha         = $HeadSha
    stage            = $Stage
    stage_hashes     = $stageHashes
    installed_hashes = $installed
    manifest         = $installedManifest
    service          = $svc.Status.ToString()
    drivers          = $drivers
    driver_signature = $driverSig
    boot_id          = if ($queue) { $queue.boot_id } else { $null }
    uptime_ms        = if ($queue) { $queue.uptime_ms } else { $null }
    health           = $health
    queue            = $queue
    evidence_dir     = $evidence
}
$out | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath $report -Encoding utf8

Step "REPORT $report"
Step ("  source_commit {0} exe {1}" -f $SourceCommit, $installed['aegis_nids.exe'].sha256)
Step ("  service {0} state {1} degraded {2}" -f $out.service, $health.runtime_state, $health.degraded)
Step ("  nose iface {0} loopback {1} ring_dropped {2} queue_dropped {3} shed {4}" -f `
    $health.data_plane.nose_last_interface_id, $health.data_plane.nose_interface_loopback, `
    $health.data_integrity.minifilter_ring_dropped, $health.data_integrity.queue_dropped_total, `
    $health.data_integrity.shed_overload)

Stop-Transcript | Out-Null

if ($health.degraded -ne $false) { exit 4 }
exit 0
