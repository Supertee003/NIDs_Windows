# E5 window: deploy the BOOT-ID-001 / METR-PROV-001 build and observe it live.
#
# Run from an ELEVATED PowerShell:
#   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\e5_bootid_window.ps1
#
# What it does, in order:
#   1. refuses to run without elevation
#   2. records the candidate exe hash and the installed exe hash
#   3. stops AegisNids and waits for Stopped
#   4. backs up the installed exe into admin-evidence\ (hash-verified)
#   5. copies zig-out\bin\aegis_nids.exe over the installed runtime exe
#   6. starts AegisNids and waits for RUNNING + a control-pipe answer
#   7. captures health / queue / metrics / enforcement into admin-evidence\
#   8. asserts the NEW contract: boot_id and provenance are present, and the
#      detection-only posture is unchanged
#   9. on ANY assertion failure: restores the backup, restarts, exits 1
#
# It never touches the WFP driver, the rules catalog, the soak baseline, or any
# host-effect path. Rollback is the backup copy in step 4.

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

function Fail([string]$message) {
    Write-Host "BOOTID_E5_FAIL: $message"
    if ($script:transcriptStarted) { try { Stop-Transcript | Out-Null } catch {} }
    exit 1
}

$principal = New-Object Security.Principal.WindowsPrincipal(
    [Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host 'BOOTID_E5_FAIL: elevation required (run this script as Administrator)'
    exit 1
}

$repo = Split-Path -Parent (Split-Path -Parent $PSCommandPath)
Set-Location $repo

# Resolve an interpreter once: an elevated session can inherit a different
# PATH than the interactive one, and a missing python would fail every capture
# step after the daemon had already been restarted.
$python = (Get-Command python -ErrorAction SilentlyContinue).Source
if (-not $python) {
    foreach ($c in @(
        (Join-Path $env:LOCALAPPDATA 'Programs\Python\Python314\python.exe'),
        (Join-Path $env:LOCALAPPDATA 'Programs\Python\Python313\python.exe'),
        (Join-Path $env:LOCALAPPDATA 'Programs\Python\Python312\python.exe'),
        'C:\Python314\python.exe',
        'C:\Python313\python.exe'
    )) {
        if (Test-Path $c) { $python = $c; break }
    }
}
if (-not $python) { Fail 'python interpreter not found (PATH and known locations)' }
Write-Host "python: $python"

$runDir = 'C:\Program Files\AEGIS NIDS\runtime'
$installed = Join-Path $runDir 'aegis_nids.exe'
$candidate = Join-Path $repo 'zig-out\bin\aegis_nids.exe'
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$evDir = Join-Path (Join-Path $repo 'admin-evidence') "e5-bootid-live-$stamp"
New-Item -ItemType Directory -Force -Path $evDir | Out-Null

$script:transcriptStarted = $false
Start-Transcript -Path (Join-Path $evDir 'window.log') -Force | Out-Null
$script:transcriptStarted = $true

function Get-Sha256([string]$Path) {
    return (Get-FileHash $Path -Algorithm SHA256).Hash.ToUpperInvariant()
}

if (-not (Test-Path $candidate)) { Fail "candidate not built: $candidate" }
if (-not (Test-Path $installed)) { Fail "installed runtime not found: $installed" }

$candHash = Get-Sha256 $candidate
$instHash = Get-Sha256 $installed
Write-Host "candidate: $candidate ($candHash)"
Write-Host "installed: $installed ($instHash)"
Write-Host "evidence:  $evDir"

$backup = Join-Path $evDir 'aegis_nids.installed.exe'
Copy-Item $installed $backup -Force
if ((Get-Sha256 $backup) -ne $instHash) { Fail 'backup hash mismatch' }
Write-Host "backup verified: $backup"

# --- stop ---------------------------------------------------------------
sc.exe stop AegisNids | Out-Host
$deadline = (Get-Date).AddSeconds(60)
$svc = Get-Service -Name AegisNids -ErrorAction SilentlyContinue
while ((Get-Date) -lt $deadline) {
    $svc = Get-Service -Name AegisNids -ErrorAction SilentlyContinue
    if ($svc -and $svc.Status -eq 'Stopped') { break }
    Start-Sleep -Milliseconds 500
}
if (-not ($svc -and $svc.Status -eq 'Stopped')) { Fail 'AegisNids never reached Stopped' }
# aegis-nose is a separate producer with automatic reconnect
# (nose/pipe_writer.go closes the stale handle and re-dials on the next send).
# No service starts it, so killing it would stop network capture permanently.
# Leave it running; it re-attaches to the restarted daemon's pipe on its own.
Write-Host 'leaving aegis-nose running (it reconnects to the restarted daemon)'

function Restore-Backup([string]$why) {
    Write-Host "ROLLBACK: $why"
    sc.exe stop AegisNids | Out-Host
    Start-Sleep -Seconds 2
    Copy-Item $backup $installed -Force
    if ((Get-Sha256 $installed) -ne $instHash) { Write-Host 'ROLLBACK HASH MISMATCH' }
    sc.exe start AegisNids | Out-Host
    Start-Sleep -Seconds 8
    sc.exe query AegisNids | Out-Host
}

# --- deploy -------------------------------------------------------------
if ($candHash -ne $instHash) {
    Copy-Item $candidate $installed -Force
    if ((Get-Sha256 $installed) -ne $candHash) {
        Restore-Backup 'copy verification failed'
        Fail 'copy verification failed'
    }
    Write-Host 'deployed candidate exe'
} else {
    Write-Host 'installed exe already matches the candidate; restart only'
}

# --- start --------------------------------------------------------------
sc.exe start AegisNids | Out-Host
$deadline = (Get-Date).AddSeconds(90)
while ((Get-Date) -lt $deadline) {
    $svc = Get-Service -Name AegisNids -ErrorAction SilentlyContinue
    if ($svc -and $svc.Status -eq 'Running') { break }
    Start-Sleep -Milliseconds 500
}
if (-not ($svc -and $svc.Status -eq 'Running')) {
    Restore-Backup 'service did not reach Running'
    Fail 'service did not reach Running'
}

# Wait for the control pipe to answer health.
$health = $null
$deadline = (Get-Date).AddSeconds(120)
while ((Get-Date) -lt $deadline) {
    try {
        $raw = & $python tools\aegisctl.py health --json 2>$null | Out-String
        if ($LASTEXITCODE -eq 0 -and $raw -match '"state"') {
            $health = $raw | ConvertFrom-Json
            break
        }
    } catch {}
    Start-Sleep -Seconds 2
}
if ($null -eq $health) {
    Restore-Backup 'control pipe did not answer health'
    Fail 'control pipe did not answer health'
}

# --- capture ------------------------------------------------------------
& $python tools\aegisctl.py health --json 2>$null | Out-File -Encoding utf8 (Join-Path $evDir 'health.json')
& $python tools\aegisctl.py queue --json 2>$null | Out-File -Encoding utf8 (Join-Path $evDir 'queue.json')
& $python tools\aegisctl.py metrics --compact 2>$null | Out-File -Encoding utf8 (Join-Path $evDir 'metrics.json')
& $python tools\aegisctl.py enforce status 2>$null | Out-File -Encoding utf8 (Join-Path $evDir 'enforcement.json')
& $python tools\aegisctl.py version 2>&1 | Out-File -Encoding utf8 (Join-Path $evDir 'version.txt')

# A capture that cannot be parsed must roll back, not throw past the rollback.
try {
    $queue = (Get-Content (Join-Path $evDir 'queue.json') -Raw) | ConvertFrom-Json
    $metrics = (Get-Content (Join-Path $evDir 'metrics.json') -Raw) | ConvertFrom-Json
    $enforce = (Get-Content (Join-Path $evDir 'enforcement.json') -Raw) | ConvertFrom-Json
} catch {
    Restore-Backup "capture parse failed: $($_.Exception.Message)"
    Fail "capture parse failed: $($_.Exception.Message)"
}

$problems = New-Object System.Collections.Generic.List[string]

if ($null -eq $queue.boot_id -or [int64]$queue.boot_id -eq 0) {
    $problems.Add('queue.stats has no non-zero boot_id (old build still running?)')
}
if ($null -eq $queue.boot_started_ms -or [int64]$queue.boot_started_ms -le 0) {
    $problems.Add('queue.stats has no boot_started_ms')
}
if ($null -eq $health.boot_id -or [int64]$health.boot_id -eq 0) {
    $problems.Add('health has no non-zero boot_id')
}
if ($null -eq $metrics.provenance) {
    $problems.Add('metrics.snapshot has no provenance block')
} else {
    if ($metrics.provenance.tp_fp_available -ne $false) {
        $problems.Add('metrics provenance does not refuse TP/FP')
    }
    if ($metrics.provenance.host_effect_capable -ne $false) {
        $problems.Add('metrics provenance claims host-effect capability')
    }
    if ([int64]$metrics.provenance.boot_id -ne [int64]$queue.boot_id) {
        $problems.Add('metrics provenance boot_id differs from queue.stats')
    }
}
if ($enforce.prevention_gate -ne 'closed') { $problems.Add("prevention_gate=$($enforce.prevention_gate)") }
if ($enforce.host_effect_capable -ne $false) { $problems.Add('host_effect_capable is not false') }
if ($enforce.tier3_enforcing -ne $false) { $problems.Add('tier3_enforcing is not false') }
if ($health.state -ne 'RUNNING') { $problems.Add("health state=$($health.state)") }

$result = [ordered]@{
    window           = $stamp
    candidate_sha256 = $candHash
    installed_before = $instHash
    boot_id          = $queue.boot_id
    boot_started_ms  = $queue.boot_started_ms
    uptime_ms        = $queue.uptime_ms
    health_state     = $health.state
    prevention_gate  = $enforce.prevention_gate
    host_effect_capable = $enforce.host_effect_capable
    tier3_enforcing  = $enforce.tier3_enforcing
    tp_fp_available  = $metrics.provenance.tp_fp_available
    problems         = @($problems)
    verdict          = if ($problems.Count -eq 0) { 'PASS' } else { 'FAIL' }
}
$result | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $evDir 'result.json') -Encoding utf8
$result | ConvertTo-Json -Depth 5 | Out-Host

if ($problems.Count -gt 0) {
    Restore-Backup ('assertions failed: ' + ($problems -join '; '))
    Fail ($problems -join '; ')
}

Write-Host "BOOTID_E5_PASS: boot_id=$($queue.boot_id) evidence=$evDir"
Stop-Transcript | Out-Null
exit 0
