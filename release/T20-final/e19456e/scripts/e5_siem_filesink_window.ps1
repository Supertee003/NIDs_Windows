# E5 window: prove the SIEM file-sink path on a live Windows host.
#
# Run from an ELEVATED PowerShell:
#   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\e5_siem_filesink_window.ps1
#
# Why this is a manual-console window, not a service restart:
#   services.exe caches the boot-time environment block. A plain
#   `sc stop/start` after `setx` does NOT reliably inject AEGIS_SIEM_*
#   into AegisNids. This script stops the service, starts the installed
#   exe as an elevated foreground-less process with SIEM env vars in its
#   own environment, observes metrics + destination file, then stops that
#   process and restarts the normal service. The service-after check
#   asserts SIEM is off again.
#
# It never touches the WFP driver, rules catalog, soak baseline, or any
# host-effect path. It never kills aegis-nose.

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

function Fail([string]$message) {
    throw "SIEM_E5_FAIL: $message"
}

$principal = New-Object Security.Principal.WindowsPrincipal(
    [Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host 'SIEM_E5_FAIL: elevation required (run this script as Administrator)'
    exit 1
}

$repo = Split-Path -Parent (Split-Path -Parent $PSCommandPath)
Set-Location $repo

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

$runDir = 'C:\Program Files\AEGIS NIDS\runtime'
$installed = Join-Path $runDir 'aegis_nids.exe'
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$evDir = Join-Path (Join-Path $repo 'admin-evidence') "e5-siem-filesink-live-$stamp"
New-Item -ItemType Directory -Force -Path $evDir | Out-Null

$script:transcriptStarted = $false
$script:exitCode = 1
Start-Transcript -Path (Join-Path $evDir 'window.log') -Force | Out-Null
$script:transcriptStarted = $true

function Get-Sha256([string]$Path) {
    return (Get-FileHash $Path -Algorithm SHA256).Hash.ToUpperInvariant()
}

if (-not (Test-Path $installed)) { Fail "installed runtime not found: $installed" }
$instHash = Get-Sha256 $installed
Write-Host "installed: $installed ($instHash)"
Write-Host "python:    $python"
Write-Host "evidence:  $evDir"

# Absolute destination outside the repo/worktree.
$destDir = Join-Path $env:ProgramData 'AEGIS-NIDS\e5-siem'
New-Item -ItemType Directory -Force -Path $destDir | Out-Null
$destFile = Join-Path $destDir "siem-live-$stamp.ndjson"
if (Test-Path $destFile) { Remove-Item $destFile -Force }

# Controlled working directory for the manual instance. The service normally
# runs with cwd C:\Windows\System32; we keep the manual instance isolated so it
# does not write logs into System32.
$workDir = Join-Path $evDir 'workdir'
New-Item -ItemType Directory -Force -Path $workDir | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $workDir 'logs') | Out-Null

$manualProc = $null
$serviceRestarted = $false

function Stop-Manual {
    if ($script:manualProc -and -not $script:manualProc.HasExited) {
        Write-Host "stopping manual aegis_nids.exe PID $($script:manualProc.Id)"
        try { Stop-Process -Id $script:manualProc.Id -Force -ErrorAction SilentlyContinue } catch {}
        try { $script:manualProc.WaitForExit(15000) | Out-Null } catch {}
    }
    # Safety net: only kill a process whose path is the installed runtime.
    Get-Process -Name aegis_nids -ErrorAction SilentlyContinue | ForEach-Object {
        try {
            $p = $_.Path
        } catch { $p = $null }
        if ($p -and ($p -ieq $installed)) {
            Write-Host "stopping leftover installed-path aegis_nids PID $($_.Id)"
            try { Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue } catch {}
        }
    }
}

function Ensure-ServiceRunning {
    $svc = Get-Service -Name AegisNids -ErrorAction SilentlyContinue
    if ($svc -and $svc.Status -eq 'Running') { return }
    sc.exe start AegisNids | Out-Host
    $deadline = (Get-Date).AddSeconds(90)
    while ((Get-Date) -lt $deadline) {
        $svc = Get-Service -Name AegisNids -ErrorAction SilentlyContinue
        if ($svc -and $svc.Status -eq 'Running') { return }
        Start-Sleep -Milliseconds 500
    }
    Write-Host 'SIEM_E5_WARN: AegisNids did not return to Running'
}

try {
    # --- stop service -------------------------------------------------------
    sc.exe stop AegisNids | Out-Host
    $deadline = (Get-Date).AddSeconds(60)
    while ((Get-Date) -lt $deadline) {
        $svc = Get-Service -Name AegisNids -ErrorAction SilentlyContinue
        if ($svc -and $svc.Status -eq 'Stopped') { break }
        Start-Sleep -Milliseconds 500
    }
    $svc = Get-Service -Name AegisNids -ErrorAction SilentlyContinue
    if (-not ($svc -and $svc.Status -eq 'Stopped')) { Fail 'AegisNids never reached Stopped' }
    Write-Host 'leaving aegis-nose running (it reconnects to the restarted daemon)'

    # --- start manual instance with SIEM env --------------------------------
    $env:AEGIS_SIEM = '1'
    $env:AEGIS_SIEM_TRANSPORT = 'file'
    $env:AEGIS_SIEM_FORMAT = 'ndjson'
    $env:AEGIS_SIEM_DEST = $destFile
    # Clear endpoint so file sink is unambiguous.
    Remove-Item Env:AEGIS_SIEM_ENDPOINT -ErrorAction SilentlyContinue

    $stdout = Join-Path $evDir 'manual.stdout.log'
    $stderr = Join-Path $evDir 'manual.stderr.log'
    $manualProc = Start-Process -FilePath $installed -WorkingDirectory $workDir `
        -RedirectStandardOutput $stdout -RedirectStandardError $stderr -PassThru
    Write-Host "manual instance PID $($manualProc.Id)"

    # --- wait for control pipe ----------------------------------------------
    $health = $null
    $deadline = (Get-Date).AddSeconds(120)
    while ((Get-Date) -lt $deadline) {
        if ($manualProc.HasExited) { break }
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
        $exitCode = if ($manualProc.HasExited) { $manualProc.ExitCode } else { 'running' }
        Fail "control pipe did not answer health (manual exit=$exitCode)"
    }

    # --- observe ------------------------------------------------------------
    # Give the pipeline time to process live traffic and flush SIEM batches.
    $observeSeconds = 45
    Write-Host "observing for $observeSeconds seconds..."
    Start-Sleep -Seconds $observeSeconds

    & $python tools\aegisctl.py health --json 2>$null | Out-File -Encoding utf8 (Join-Path $evDir 'health.json')
    & $python tools\aegisctl.py queue --json 2>$null | Out-File -Encoding utf8 (Join-Path $evDir 'queue.json')
    & $python tools\aegisctl.py metrics --compact 2>$null | Out-File -Encoding utf8 (Join-Path $evDir 'metrics.json')
    & $python tools\aegisctl.py enforce status 2>$null | Out-File -Encoding utf8 (Join-Path $evDir 'enforcement.json')

    try {
        $metrics = (Get-Content (Join-Path $evDir 'metrics.json') -Raw) | ConvertFrom-Json
        $enforce = (Get-Content (Join-Path $evDir 'enforcement.json') -Raw) | ConvertFrom-Json
        $queue = (Get-Content (Join-Path $evDir 'queue.json') -Raw) | ConvertFrom-Json
    } catch {
        Fail "capture parse failed: $($_.Exception.Message)"
    }

    $problems = New-Object System.Collections.Generic.List[string]
    if ($null -eq $metrics.siem) {
        $problems.Add('metrics.snapshot has no siem block')
    } else {
        if ($metrics.siem.enabled -ne $true) { $problems.Add("siem.enabled=$($metrics.siem.enabled)") }
        $forwarded = [int64]$metrics.siem.forwarded
        $failed = [int64]$metrics.siem.failed
        if ($forwarded -le 0) { $problems.Add("siem.forwarded=$forwarded (expected > 0)") }
        if ($failed -lt 0) { $problems.Add("siem.failed negative") }
        Write-Host "siem: enabled=$($metrics.siem.enabled) forwarded=$forwarded failed=$failed spooled=$($metrics.siem.spooled) batches=$($metrics.siem.batches)"
    }

    if (-not (Test-Path $destFile)) {
        $problems.Add("SIEM dest file missing: $destFile")
    } else {
        $destInfo = Get-Item $destFile
        $destLen = [int64]$destInfo.Length
        if ($destLen -le 0) { $problems.Add('SIEM dest file is empty') }
        $firstLine = Get-Content $destFile -TotalCount 1 -ErrorAction SilentlyContinue
        Set-Content -Path (Join-Path $evDir 'siem-dest-first-line.txt') -Value ($firstLine | Out-String) -Encoding utf8
        Set-Content -Path (Join-Path $evDir 'siem-dest-bytes.txt') -Value $destLen -Encoding utf8
        Write-Host "siem dest bytes=$destLen path=$destFile"
        $resultDestBytes = $destLen
        $resultDestLine = [string]$firstLine
    }

    if ($enforce.prevention_gate -ne 'closed') { $problems.Add("prevention_gate=$($enforce.prevention_gate)") }
    if ($enforce.host_effect_capable -ne $false) { $problems.Add('host_effect_capable is not false') }
    if ($enforce.tier3_enforcing -ne $false) { $problems.Add('tier3_enforcing is not false') }

    # --- stop manual, restart service ---------------------------------------
    Stop-Manual
    Start-Sleep -Seconds 2
    Ensure-ServiceRunning
    $serviceRestarted = $true
    Start-Sleep -Seconds 10

    & $python tools\aegisctl.py metrics --compact 2>$null | Out-File -Encoding utf8 (Join-Path $evDir 'service-after-metrics.json')
    try {
        $after = (Get-Content (Join-Path $evDir 'service-after-metrics.json') -Raw) | ConvertFrom-Json
        if ($null -ne $after.siem -and $after.siem.enabled -eq $true) {
            $problems.Add('service-after restart still reports siem.enabled=true (SCM/env leak?)')
        }
    } catch {
        $problems.Add("service-after metrics parse failed: $($_.Exception.Message)")
    }

    $result = [ordered]@{
        window              = $stamp
        installed_sha256    = $instHash
        manual_pid          = $manualProc.Id
        siem_dest           = $destFile
        siem_dest_bytes     = if (Test-Path $destFile) { (Get-Item $destFile).Length } else { 0 }
        siem_forwarded      = if ($metrics.siem) { $metrics.siem.forwarded } else { $null }
        siem_failed         = if ($metrics.siem) { $metrics.siem.failed } else { $null }
        siem_spooled        = if ($metrics.siem) { $metrics.siem.spooled } else { $null }
        prevention_gate     = $enforce.prevention_gate
        host_effect_capable = $enforce.host_effect_capable
        tier3_enforcing     = $enforce.tier3_enforcing
        problems            = @($problems)
        verdict             = if ($problems.Count -eq 0) { 'PASS' } else { 'FAIL' }
    }
    $result | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $evDir 'result.json') -Encoding utf8
    $result | ConvertTo-Json -Depth 5 | Out-Host

    if ($problems.Count -gt 0) { Fail ($problems -join '; ') }
    Write-Host "SIEM_E5_PASS: forwarded=$($result.siem_forwarded) dest=$destFile evidence=$evDir"
    $script:exitCode = 0
}
catch {
    Write-Host $_.Exception.Message
    $script:exitCode = 1
}
finally {
    # Clear SIEM env from this PowerShell process so the session does not leak.
    Remove-Item Env:AEGIS_SIEM -ErrorAction SilentlyContinue
    Remove-Item Env:AEGIS_SIEM_TRANSPORT -ErrorAction SilentlyContinue
    Remove-Item Env:AEGIS_SIEM_FORMAT -ErrorAction SilentlyContinue
    Remove-Item Env:AEGIS_SIEM_DEST -ErrorAction SilentlyContinue
    Remove-Item Env:AEGIS_SIEM_ENDPOINT -ErrorAction SilentlyContinue

    if (-not $serviceRestarted) {
        Stop-Manual
        Start-Sleep -Seconds 2
        Ensure-ServiceRunning
    }
    if ($script:transcriptStarted) { try { Stop-Transcript | Out-Null } catch {} }
}
exit $script:exitCode
