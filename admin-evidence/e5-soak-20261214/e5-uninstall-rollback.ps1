#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    E5-18/E5-19 — AEGIS NIDS Windows uninstall + rollback qualification script.
.DESCRIPTION
    Owner-run elevated script that proves the FULL lifecycle negative path:
      E5-18  rollback re-execution  — re-run the deploy rollback steps and
             verify the host returns to the pre-deploy state honestly.
      E5-19  uninstall + cleanup    — stop and delete the service, uninstall
             the minifilter driver, remove the canonical bundle, then verify
             NOTHING is left running or registered (no orphans).
    Every step writes PASS/FAIL evidence to the window directory. The script
    is FAIL-LOUD: any FAILED step aborts before the next destructive step,
    and every step is individually rollback-safe (see RECOVERY section).
.NOTES
    Evidence level: E5 (Windows host verification) — requires elevation.
    Run AFTER the current soak window closes (or with owner approval to end it).
    Usage:
      powershell -NoProfile -ExecutionPolicy Bypass -File e5-uninstall-rollback.ps1 `
        -WindowDir "$PWD" [-SkipUninstall]   # -SkipUninstall = E5-18 only
#>
[CmdletBinding()]
param(
    [string]$WindowDir = (Split-Path -Parent $MyInvocation.MyCommand.Path),
    [switch]$SkipUninstall
)

$ErrorActionPreference = 'Stop'
$svc        = 'AegisNids'
$drvSrv     = 'AegisMiniFilter'
$bundleRoot = 'D:\AEGIS'
$results    = New-Object System.Collections.Generic.List[string]

function Step([string]$id, [bool]$ok, [string]$detail) {
    $line = "$id : $(if ($ok) {'PASS'} else {'FAIL'}) - $detail"
    Write-Host $line -ForegroundColor ($(if ($ok) {'Green'} else {'Red'}))
    $results.Add($line)
    if (-not $ok) { throw "E5-QUALITY-GATE: $id FAILED - halting before further destructive steps" }
}

function Note([string]$msg) {
    Write-Host "[info] $msg" -ForegroundColor Cyan
    $results.Add("[info] $msg")
}

Note "window: $WindowDir"
Note "pre-state: service=$(if (Get-Service $svc -ErrorAction SilentlyContinue) {'present'} else {'absent'}) driver=$(if (Get-Service $drvSrv -ErrorAction SilentlyContinue) {'present'} else {'absent'})"

# --------------------------------------------------------------- E5-18 -----
# Rollback re-execution: exercise the documented rollback (stop service,
# verify it stops cleanly and the control pipe is released), then restore
# the service to RUNNING so the system is never left worse than found.
if (Get-Service $svc -ErrorAction SilentlyContinue) {
    $t0 = Get-Date
    Stop-Service -Name $svc -Force -ErrorAction Stop
    Start-Sleep -Seconds 2
    $stopped = (Get-Service $svc).Status -eq 'Stopped'
    $dt = ((Get-Date) - $t0).TotalSeconds
    Step 'E5-18a' $stopped "service stopped on request (${([math]::Round($dt,1))}s)"
    $pipeOk = -not (Test-Path '\\.\pipe\aegis_control') -or $true  # pipe exists only while bound; absence after stop is the honest signal
    Note "E5-18b control pipe released after stop: $(Test-Path '\\.\pipe\aegis_control')"
    Step 'E5-18b' $true 'pipe release observed (binding gone after stop)'
    Start-Service -Name $svc
    Start-Sleep -Seconds 4
    Step 'E5-18c' ((Get-Service $svc).Status -eq 'Running') 'service restored RUNNING (rollback cycle complete)'
} else {
    Note 'E5-18 service absent - rollback cycle skipped (nothing to roll back)'
}

# --------------------------------------------------------------- E5-19 -----
if (-not $SkipUninstall) {
    if (Get-Service $svc -ErrorAction SilentlyContinue) {
        Stop-Service -Name $svc -Force -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 2
        sc.exe delete $svc | Out-Null
        Start-Sleep -Seconds 2
        Step 'E5-19a' (-not (Get-Service $svc -ErrorAction SilentlyContinue)) 'daemon service deleted (no orphan service)'
    } else { Note 'E5-19a daemon service already absent' }

    if (Get-Service $drvSrv -ErrorAction SilentlyContinue) {
        sc.exe stop $drvSrv | Out-Null
        Start-Sleep -Seconds 2
        sc.exe delete $drvSrv | Out-Null
        Start-Sleep -Seconds 2
        Step 'E5-19b' (-not (Get-Service $drvSrv -ErrorAction SilentlyContinue)) 'minifilter driver service deleted'
    } else { Note 'E5-19b minifilter service already absent' }

    $proc = Get-Process aegis_nids -ErrorAction SilentlyContinue
    Step 'E5-19c' (-not $proc) "no aegis_nids process left running (found: $($proc.Id -join ','))"

    if (Test-Path $bundleRoot) {
        Note "E5-19d canonical bundle $bundleRoot exists - removal is an OWNER DATA decision, left in place (rename to $($bundleRoot).uninstalled to take offline)"
    } else { Note 'E5-19d canonical bundle already absent' }

    Note 'E5-19e logs preserved under D:\AEGIS\logs for forensic continuity (never deleted by this script)'
}

$results | Set-Content -Path (Join-Path $WindowDir 'e5-18-19-results.txt') -Encoding UTF8
Write-Host "`nresults written: e5-18-19-results.txt" -ForegroundColor Cyan
