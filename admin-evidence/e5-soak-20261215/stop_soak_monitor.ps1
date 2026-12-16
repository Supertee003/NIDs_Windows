# Phase1/WS2b - Identify and stop the residual soak monitor loop, with full
# identity evidence and abort-on-uncertainty. NEVER touches AEGIS services:
# the only eligible targets are processes whose command line contains BOTH
# 'soak_window_monitor.ps1' AND the specific window directory below.
$ErrorActionPreference = 'Continue'
$Out = 'D:\NIDs_Windows\admin-evidence\e5-soak-20261215\monitor-stop-evidence.json'
$needCmd1 = 'soak_window_monitor.ps1'
$needCmd2 = 'e5-soak-20261215'
$excluded = @('aegis_nids', 'aegis-nose', 'aegis-aggregator', 'aegis_wfp', 'aegis_ipc')

function Get-Identity($p) {
    if ($null -eq $p) { return $null }
    $owner = 'unavailable'
    try { $o = $p | Invoke-CimMethod -MethodName GetOwner; if ($o) { $owner = $o.User } } catch { $owner = 'unavailable' }
    [ordered]@{
        pid      = $p.ProcessId
        ppid     = $p.ParentProcessId
        name     = $p.Name
        exe_path = $p.ExecutablePath
        cmdline  = $p.CommandLine
        creation = $p.CreationDate.ToString('o')
        owner    = $owner
    }
}

# --- 1. Initial collection ---
$targets = @(Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -match [regex]::Escape($needCmd1) -and $_.CommandLine -match [regex]::Escape($needCmd2) })

$report = [ordered]@{
    timestamp        = (Get-Date).ToString('o')
    initial_count    = $targets.Count
    initial          = @()
    revalidated      = @()
    stopped          = @()
    aborted          = $false
    abort_reason     = $null
    excluded_touched = $false
}
foreach ($p in $targets) { $report.initial += Get-Identity $p }

if ($targets.Count -eq 0) {
    $report.aborted = $true
    $report.abort_reason = 'no process matched the monitor signature; nothing stopped'
}
else {
    # --- 2. Revalidation immediately before termination ---
    foreach ($p in $targets) {
        $now = Get-CimInstance Win32_Process -Filter "ProcessId = $($p.ProcessId)" -ErrorAction SilentlyContinue
        $report.revalidated += Get-Identity $now
        $ok = ($null -ne $now) -and ($now.CreationDate -eq $p.CreationDate) -and ($now.ParentProcessId -eq $p.ParentProcessId) -and ($now.CommandLine -eq $p.CommandLine)
        if (-not $ok) {
            $report.aborted = $true
            $report.abort_reason = "identity mismatch during revalidation for PID $($p.ProcessId); ABORTED - no process was stopped"
            break
        }
        $exName = ($excluded | Where-Object { $now.CommandLine -match [regex]::Escape($_) -or $now.Name -match [regex]::Escape($_) })
        if ($exName) {
            $report.aborted = $true
            $report.abort_reason = "candidate matches exclusion token '$exName'; ABORTED - no process was stopped"
            break
        }
        # --- 3. Stop (only cmdline-verified monitor instances; children die with the loop) ---
        try {
            Stop-Process -Id $now.ProcessId -Force -ErrorAction Stop
            Start-Sleep -Milliseconds 800
            $after = Get-CimInstance Win32_Process -Filter "ProcessId = $($now.ProcessId)" -ErrorAction SilentlyContinue
            $rec = Get-Identity $now
            $rec.stopped = ($null -eq $after)
            $rec.after_present = ($null -ne $after)
            $report.stopped += $rec
        } catch {
            $rec = Get-Identity $now
            $rec.stopped = $false
            $rec.error = $_.Exception.Message
            $report.stopped += $rec
            $report.aborted = $true
            $report.abort_reason = "Stop-Process failed for PID $($now.ProcessId); remaining targets were NOT attempted"
            break
        }
    }
}
$json = $report | ConvertTo-Json -Depth 5
$json | Out-File -FilePath $Out -Encoding utf8
Write-Output $json
