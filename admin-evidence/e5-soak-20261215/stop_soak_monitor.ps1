# Phase1/WS2b v2 - Identify and stop the residual soak monitor WRAPPER.
# v1 learned: the persistent process is the outer relauncher (cmdline has
# monitor-launch.cmd); soak_window_monitor.ps1 lives only seconds per cycle.
# Eligible targets: any process whose command line mentions soak/monitor-launch
# AND the specific window dir. AEGIS services are excluded by name AND by the
# fact that none of them reference this window dir.
$ErrorActionPreference = 'Continue'
$Out = 'D:\NIDs_Windows\admin-evidence\e5-soak-20261215\monitor-stop-evidence.json'
$need = @('monitor-launch.cmd', 'soak_window_monitor.ps1', 'ops_soak_monitor', 'soak_monitor_guard', 'host_soak_check', 'soak')
$needWindow = 'e5-soak-20261215'
$excluded = @('aegis_nids.exe', 'aegis-nose.exe', 'aegis-aggregator', 'aegis_wfp', 'aegis_ipc', 'aegis_bridge', 'sec_monitor')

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

$all = @(Get-CimInstance Win32_Process)
$targets = @($all | Where-Object {
    $c = $_.CommandLine
    ($null -ne $c) -and ($c -match [regex]::Escape($needWindow)) -and ($need | Where-Object { $c -match [regex]::Escape($_) }) -and -not ($excluded | Where-Object { $c -match [regex]::Escape($_) -or $_.Name -match [regex]::Escape($_) })
})

# Walk up: include ancestors of targets that also mention the window (the
# wrapper chain cmd.exe -> powershell.exe).
$byId = @{}
foreach ($p in $all) { $byId[[int]$p.ProcessId] = $p }
$roots = New-Object System.Collections.Generic.HashSet[int]
foreach ($t in $targets) {
    $cur = $t
    $chain = New-Object System.Collections.Generic.List[object]
    for ($i = 0; $i -lt 6 -and $null -ne $cur; $i++) {
        $chain.Add($cur)
        if ($byId.ContainsKey([int]$cur.ParentProcessId)) { $cur = $byId[[int]$cur.ParentProcessId] } else { break }
    }
    # root = outermost process whose cmdline still mentions the window; else use outermost found
    $root = $chain[$chain.Count - 1]
    if ($root.CommandLine -notmatch [regex]::Escape($needWindow)) { $root = $chain[0] }
    [void]$roots.Add([int]$root.ProcessId)
}

$report = [ordered]@{
    timestamp        = (Get-Date).ToString('o')
    initial_count    = $targets.Count
    initial          = @($targets | ForEach-Object { Get-Identity $_ })
    roots            = @($roots | ForEach-Object { $_ })
    revalidated      = @()
    stopped          = @()
    aborted          = $false
    abort_reason     = $null
    excluded_touched = $false
}

if ($targets.Count -eq 0) {
    $report.aborted = $true
    $report.abort_reason = 'no process matched the monitor/wrapper signature; nothing stopped'
}
else {
    foreach ($rid in $roots) {
        $now = Get-CimInstance Win32_Process -Filter "ProcessId = $rid" -ErrorAction SilentlyContinue
        $orig = $byId[[int]$rid]
        $report.revalidated += Get-Identity $now
        $ok = ($null -ne $now) -and ($now.CreationDate -eq $orig.CreationDate) -and ($now.CommandLine -eq $orig.CommandLine)
        if (-not $ok) {
            $report.aborted = $true
            $report.abort_reason = "identity mismatch during revalidation for root PID $rid; ABORTED - nothing stopped"
            break
        }
        $exName = ($excluded | Where-Object { $now.CommandLine -match [regex]::Escape($_) -or $now.Name -match [regex]::Escape($_) })
        if ($exName) {
            $report.aborted = $true
            $report.abort_reason = "root candidate matches exclusion token '$exName'; ABORTED - nothing stopped"
            break
        }
        try {
            Stop-Process -Id $rid -Force -ErrorAction Stop
            Start-Sleep -Milliseconds 1500
            # stop any surviving children that still match the signature
            $surv = @(Get-CimInstance Win32_Process | Where-Object {
                $c = $_.CommandLine
                ($null -ne $c) -and ($c -match [regex]::Escape($needWindow)) -and ($need | Where-Object { $c -match [regex]::Escape($_) }) -and -not ($excluded | Where-Object { $_.Name -match [regex]::Escape($_) })
            })
            foreach ($s in $surv) { try { Stop-Process -Id $s.ProcessId -Force -ErrorAction Stop } catch {} }
            Start-Sleep -Milliseconds 800
            $after = Get-CimInstance Win32_Process -Filter "ProcessId = $rid" -ErrorAction SilentlyContinue
            $rec = Get-Identity $orig
            $rec.stopped = ($null -eq $after)
            $rec.after_present = ($null -ne $after)
            $rec.survivors_cleaned = $surv.Count
            $report.stopped += $rec
        } catch {
            $rec = Get-Identity $orig
            $rec.stopped = $false
            $rec.error = $_.Exception.Message
            $report.stopped += $rec
            $report.aborted = $true
            $report.abort_reason = "Stop-Process failed for root PID $rid; remaining roots NOT attempted"
            break
        }
    }
}
$json = $report | ConvertTo-Json -Depth 5
$json | Out-File -FilePath $Out -Encoding utf8
Write-Output $json
