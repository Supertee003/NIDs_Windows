# Phase1/WS2b v3 - IDENTIFY-ONLY sweep. Writes an inventory of every process
# whose command line mentions soak/monitor-launch, excluding this script's own
# ancestry. Nothing is stopped in this mode.
$ErrorActionPreference = 'Continue'
$Out = 'D:\NIDs_Windows\admin-evidence\e5-soak-20261215\monitor-identify-evidence.json'
$tokens = @('monitor-launch', 'soak_window_monitor', 'ops_soak_monitor', 'host_soak_check', 'soak_monitor_guard', 'soak')

# Build self-ancestry set (this script's process and all parents) to exclude.
$self = New-Object System.Collections.Generic.HashSet[int]
$cur = $PID
for ($i = 0; $i -lt 10 -and $cur -ne 0; $i++) {
    [void]$self.Add([int]$cur)
    try { $cur = [int](Get-CimInstance Win32_Process -Filter "ProcessId = $cur").ParentProcessId } catch { break }
}

$hits = @()
foreach ($p in Get-CimInstance Win32_Process) {
    $c = $p.CommandLine
    if ($null -eq $c) { continue }
    if ($self.Contains([int]$p.ProcessId)) { continue }
    $tok = $tokens | Where-Object { $c -match [regex]::Escape($_) }
    if ($tok) {
        $owner = 'unavailable'
        try { $o = $p | Invoke-CimMethod -MethodName GetOwner; if ($o) { $owner = $o.User } } catch {}
        $hits += [ordered]@{
            pid = $p.ProcessId; ppid = $p.ParentProcessId; name = $p.Name
            exe_path = $p.ExecutablePath; cmdline = $c
            creation = $p.CreationDate.ToString('o'); owner = $owner; matched = $tok
        }
    }
}
$report = [ordered]@{ timestamp = (Get-Date).ToString('o'); count = $hits.Count; processes = $hits; stopped_nothing = $true }
($report | ConvertTo-Json -Depth 5) | Out-File -FilePath $Out -Encoding utf8
Write-Output "identified: $($hits.Count)"
