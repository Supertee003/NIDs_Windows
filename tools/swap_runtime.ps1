param(
    [string]$InstallDir = 'C:\Program Files\AEGIS NIDS',
    [string]$SourceExe  = 'D:\NIDs_Windows\zig-out\bin\aegis_nids.exe',
    [string]$SourceNose = 'D:\NIDs_Windows\zig-out\bin\aegis-nose.exe',
    [string]$RepoRoot   = 'D:\NIDs_Windows'
)
$ErrorActionPreference = 'Stop'
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$ev = Join-Path $RepoRoot "admin-evidence\host-swap-$stamp"
New-Item -ItemType Directory -Force -Path $ev | Out-Null
$target = Join-Path $InstallDir 'runtime\aegis_nids.exe'
$noseTarget = Join-Path $InstallDir 'runtime\aegis-nose.exe'

Write-Output "[swap] service -> STOP"
Stop-Service AegisNids -Force
$deadline = (Get-Date).AddSeconds(30)
while ((Get-Service AegisNids).Status -ne 'Stopped' -and (Get-Date) -lt $deadline) {
    Start-Sleep -Milliseconds 500
}

Write-Output "[swap] retiring external sensor processes (not children of the new runtime)"
$retired = @()
foreach ($p in (Get-Process -Name 'aegis-nose' -ErrorAction SilentlyContinue)) {
    $retired += $p.Id
    try { $p.Kill(); $p.WaitForExit(5000) | Out-Null } catch { Write-Output "[swap] kill $($p.Id): $_" }
}

Write-Output "[swap] backing up runtime and sensor"
Copy-Item $target (Join-Path $ev 'aegis_nids.exe.bak') -Force
if (Test-Path $noseTarget) { Copy-Item $noseTarget (Join-Path $ev 'aegis-nose.exe.bak') -Force }

Write-Output "[swap] installing runtime + sensor"
Copy-Item $SourceExe $target -Force
Copy-Item $SourceNose $noseTarget -Force

$sourceHash = (Get-FileHash $SourceExe -Algorithm SHA256).Hash
$targetHash = (Get-FileHash $target -Algorithm SHA256).Hash
$noseSourceHash = (Get-FileHash $SourceNose -Algorithm SHA256).Hash
$noseTargetHash = (Get-FileHash $noseTarget -Algorithm SHA256).Hash

# SENSOR-BIND-003: a machine-wide AEGIS_NOSE_IFACE that names loopback is a
# lab self-test that outlived its test; it survives reboots and every service
# restart, so it must be removed rather than worked around.
$envPin = [Environment]::GetEnvironmentVariable('AEGIS_NOSE_IFACE', 'Machine')
$clearedPin = $false
if ($envPin -and ($envPin -match '(?i)loopback')) {
    [Environment]::SetEnvironmentVariable('AEGIS_NOSE_IFACE', $null, 'Machine')
    $clearedPin = $true
    Write-Output "[swap] cleared machine AEGIS_NOSE_IFACE=$envPin (loopback lab pin)"
}

Write-Output "[swap] service -> START"
Start-Service AegisNids
Start-Sleep -Seconds 10

$svc = Get-Service AegisNids
$procs = Get-Process -Name 'aegis_nids','aegis-nose' -ErrorAction SilentlyContinue |
    Select-Object Name, Id, StartTime
$procs | Format-Table -AutoSize | Out-String | Write-Output

# Postcondition: the runtime must be running its own sensor child on a real
# adapter. A loopback binding still reports RUNNING and still produces frames,
# so the binding is read from health rather than inferred from process state.
$health = $null
try {
    $raw = & python "$RepoRoot\tools\aegisctl.py" status --json 2>$null
    $health = ($raw | Out-String) | ConvertFrom-Json
} catch { Write-Output "[swap] health read failed: $_" }

$loopback = $null; $ifaceId = $null; $goPid = $null
if ($health) {
    $loopback = $health.health.data_plane.nose_interface_loopback
    $ifaceId  = $health.health.data_plane.nose_last_interface_id
    # system.status carries subsystems as [name, ready, pid] rows.
    foreach ($row in $health.subsystems) {
        if ($row[0] -eq 'go') { $goPid = $row[2] }
    }
    Write-Output "[swap] nose_interface_loopback=$loopback iface_id=$ifaceId go_pid=$goPid"
}

$ok = ($svc.Status -eq 'Running') -and ($loopback -eq $false)
if (-not $ok) { Write-Output "[swap] POSTCONDITION FAILED: sensor is not bound to a non-loopback adapter" }

$record = [ordered]@{
    kind                = 'runtime-swap'
    performed_at        = (Get-Date).ToString('o')
    source_exe          = $SourceExe
    source_sha256       = $sourceHash
    installed_target    = $target
    installed_sha256    = $targetHash
    sensor_source_sha256 = $noseSourceHash
    sensor_installed_sha256 = $noseTargetHash
    backup_dir          = $ev
    retired_sensor_pids = $retired
    service_status      = $svc.Status.ToString()
    cleared_loopback_env_pin = $clearedPin
    nose_interface_loopback = $loopback
    nose_last_interface_id  = $ifaceId
    go_subsystem_pid        = $goPid
    postcondition_ok    = $ok
    processes           = @($procs | ForEach-Object {
        [ordered]@{ name = $_.Name; pid = $_.Id; started = $_.StartTime.ToString('o') }
    })
    note                = 'SENSOR-SUPERVISE-001 + SENSOR-BIND-001: the runtime launches and identifies its own sensor; auto-selection refuses loopback.'
}
$record | ConvertTo-Json -Depth 5 | Set-Content -Path (Join-Path $ev 'swap_record.json') -Encoding utf8
Write-Output "[swap] evidence: $ev"
if (-not $ok) { exit 5 }
