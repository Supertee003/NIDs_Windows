param(
    [string]$InstallDir = 'C:\Program Files\AEGIS NIDS',
    [string]$SourceExe  = 'D:\NIDs_Windows\zig-out\bin\aegis_nids.exe',
    [string]$RepoRoot   = 'D:\NIDs_Windows'
)
$ErrorActionPreference = 'Stop'
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$ev = Join-Path $RepoRoot "admin-evidence\host-swap-$stamp"
New-Item -ItemType Directory -Force -Path $ev | Out-Null
$target = Join-Path $InstallDir 'runtime\aegis_nids.exe'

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

Write-Output "[swap] backing up $target"
Copy-Item $target (Join-Path $ev 'aegis_nids.exe.bak') -Force
Write-Output "[swap] installing $SourceExe"
Copy-Item $SourceExe $target -Force

$sourceHash = (Get-FileHash $SourceExe -Algorithm SHA256).Hash
$targetHash = (Get-FileHash $target -Algorithm SHA256).Hash
$installedNose = Join-Path $InstallDir 'runtime\aegis-nose.exe'
if (-not (Test-Path $installedNose)) {
    Write-Output "[swap] WARN: $installedNose is missing; the runtime cannot supervise a sensor"
}

Write-Output "[swap] service -> START"
Start-Service AegisNids
Start-Sleep -Seconds 8

$svc = Get-Service AegisNids
$procs = Get-Process -Name 'aegis_nids','aegis-nose' -ErrorAction SilentlyContinue |
    Select-Object Name, Id, StartTime
$procs | Format-Table -AutoSize | Out-String | Write-Output

$record = [ordered]@{
    kind               = 'runtime-swap'
    performed_at       = (Get-Date).ToString('o')
    source_exe         = $SourceExe
    source_sha256      = $sourceHash
    installed_target   = $target
    installed_sha256   = $targetHash
    backup_path        = (Join-Path $ev 'aegis_nids.exe.bak')
    retired_sensor_pids = $retired
    service_status     = $svc.Status.ToString()
    processes          = @($procs | ForEach-Object {
        [ordered]@{ name = $_.Name; pid = $_.Id; started = $_.StartTime.ToString('o') }
    })
    note               = 'SENSOR-SUPERVISE-001: the runtime now launches its own sensor child and reports its pid.'
}
$record | ConvertTo-Json -Depth 5 | Set-Content -Path (Join-Path $ev 'swap_record.json') -Encoding utf8
Write-Output "[swap] evidence: $ev"
