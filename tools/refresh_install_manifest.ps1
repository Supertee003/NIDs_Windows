# refresh_install_manifest.ps1 - rewrite <install>\manifest.json from the files
# that are actually on disk, then read every hash back and fail if they differ.
#
# Why this exists: tools\swap_runtime.ps1 replaced aegis_nids.exe and
# aegis-nose.exe without touching <install>\manifest.json, so on 2026-12-08 the
# installed exe was 5,384,192 bytes while the manifest still described the
# 2026-12-05 image (5,313,024). A release gate that reads the manifest then
# attests a bundle the host is not running. This script makes the manifest a
# description of the installed bytes, and records the build source commit the
# deploy was made from.
#
# Usage (elevated not required to read, but writing under Program Files is):
#   powershell -NoProfile -ExecutionPolicy Bypass -File tools\refresh_install_manifest.ps1 `
#       -SourceCommit a03cc3f -HeadSha b071c3f
[CmdletBinding()]
param(
    [string]$InstallDir = 'C:\Program Files\AEGIS NIDS',
    [string]$SourceCommit = '',
    [string]$HeadSha = '',
    [switch]$Quiet
)

$ErrorActionPreference = 'Stop'

function Sha([string]$Path) {
    (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
}

$manifestPath = Join-Path $InstallDir 'manifest.json'
if (-not (Test-Path -LiteralPath $manifestPath)) {
    throw "manifest not found: $manifestPath"
}
$old = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json

# Cover every installed runtime executable/DLL, every config, and every driver.
# The old manifest listed 10 artifacts and silently omitted sec_monitor.dll,
# aegis_bridge.exe, aegis_adapter.dll, aegis-nose.exe and the policy trust
# files, so those bytes were never vouched for.
$rel = New-Object System.Collections.Generic.List[string]
Get-ChildItem -LiteralPath (Join-Path $InstallDir 'runtime') -File |
    Where-Object { $_.Extension -in '.exe', '.dll' } |
    ForEach-Object { $rel.Add('runtime/' + $_.Name) }
Get-ChildItem -LiteralPath (Join-Path $InstallDir 'configs') -File -ErrorAction SilentlyContinue |
    Where-Object { $_.Extension -eq '.json' } |
    ForEach-Object { $rel.Add('configs/' + $_.Name) }
Get-ChildItem -LiteralPath (Join-Path $InstallDir 'drivers') -File -Filter '*.sys' -ErrorAction SilentlyContinue |
    ForEach-Object { $rel.Add('drivers/' + $_.Name) }

$artifacts = @()
foreach ($r in ($rel | Sort-Object -Unique)) {
    $p = Join-Path $InstallDir ($r -replace '/', '\')
    if (-not (Test-Path -LiteralPath $p)) {
        throw "manifest target missing on disk: $r"
    }
    $artifacts += [ordered]@{
        path   = $r
        sha256 = Sha $p
        length = (Get-Item -LiteralPath $p).Length
    }
}

$created = (Get-Date).ToUniversalTime().ToString('o')
$out = [ordered]@{
    product              = $old.product
    version              = $old.version
    platform             = $old.platform
    created_utc          = $created
    canonical_rules      = $old.canonical_rules
    build_source_commit  = $SourceCommit
    head_sha             = $HeadSha
    artifacts            = $artifacts
}
$json = $out | ConvertTo-Json -Depth 8
[System.IO.File]::WriteAllText(
    $manifestPath,
    $json,
    (New-Object System.Text.UTF8Encoding($false))
)

# Read back and verify: a manifest that describes bytes the host does not have
# is worse than no manifest. Fail closed.
$check = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
if ($check.artifacts.Count -ne $artifacts.Count) {
    throw "manifest artifact count changed on read-back"
}
foreach ($a in $check.artifacts) {
    $p = Join-Path $InstallDir ($a.path -replace '/', '\')
    $now = Sha $p
    $len = (Get-Item -LiteralPath $p).Length
    if ($now -ne $a.sha256 -or $len -ne $a.length) {
        throw ("manifest does not describe the installed bytes: {0} (manifest {1}/{2}, disk {3}/{4})" -f `
            $a.path, $a.sha256, $a.length, $now, $len)
    }
}

if (-not $Quiet) {
    Write-Output ("[manifest] {0} artifacts, source_commit={1}, head_sha={2}" -f `
        $check.artifacts.Count, $check.build_source_commit, $check.head_sha)
    foreach ($a in $check.artifacts) {
        Write-Output ("[manifest]   {0} {1} {2}" -f $a.path, $a.length, $a.sha256)
    }
}
