# redeploy-20261209.ps1 — replace the minifilter image and install one
# coherent runtime bundle, then hand the host back in a clean, armed-ready
# state. Elevated only.
#
# Run:
#   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\redeploy-20261209.ps1 `
#       -Stage D:\aegis-tmp\stage-final-20261209-161303 -SourceCommit 0954086 -HeadSha <head>
#
# Order matters:
#   1. stop the service, the sensor and the minifilter (the service holds the
#      communication port, and a mapped .sys cannot be replaced),
#   2. test-sign the rebuilt aegis_minifilter.sys and copy it into
#      System32\drivers,
#   3. start the minifilter, then let deploy_runtime_bundle.ps1 install the
#      runtime, restart everything, and refuse if any loss counter is nonzero.
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Stage,
    [Parameter(Mandatory = $true)][string]$SourceCommit,
    [string]$HeadSha = '',
    [string]$InstallDir = 'C:\Program Files\AEGIS NIDS',
    [string]$Service = 'AegisNids'
)

$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$evidence = Join-Path $repo "admin-evidence\redeploy-$stamp"
New-Item -ItemType Directory -Force -Path $evidence | Out-Null
$report = Join-Path $evidence 'redeploy.json'
function Step($m) { Write-Output ("[{0}] {1}" -f (Get-Date -Format 'HH:mm:ss'), $m) }
function Sha($p) { (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash }

$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'This script must run elevated (Administrator).'
}

$sysSrc = Join-Path $repo 'build\x64\minifilter\aegis_minifilter.sys'
$sysDst = Join-Path $env:SystemRoot 'System32\drivers\aegis_minifilter.sys'
$oldSysHash = if (Test-Path -LiteralPath $sysDst) { Sha $sysDst } else { $null }

# ---- 1. stop the stack ----------------------------------------------------
Step "stopping $Service"
& sc.exe stop $Service | Out-Null
$deadline = (Get-Date).AddSeconds(90)
while ((Get-Process aegis_nids -ErrorAction SilentlyContinue) -and (Get-Date) -lt $deadline) {
    Start-Sleep -Milliseconds 500
}
if (Get-Process aegis_nids -ErrorAction SilentlyContinue) { throw 'aegis_nids did not exit in 90 s' }

foreach ($p in (Get-Process aegis-nose -ErrorAction SilentlyContinue)) {
    try { $p.Kill(); $p.WaitForExit(5000) | Out-Null } catch { Step "kill nose $($p.Id): $_" }
}

Step 'stopping AegisMinifilter'
& sc.exe stop AegisMinifilter | Out-Null
$deadline = (Get-Date).AddSeconds(60)
do {
    Start-Sleep -Milliseconds 500
    $t = (& sc.exe query AegisMinifilter 2>$null | Out-String)
} while (($t -notmatch 'STATE\s+:\s+\d+\s+STOPPED') -and (Get-Date) -lt $deadline)
if ($t -notmatch 'STATE\s+:\s+\d+\s+STOPPED') {
    Start-Service $Service
    throw 'AegisMinifilter did not stop; refusing to replace a mapped image'
}

# ---- 2. sign and replace the driver --------------------------------------
Step 'test-signing the rebuilt minifilter'
& powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $repo 'scripts\minifilter_sign.ps1')
if ($LASTEXITCODE -ne 0) { Start-Service $Service; throw "minifilter_sign.ps1 exited $LASTEXITCODE" }

Step "copying the driver to $sysDst"
Copy-Item -LiteralPath $sysSrc -Destination $sysDst -Force
$newSysHash = Sha $sysDst
if ($newSysHash -ne (Sha $sysSrc)) { Start-Service $Service; throw 'installed driver bytes differ from the built image' }

Step 'starting AegisMinifilter'
& sc.exe start AegisMinifilter | Out-Null
$deadline = (Get-Date).AddSeconds(60)
do {
    Start-Sleep -Milliseconds 500
    $t = (& sc.exe query AegisMinifilter 2>$null | Out-String)
} while (($t -notmatch 'STATE\s+:\s+\d+\s+RUNNING') -and (Get-Date) -lt $deadline)
if ($t -notmatch 'STATE\s+:\s+\d+\s+RUNNING') { throw 'AegisMinifilter did not return to RUNNING' }

# ---- 3. runtime bundle ----------------------------------------------------
Step 'installing the runtime bundle (deploy_runtime_bundle.ps1)'
& powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $repo 'scripts\deploy_runtime_bundle.ps1') `
    -Stage $Stage -SourceCommit $SourceCommit -HeadSha $HeadSha
if ($LASTEXITCODE -ne 0) { throw "deploy_runtime_bundle.ps1 exited $LASTEXITCODE" }

# ---- 4. evidence ----------------------------------------------------------
$installed = [ordered]@{}
foreach ($f in @('aegis_nids.exe', 'aegis_pep.dll', 'aegis-nose.exe', 'sec_monitor.dll',
                 'aegis_etw_helper.dll', 'aegis_fim_helper.dll', 'aegis_wfp_user.dll')) {
    $p = Join-Path (Join-Path $InstallDir 'runtime') $f
    if (Test-Path -LiteralPath $p) { $installed[$f] = (Sha $p) }
}
$doc = [ordered]@{
    source_commit      = $SourceCommit
    records_head       = $HeadSha
    stage              = $Stage
    driver             = [ordered]@{ previous = $oldSysHash; installed = $newSysHash; bytes = (Get-Item -LiteralPath $sysDst).Length }
    installed_runtime  = $installed
    services           = [ordered]@{
        AegisNids       = ((& sc.exe query AegisNids 2>$null | Out-String) -replace '\s+', ' ')
        AegisMinifilter = ((& sc.exe query AegisMinifilter 2>$null | Out-String) -replace '\s+', ' ')
    }
    finished_at        = (Get-Date).ToString('o')
}
$doc | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $report -Encoding UTF8
Step "evidence: $report"
Step 'REDEPLOY OK'
