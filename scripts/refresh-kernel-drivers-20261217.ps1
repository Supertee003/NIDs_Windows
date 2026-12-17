# refresh-kernel-drivers-20261217.ps1 v2 - stage the signed drivers and
# schedule a boot-time swap via PendingFileRenameOperations (a LOADED kernel
# driver image cannot be renamed or overwritten in place; MoveFileEx deferred
# renames execute at boot BEFORE services load).
$ErrorActionPreference = 'Stop'
$src  = 'D:\NIDs_Windows\release\aegis-nids-windows-6.0.0-20261216_02f1f19c\drivers'
$dst  = 'C:\Windows\System32\drivers'
$keep = 'D:\NIDs_Windows\admin-evidence\e5-soak-20261217-fresh\stale-drivers-preserved'
$evidence = 'D:\NIDs_Windows\admin-evidence\e5-soak-20261217-fresh\driver-refresh-evidence.json'
$stage = 'C:\AEGIS-driver-stage'

$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'This script must run elevated (Administrator).'
}
function Step($m) { Write-Output ("[{0}] {1}" -f (Get-Date -Format 'HH:mm:ss'), $m) }
function Sha($p) { (Get-FileHash $p -Algorithm SHA256).Hash }

# 1. verify the signed sources byte-for-byte against the owner-signed SHA256SUMS
$expect = @{ 'aegis_wfp.sys'        = '38EE33DE6650EC825BB88B7D987ADED24BC18056A8AD4E5DD31027265FF1CF84'
             'aegis_minifilter.sys' = 'C1CFA83D0B0B5A42C816A5146A31FB08184749DBCEC60A464B20494DF4AA7B73' }
foreach ($k in $expect.Keys) {
    $got = Sha (Join-Path $src $k)
    if ($got -ne $expect[$k]) { throw ("signed source mismatch for ${k}: " + $got) }
}
Step 'signed driver sources verified against the owner-signed SHA256SUMS'

# 2. preserve the stale bytes (read-only copy of a mapped file is allowed)
New-Item -ItemType Directory -Force -Path $keep, $stage | Out-Null
$log = @()
foreach ($k in $expect.Keys) {
    Copy-Item (Join-Path $dst $k) (Join-Path $keep $k) -Force
    $log += [ordered]@{ file = $k; stale_sha256 = (Sha (Join-Path $dst $k)) }
    Step ("preserved stale {0}: {1}" -f $k, (Sha (Join-Path $dst $k)).Substring(0,12))
}

# 3. stage the signed drivers + schedule the boot-time swap
#    MoveFileEx deferred pair: (source = staged signed image, target = '!' + live
#    path) — the '!' on the TARGET forces delete-then-rename at boot, BEFORE
#    any service loads the image. One pair per file.
New-Item -ItemType Directory -Force -Path $stage | Out-Null
$ops = New-Object System.Collections.Generic.List[string]
foreach ($k in $expect.Keys) {
    Copy-Item (Join-Path $src $k) (Join-Path $stage $k) -Force
    if ((Sha (Join-Path $stage $k)) -ne $expect[$k]) { throw ("staged copy mismatch for ${k}") }
    $ops.Add('\??\C:\AEGIS-driver-stage\' + $k)                 # source
    $ops.Add('!\??\C:\Windows\System32\drivers\' + $k)         # target ('!' = replace)
}
$sm = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager'
$existing = (Get-ItemProperty -Path $sm -Name PendingFileRenameOperations -ErrorAction SilentlyContinue).PendingFileRenameOperations
if ($existing) { foreach ($v in $existing) { $ops.Add([string]$v) } }
Set-ItemProperty -Path $sm -Name PendingFileRenameOperations -Value $ops.ToArray() -Type MultiString
Step 'PendingFileRenameOperations scheduled (stale image deleted + signed image staged at boot)'

@{
    timestamp = (Get-Date).ToString('o')
    preserved = $log
    staged    = ($expect.Keys | ForEach-Object { @{ file = $_; sha256 = (Sha (Join-Path $stage $_)) } })
    mechanism = 'PendingFileRenameOperations (boot-time swap before driver load)'
    reboot    = 'requested in 60s'
} | ConvertTo-Json -Depth 4 | Out-File -FilePath $evidence -Encoding utf8
Step 'evidence written'

# 4. reboot (owner-authorized); AegisBootSequence reloads the stack with the new images
Step 'rebooting in 60 seconds (save your work)'
& shutdown.exe /r /t 60 /c "AEGIS Phase9: load the owner-signed kernel drivers"
