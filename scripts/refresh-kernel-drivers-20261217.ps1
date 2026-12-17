# refresh-kernel-drivers-20261217.ps1 - bring the kernel components up to the
# signed 02f1f19c bundle, then reboot. Elevated only. Owner-authorized reboot.
#
# Finding (preflight-postboot.json 2026-12-17): AegisWfp/AegisMinifilter load
# STALE drivers from C:\Windows\System32\drivers (wfp DE6BC40B = pre-9c7ff59,
# minifilter 2db4e7e3) while the user-mode runtime is the current 02F1F19C.
# The signed tree (release/aegis-nids-windows-6.0.0-20261216_02f1f19c/drivers)
# carries wfp 38EE33DE / minifilter C1CFA83D — the bytes the owner signed.
#
# Sequence: verify signed-source hashes -> stop both driver services ->
# preserve the stale files into the evidence freeze dir -> copy the signed
# drivers into System32\drivers -> verify byte identity -> reboot in 60 s
# (AegisBootSequence reloads the stack; daemon comes back RUNNING).

$ErrorActionPreference = 'Stop'
$src  = 'D:\NIDs_Windows\release\aegis-nids-windows-6.0.0-20261216_02f1f19c\drivers'
$dst  = 'C:\Windows\System32\drivers'
$keep = 'D:\NIDs_Windows\admin-evidence\e5-soak-20261217-fresh\stale-drivers-preserved'
$evidence = 'D:\NIDs_Windows\admin-evidence\e5-soak-20261217-fresh\driver-refresh-evidence.json'

$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'This script must run elevated (Administrator).'
}
function Step($m) { Write-Output ("[{0}] {1}" -f (Get-Date -Format 'HH:mm:ss'), $m) }
function Sha($p) { (Get-FileHash $p -Algorithm SHA256).Hash }

# 1. verify the signed sources byte-for-byte against the owner-signed SHA256SUMS
$expect = @{ 'aegis_wfp.sys'      = '38EE33DE6650EC825BB88B7D987ADED24BC18056A8AD4E5DD31027265FF1CF84'
             'aegis_minifilter.sys' = 'C1CFA83D0B0B5A42C816A5146A31FB08184749DBCEC60A464B20494DF4AA7B73' }
foreach ($k in $expect.Keys) {
    $got = Sha (Join-Path $src $k)
    if ($got -ne $expect[$k]) { throw "signed source mismatch for ${k}: $got" }
}
Step 'signed driver sources verified against the owner-signed SHA256SUMS'

# 2. stop the driver services (user-mode daemon keeps running; it is
#    observation-only and reconnects to reloaded drivers after boot)
& sc.exe stop AegisWfp | Out-Null
& sc.exe stop AegisMinifilter | Out-Null
Start-Sleep -Seconds 4

# 3. preserve stale bytes + replace (rename works on NTFS even while the
#    driver image is mapped; copy-over of a mapped image would fail)
New-Item -ItemType Directory -Force -Path $keep | Out-Null
$log = @()
foreach ($k in $expect.Keys) {
    $target = Join-Path $dst $k
    $old = Sha $target
    Move-Item $target (Join-Path $keep $k) -Force
    Copy-Item (Join-Path $src $k) $target -Force
    $new = Sha $target
    $log += [ordered]@{ file = $k; old_sha256 = $old; new_sha256 = $new; preserved = $keep }
    Step ("replaced {0}: {1} -> {2}" -f $k, $old.Substring(0,12), $new.Substring(0,12))
}

# 4. verify replacement identity
foreach ($k in $expect.Keys) {
    if ((Sha (Join-Path $dst $k)) -ne $expect[$k]) { throw "replacement verification failed for $k" }
}
Step 'System32 drivers now byte-identical to the owner-signed tree'

@{ timestamp = (Get-Date).ToString('o'); operations = $log; reboot = 'requested in 60s' } |
    ConvertTo-Json -Depth 4 | Out-File -FilePath $evidence -Encoding utf8

# 5. reboot (owner-authorized); AegisBootSequence reloads the stack
Step 'rebooting in 60 seconds (save your work)'
& shutdown.exe /r /t 60 /c "AEGIS Phase9: load the owner-signed kernel drivers"
