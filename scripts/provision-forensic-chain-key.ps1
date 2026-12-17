# provision-forensic-chain-key.ps1 - provision the optional FORENSIC-HMAC-001
# chain key on the installed host (deep-audit finding F-01, 2026-12-17).
#
# Background: src/daemon.zig (FORENSIC-HMAC-001) installs an HMAC-SHA256
# evidence chain IF configs/forensic_chain.key exists (64 hex chars = 32-byte
# key). Without it the daemon warns and falls back to the legacy UNKEYED
# SHA-256 chain, which an attacker who rewrites records can fully recompute.
# The 2026-12-17 audit confirmed the key is MISSING on the installed host, so
# production currently runs the unkeyed chain.
#
# This script:
#   1. REFUSES to run while a soak window is in progress (restarting the
#      daemon mid-window would void the window) unless -ForcePostSoak is given.
#   2. Refuses to overwrite an existing valid key (idempotent).
#   3. Generates 32 bytes from the OS CSPRNG, writes lowercase hex + newline,
#      and restricts the ACL to SYSTEM and Administrators only.
#   4. Does NOT restart the service and does NOT print the key. Restart
#      AegisNids (owner window) and confirm the diag line
#      "forensic chain: KEYED (HMAC-SHA256)" in the daemon log.
#
# Elevated only. Run AFTER the running soak window has closed (or with
# -ForcePostSoak when the owner explicitly accepts voiding it).

[CmdletBinding()]
param(
    [string]$InstallRoot = 'C:\Program Files\AEGIS NIDS',
    [switch]$ForcePostSoak
)

$ErrorActionPreference = 'Stop'

$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'This script must run elevated (Administrator).'
}

function Step($m) { Write-Output ("[{0}] {1}" -f (Get-Date -Format 'HH:mm:ss'), $m) }

# --- 1. soak guard: never provision mid-window without explicit override ---
$windowDir = Join-Path $InstallRoot '..\..\NIDs_Windows\admin-evidence\e5-soak-20261217-postboot'
$finalJson = Join-Path $windowDir 'soak-24h-final.json'
$soakTask = Get-ScheduledTask -TaskName 'AegisSoakMonitor_20261217PB' -ErrorAction SilentlyContinue
if ($soakTask -and -not (Test-Path $finalJson) -and -not $ForcePostSoak) {
    throw ("Soak window e5-soak-20261217-postboot is still IN PROGRESS " +
           "(no soak-24h-final.json). Provisioning now would require a daemon " +
           "restart and void the window. Re-run with -ForcePostSoak only if " +
           "the owner explicitly accepts voiding it.")
}
Step 'soak guard passed (no active window, or -ForcePostSoak given by owner)'

# --- 2. target path + idempotence -------------------------------------------
$cfgDir = Join-Path $InstallRoot 'configs'
$keyPath = Join-Path $cfgDir 'forensic_chain.key'
New-Item -ItemType Directory -Force -Path $cfgDir | Out-Null

if (Test-Path $keyPath) {
    $existing = (Get-Content $keyPath -Raw).Trim()
    if ($existing -match '^[0-9a-fA-F]{64}$') {
        Step "key already provisioned (64 hex chars) at $keyPath - leaving untouched"
        exit 0
    }
    throw "existing file at $keyPath is not a valid 64-hex key; refusing to overwrite (inspect manually)"
}

# --- 3. generate + write + lock down -----------------------------------------
$bytes = New-Object byte[] 32
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
$hex = ([System.BitConverter]::ToString($bytes) -replace '-', '').ToLowerInvariant()
if ($hex.Length -ne 64) { throw "generated key length unexpected: $($hex.Length)" }

Set-Content -Path $keyPath -Value $hex -Encoding ASCII -NoNewline
icacls.exe $keyPath /inheritance:r /grant:r 'SYSTEM:F' 'Administrators:F' | Out-Null
if ($LASTEXITCODE -ne 0) { throw "icacls failed ($LASTEXITCODE); key file left with inherited ACLs - fix before restart" }

Step "key written (value not shown) to $keyPath with SYSTEM/Administrators-only ACL"
Step 'NEXT (owner window): Restart-Service AegisNids, then confirm diag line "forensic chain: KEYED (HMAC-SHA256)" and record evidence'
Step 'ROLLBACK if needed: stop service, remove the key file, start service (returns to legacy unkeyed chain with warn log)'
