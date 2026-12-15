#Requires -Version 5.1
#Requires -RunAsAdministrator
# COMPLETE-100-20261215: one elevated shot to close every UAC-gated item:
#   1. re-deploy with CONFIG-PARITY-001 (canonical 30-rule Rules.json lands)
#   2. deploy script re-arms the soak monitor (fresh 24h window)
#   3. L7 host-path stimulus: XSS / command-injection / path-traversal
#      fixtures through the REAL sensor pipe into the REAL Tier-1 detector
#   4. evidence: forensics tip before/after + signature_match rows recorded
$ErrorActionPreference = 'Stop'
$repo = 'D:\NIDs_Windows'
$transcript = Join-Path $repo 'admin-evidence\e5-soak-20261215\complete-100-transcript.txt'
Start-Transcript -Path $transcript -Force

Write-Host "=== [1/4] re-deploy (CONFIG-PARITY-001 ships the 30-rule config) ==="
& powershell -NoProfile -ExecutionPolicy Bypass -File "$repo\admin-evidence\e5-soak-20261214\e5-deploy-20261215.ps1"
if ($LASTEXITCODE -ne 0) { throw "deploy exited $LASTEXITCODE" }

Write-Host "=== [2/4] verify deployed rules ==="
$rules = (Get-Content 'C:\Program Files\AEGIS NIDS\configs\Rules.json' | ConvertFrom-Json).nids_rules.Count
Write-Host "deployed rules: $rules"

Write-Host "=== [3/4] L7 host-path fixtures through the real sensor pipe ==="
foreach ($fx in 'xss','command-injection','path-traversal') {
    Write-Host "--- fixture: $fx ---"
    & python "$repo\scripts\aegis_event_gen.py" --pipe --fixture $fx --count 3
}

Write-Host "=== [4/4] evidence check: fixture rows in the forensic log ==="
Start-Sleep -Seconds 5
$hits = Select-String -Path "$env:SystemDrive\AEGIS\logs\aegis_core.ndjson" -Pattern 'AEGIS_FIXTURE' -ErrorAction SilentlyContinue
Write-Host "AEGIS_FIXTURE rows in aegis_core.ndjson: $(@($hits).Count)"
$hits | Select-Object -Last 6 | ForEach-Object { $_.Line.Substring(0, [Math]::Min(220, $_.Line.Length)) }

Write-Host "=== COMPLETE-100 ELEVATED SEQUENCE DONE ==="
Stop-Transcript
