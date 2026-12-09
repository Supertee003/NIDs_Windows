# close_soak_gate.ps1 — close the last open gate after the 24 h soak window.
#
# Runs the recorded post-soak sequence from AGENTS.md, fail-closed at every step:
#
#   1. preflight      worktree must be clean (no unrelated changes get committed)
#   2. soak check     host_soak_check.py against the saved baseline
#                     exit 0 = clean, 2 = still in progress, 3 = failed
#   3. final audit    final_audit.py with the owner-approved anchor; board must
#                     be SHIPPABLE with no open gates
#   4. commit chain   verdict -> rebuild truth -> refresh digests -> verify
#   5. push           only with -Push
#
# It runs no build and no test suite. Read-only against the host until step 3.
#
# Usage (from anywhere):
#   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\close_soak_gate.ps1
#   powershell ... -File scripts\close_soak_gate.ps1 -Push
#
# Aborting before step 3 leaves the repository untouched.

[CmdletBinding()]
param(
    [string]$Start = "2026-12-03T20:17:17",
    [int]$Hours = 24,
    [int]$LossBudget = 3500,
    [int]$ShedBudget = 20000,
    [string]$Baseline = "analysis/current-head/soak-baseline-20261203.json",
    [string]$EvidenceDir = "admin-evidence/e5-soak-20261204",
    [string]$TrustedKey = "txigrGWzVRf/zJ3OGdrctW2eBqqy18LOJv6dY5keJ6o=",
    [string]$Branch = "codex/o2-etw-context",
    [switch]$Push
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$repo = Split-Path -Parent $PSScriptRoot
Set-Location $repo

$AuditJson = "docs/gates/T20_100pct_audit.json"

function Step([string]$Text) {
    Write-Host ""
    Write-Host "=== $Text ===" -ForegroundColor Cyan
}

function Fail([string]$Text) {
    Write-Host ""
    Write-Host "ABORT: $Text" -ForegroundColor Red
    exit 1
}

function Assert-Exit([string]$What) {
    if ($LASTEXITCODE -ne 0) { Fail "$What exited $LASTEXITCODE" }
}

function Commit-IfDirty([string]$Message) {
    git add -A
    Assert-Exit "git add"
    $staged = @(git diff --cached --name-only)
    if ($staged.Count -eq 0) {
        Write-Host "nothing to commit: $Message"
        return
    }
    Write-Host "staged:"
    $staged | ForEach-Object { Write-Host "  $_" }
    git commit -m $Message
    Assert-Exit "git commit"
    Write-Host "committed: $Message"
}

# ── 0. interpreter + due time ─────────────────────────────────────
Step "0. preflight"

# Prefer `python`; fall back to the Windows launcher `py -3`.
$PyExe = "python"
$PyArgs = @()
if (-not (Get-Command python -ErrorAction SilentlyContinue)) {
    if (Get-Command py -ErrorAction SilentlyContinue) {
        $PyExe = "py"
        $PyArgs = @("-3")
    } else {
        Fail "no Python interpreter on PATH (tried python, py -3)"
    }
}
Write-Host ("python       : {0} {1}" -f $PyExe, ($PyArgs -join " "))

$startAt = [datetime]::ParseExact($Start, "yyyy-MM-ddTHH:mm:ss", $null)
$dueAt = $startAt.AddHours($Hours)
$now = Get-Date
$remaining = $dueAt - $now
Write-Host ("window start : {0}" -f $startAt)
Write-Host ("window due   : {0}" -f $dueAt)
if ($remaining.TotalSeconds -gt 0) {
    Write-Host ("remaining    : {0:hh\:mm\:ss}" -f $remaining) -ForegroundColor Yellow
    Write-Host "The soak check below will refuse to close an incomplete window." -ForegroundColor Yellow
}

foreach ($f in @($Baseline, "tools/host_soak_check.py", "tools/final_audit.py")) {
    if (-not (Test-Path -LiteralPath $f)) { Fail "missing required file: $f" }
}

$dirty = @(git status --porcelain)
if ($dirty.Count -ne 0) {
    Write-Host "worktree is not clean:" -ForegroundColor Red
    $dirty | ForEach-Object { Write-Host "  $_" }
    Fail "commit or stash unrelated changes first so the closure commits are clean"
}
Write-Host "worktree clean at $(git rev-parse --short HEAD)"

$evidence = Join-Path $repo $EvidenceDir
if (-not (Test-Path -LiteralPath $evidence)) {
    New-Item -ItemType Directory -Path $evidence -Force | Out-Null
}
$SoakJson = Join-Path $evidence "soak-24h.json"

# ── 1. soak verdict ──────────────────────────────────────────────
Step "1. soak check ($Hours h)"

& $PyExe @PyArgs tools/host_soak_check.py `
    --start $Start `
    --baseline $Baseline `
    --hours $Hours `
    --loss-budget $LossBudget `
    --shed-budget $ShedBudget `
    --json $SoakJson
$soakExit = $LASTEXITCODE

switch ($soakExit) {
    0 { Write-Host "soak: PASS" -ForegroundColor Green }
    2 {
        Write-Host "soak: IN PROGRESS -- this is the expected result before $dueAt, not a failure." -ForegroundColor Yellow
        Write-Host "No file was changed. Run the script again after the window is due."
        exit 2
    }
    3 { Fail "soak FAILED -- see $SoakJson; do not close the gate" }
    default { Fail "soak check exited $soakExit -- inspect $SoakJson" }
}

# ── 2. final audit ───────────────────────────────────────────────
Step "2. final audit (6 gates)"

$env:AEGIS_RELEASE_TRUSTED_PUBLIC_KEY = $TrustedKey
& $PyExe @PyArgs tools/final_audit.py --release-check
Assert-Exit "final_audit.py"

if (-not (Test-Path -LiteralPath $AuditJson)) { Fail "missing $AuditJson" }
$board = Get-Content -LiteralPath $AuditJson -Raw | ConvertFrom-Json
$open = @($board.release.open)
$openGates = @($board.release.gates | Where-Object { -not $_.ok })
Write-Host ("shippable : {0}" -f $board.release.shippable)
Write-Host ("open      : {0}" -f ($(if ($open.Count) { $open -join ", " } else { "none" })))
foreach ($g in $board.release.gates) {
    Write-Host ("  {0,-20} {1}" -f $g.id, $(if ($g.ok) { "PASS" } else { "OPEN" }))
}

if (-not $board.release.shippable -or $open.Count -ne 0 -or $openGates.Count -ne 0) {
    Write-Host ""
    Write-Host "Board is not 6/6 -- audit output left in place, nothing committed." -ForegroundColor Red
    Fail "do not commit or push a non-SHIPPABLE board"
}

# ── 3. commit chain ──────────────────────────────────────────────
Step "3. commit chain"

Commit-IfDirty "Close the 24 h soak gate with the recorded window"

& $PyExe @PyArgs tools/rebuild_truth.py
Assert-Exit "rebuild_truth.py"
Commit-IfDirty "Rebuild truth maps after the soak verdict"

& $PyExe @PyArgs tools/release_engineering.py --refresh-digests
Assert-Exit "release_engineering.py --refresh-digests"
Commit-IfDirty "Refresh digests after the soak verdict"

& $PyExe @PyArgs tools/release_engineering.py --verify
Assert-Exit "release_engineering.py --verify"

& $PyExe @PyArgs tools/truth.py verify
Assert-Exit "truth.py verify"

Write-Host ""
Write-Host "commit chain:" -ForegroundColor Cyan
git log --oneline -4

# ── 4. push (opt-in) ─────────────────────────────────────────────
Step "4. push"

if ($Push) {
    git push origin $Branch
    Assert-Exit "git push"
    Write-Host "pushed to origin/$Branch" -ForegroundColor Green
} else {
    Write-Host "not pushed. verify the commits, then run:"
    Write-Host "  git push origin $Branch"
}

Write-Host ""
Write-Host "Soak closure complete. Evidence: $SoakJson" -ForegroundColor Green
