#Requires -RunAsAdministrator
<#
  ************************************************************************
  WITHDRAWN — DO NOT RUN — STOP-THE-LINE (2026-11-29)
  Reason: build/runtime mismatch. `zig build` at c01e809 produces daemon
  F0E8E4E44C9776F0FC6FF20BF88122C3A08C072F60886A238D7E9AB9BEBD561F, but the
  installed daemon is 6F548AF7641C1C476FB591D165ED734027ED18D93F980AFEA755C20A716BBB98
  and lacks the AEGIS-003 health fields. This draft's pinned hashes describe
  the stale installed binary, not current source. See
  analysis/current-head/BUILD-RUNTIME-MISMATCH-STOP-C01E809-20261129.md
  ************************************************************************

  OWNER-RUN ONLY — draft supplied by the agent, executed and armed only by the owner.
  The agent did NOT write this file to the host and did NOT arm any task.
  Build source: c01e8091995e3afb9e93e48ea3bd1d7cb6ae5cce
  No runtime swap. No AEGIS_LOSS_BUDGET. No --loss-budget / --shed-budget.

  OWNER: copy this file to D:\aegis-tmp\owner-soak-c01e809.ps1, then run:
    powershell -NoProfile -ExecutionPolicy Bypass -File D:\aegis-tmp\owner-soak-c01e809.ps1 -Mode start

  The SYSTEM scheduled task armed by -Mode start calls THIS SAME FILE with
  -Mode finalize -RunDir <run dir> at exactly T + 24 h. No placeholder paths.
#>
param(
  [Parameter(Mandatory=$true)]
  [ValidateSet('start','finalize')][string]$Mode,
  [string]$RunDir,
  [string]$PythonPath = ''
)
$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force -Path 'D:\aegis-tmp\tmp' | Out-Null
$env:TEMP = 'D:\aegis-tmp\tmp'; $env:TMP = 'D:\aegis-tmp\tmp'

$Repo        = 'C:\Users\User\.local\share\opencode\worktree\a6f58a\rule-coverage-20261119'
$Install     = 'C:\Program Files\AEGIS NIDS\runtime'
$Service     = 'AegisNids'
$BuildSource = 'c01e8091995e3afb9e93e48ea3bd1d7cb6ae5cce'
$Paths       = @('aegis_nids.exe','aegis-nose.exe','aegis_pep.dll')
$Pinned      = @{
  'aegis_nids.exe' = '6F548AF7641C1C476FB591D165ED734027ED18D93F980AFEA755C20A716BBB98'
  'aegis-nose.exe' = '8C05FE485D2548DF50C83F5BEA792F4228FEAE387306668A439912A39A7D24D4'
  'aegis_pep.dll'  = '6E05AAE1BAE000C8D2C1A841EFF9B65035E5131066FFB43800AD414659564926'
}
$ScriptPath  = $PSCommandPath

function Log($m) {
  $line = '[{0}] {1}' -f (Get-Date -Format 'yyyy-MM-ddTHH:mm:ssK'), $m
  Add-Content -LiteralPath $script:LogFile -Value $line
}
function HashOf($p) {
  if (Test-Path -LiteralPath $p) { (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash } else { 'MISSING' }
}
function ReadJson($p) { Get-Content -LiteralPath $p -Raw | ConvertFrom-Json }
function WriteJson($o, $p) { $o | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath $p -Encoding UTF8 }

if ($Mode -eq 'start') {
  $Stamp  = Get-Date -Format 'yyyyMMdd-HHmmss'
  $RunDir = "D:\aegis-tmp\owner-soak-c01e809-$Stamp"
  New-Item -ItemType Directory -Path $RunDir -Force | Out-Null
  $script:LogFile = Join-Path $RunDir 'transcript.txt'
  if ([string]::IsNullOrWhiteSpace($PythonPath)) { $PythonPath = (Get-Command python).Source }

  # A. fail-closed: candidate already installed -> NO swap at any point
  foreach ($p in $Paths) {
    $h = HashOf (Join-Path $Install $p)
    if ($h -ne $Pinned[$p]) { throw "installed $p hash mismatch: $h (expected $($Pinned[$p]))" }
  }
  Log "INSTALLED_RUNTIME_PINNED_$BuildSource swap=NONE"

  # B. fail-closed host state
  $svcEnv = ((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\AegisNids' -Name Environment -ErrorAction SilentlyContinue).Environment -join '|')
  if ($svcEnv -match 'AEGIS_LOSS_BUDGET') { throw "AEGIS_LOSS_BUDGET present: $svcEnv" }
  $iface = [Environment]::GetEnvironmentVariable('AEGIS_NOSE_IFACE','Machine')
  if ($iface -ne '\Device\NPF_Loopback') { throw "AEGIS_NOSE_IFACE=$iface (expected \Device\NPF_Loopback)" }
  foreach ($s in @('AegisNids','AegisAggregator','AegisWfp','AegisMinifilter')) {
    if ((Get-Service $s).Status -ne 'Running') { throw "$s is not Running" }
  }

  # C. snapshot + backup (copy only; installed files untouched)
  $base = [ordered]@{
    service_status=(Get-Service AegisNids).Status.ToString()
    service_startmode=(Get-Service AegisNids).StartType.ToString()
    minifilter_status=(Get-Service AegisMinifilter).Status.ToString()
    service_env=$svcEnv; machine_nose_iface=$iface; hashes=@{}
  }
  foreach ($p in $Paths) { $base.hashes[$p] = HashOf (Join-Path $Install $p) }
  WriteJson $base (Join-Path $RunDir 'baseline.json')
  New-Item -ItemType Directory -Force -Path (Join-Path $RunDir 'backup') | Out-Null
  foreach ($p in $Paths) { Copy-Item -LiteralPath (Join-Path $Install $p) -Destination (Join-Path $RunDir "backup\$p") -Force }

  # D. T without microseconds
  $T = (Get-Date).ToString('yyyy-MM-ddTHH:mm:ss')
  Log "SOAK_START=$T BUILD_SOURCE=$BuildSource"

  # E. initial gate - no budget flags
  & $PythonPath (Join-Path $Repo 'tools\host_soak_check.py') --start $T --hours 24 `
      --baseline auto --baseline-out (Join-Path $RunDir 'soak.baseline.json') `
      --json (Join-Path $RunDir 'soak-initial.json') 2>&1 | Add-Content -LiteralPath $script:LogFile
  Log "INITIAL_EXIT=$LASTEXITCODE"
  $init = ReadJson (Join-Path $RunDir 'soak-initial.json')
  if ($init.verdict -ne 'IN_PROGRESS' -or $init.problems.Count -ne 0 -or $init.daemon_health_state -ne 'RUNNING') {
    throw "preflight not clean: verdict=$($init.verdict) health=$($init.daemon_health_state) problems=$($init.problems -join '; ')"
  }
  foreach ($k in @('queue_dropped_total','nose_frames_rejected','nose_frames_dropped','nose_pipe_errors','minifilter_ring_dropped','minifilter_pipeline_dropped','shed_overload')) {
    $v = $init.counters_absolute.$k
    if ($null -eq $v -or [int]$v -ne 0) { throw "preflight counter $k = $v" }
  }
  Log 'PREFLIGHT_CLEAN verdict=IN_PROGRESS health=RUNNING all_loss_counters=0'

  # F. arm SYSTEM finalizer at EXACTLY T + 24h (same file, -Mode finalize)
  $c = [Globalization.CultureInfo]::InvariantCulture
  $target = [datetime]::ParseExact($T,'yyyy-MM-ddTHH:mm:ss',$c).AddHours(24)
  $taskName = "AegisNidsSoakFinalizeC01E809_$Stamp"
  $arg = '-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "{0}" -Mode finalize -RunDir "{1}" -PythonPath "{2}"' -f $ScriptPath,$RunDir,$PythonPath
  $action    = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $arg
  $trigger   = New-ScheduledTaskTrigger -Once -At $target
  $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
  Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Principal $principal -Force | Out-Null
  $info = Get-ScheduledTaskInfo -TaskName $taskName
  if ([Math]::Abs(($info.NextRunTime - $target).TotalSeconds) -gt 0) {
    Unregister-ScheduledTask -TaskName $taskName -Confirm:$false
    throw "NextRunTime $($info.NextRunTime) != target $($target.ToString('yyyy-MM-ddTHH:mm:ss')) - task DISARMED"
  }
  Log "FINALIZER_TASK=$taskName NEXT_RUN=$($info.NextRunTime.ToString('yyyy-MM-ddTHH:mm:ss'))"

  # G. manifest for the agent's read-only verification
  $start = [ordered]@{
    run_id=$Stamp; run_dir=$RunDir; build_source=$BuildSource
    swap='NONE (candidate already installed)'; soak_start=$T
    target_end=$target.ToString('yyyy-MM-ddTHH:mm:ss')
    finalizer_script=$ScriptPath; task_name=$taskName
    next_run_time=$info.NextRunTime.ToString('yyyy-MM-ddTHH:mm:ss')
    pinned_hashes=$base.hashes; initial_verdict=$init.verdict; status='SOAKING'
  }
  WriteJson $start (Join-Path $RunDir 'start.json')
  Log "OWNER_SOAK_START_DONE run_dir=$RunDir"
}
else {
  if ([string]::IsNullOrWhiteSpace($RunDir)) { throw '-RunDir is required for -Mode finalize' }
  $script:LogFile = Join-Path $RunDir 'finalize.log'
  if ([string]::IsNullOrWhiteSpace($PythonPath)) { $PythonPath = (Get-Command python).Source }

  $start = ReadJson (Join-Path $RunDir 'start.json')
  $T = [string]$start.soak_start
  $c = [Globalization.CultureInfo]::InvariantCulture
  $target = [datetime]::ParseExact($T,'yyyy-MM-ddTHH:mm:ss',$c).AddHours(24)
  Log "WAIT_START T=$T target=$($target.ToString('yyyy-MM-ddTHH:mm:ss'))"
  while ((Get-Date) -lt $target) {
    $rem = [int][Math]::Max(1,[Math]::Min(300,($target - (Get-Date)).TotalSeconds))
    Add-Content -LiteralPath $script:LogFile -Value ('[{0}] HEARTBEAT remaining_seconds={1}' -f (Get-Date -Format 'yyyy-MM-ddTHH:mm:ssK'),$rem)
    Start-Sleep -Seconds $rem
  }

  Log 'WINDOW_ELAPSED running_final_check'
  $resultPath = Join-Path $RunDir 'result.json'
  & $PythonPath (Join-Path $Repo 'tools\host_soak_check.py') --start $T --hours 24 `
      --baseline (Join-Path $RunDir 'soak.baseline.json') --json $resultPath 2>&1 |
      Add-Content -LiteralPath $script:LogFile
  $exit = $LASTEXITCODE
  Log "FINAL_CHECK_EXIT=$exit"
  $report = ReadJson $resultPath
  Log "CHECK verdict=$($report.verdict) elapsed=$($report.elapsed_hours) problems=$($report.problems -join '; ')"

  try {
    $base = ReadJson (Join-Path $RunDir 'baseline.json')
    Stop-Service $Service -Force -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 3
    foreach ($p in $Paths) {
      Copy-Item -LiteralPath (Join-Path $RunDir "backup\$p") -Destination (Join-Path $Install $p) -Force
    }
    if ([string]::IsNullOrEmpty([string]$base.service_env)) {
      Remove-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$Service" -Name Environment -ErrorAction SilentlyContinue
    } else {
      Set-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$Service" -Name Environment `
        -Value ([string[]]([string]$base.service_env -split '\|'))
    }
    if ([string]::IsNullOrEmpty([string]$base.machine_nose_iface)) {
      [Environment]::SetEnvironmentVariable('AEGIS_NOSE_IFACE',$null,'Machine')
    } else {
      [Environment]::SetEnvironmentVariable('AEGIS_NOSE_IFACE',[string]$base.machine_nose_iface,'Machine')
    }
    Start-Service $Service -ErrorAction Stop
    Start-Sleep -Seconds 5

    $after = @{}; foreach ($p in $Paths) { $after[$p] = HashOf (Join-Path $Install $p) }
    $ok = $true
    foreach ($p in $Paths) { if ($after[$p] -ne $base.hashes.$p) { $ok = $false } }
    $nowEnv   = ((Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$Service" -Name Environment -ErrorAction SilentlyContinue).Environment -join '|')
    $nowIface = [Environment]::GetEnvironmentVariable('AEGIS_NOSE_IFACE','Machine')
    if ($nowEnv   -ne [string]$base.service_env)        { $ok = $false }
    if ($nowIface -ne [string]$base.machine_nose_iface) { $ok = $false }

    $report | Add-Member -NotePropertyName restore -NotePropertyValue ([ordered]@{
      verified=$ok; hashes=$after; check_exit=$exit
      service_status=(Get-Service $Service).Status.ToString()
      service_env=$nowEnv; machine_nose_iface=$nowIface
    }) -Force
    Log "RESTORE_VERIFIED=$ok"
  } catch {
    $report | Add-Member -NotePropertyName restore -NotePropertyValue ([ordered]@{
      verified=$false; error=$_.Exception.Message
    }) -Force
    Log "RESTORE_ERROR=$($_.Exception.Message)"
  }

  WriteJson $report $resultPath
  Log "RESULT_WRITTEN verdict=$($report.verdict) restore=$($report.restore.verified) OWNER_SOAK_FINALIZE_DONE"
}
