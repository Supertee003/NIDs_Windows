#Requires -RunAsAdministrator
<#
  OWNER-RUN 24 h soak for build source c01e8091995e3afb9e93e48ea3bd1d7cb6ae5cce.

  The agent did NOT write this file to the host, did NOT install anything,
  did NOT touch a service or task, and did NOT run this script. Running
  -Mode start is an OWNER action that authorizes the host steps below.

  Resolves the STOP-THE-LINE in
  analysis/current-head/BUILD-RUNTIME-MISMATCH-STOP-C01E809-20261129.md:
  only the daemon is stale (installed 6F548AF7... lacks AEGIS-003 health
  fields). nose 8C05FE48... and PEP 6E05AAE1... are already the validated
  current-source artifacts and are VERIFIED BUT NOT REPLACED.

  -Mode start   : verify provenance -> backup -> install current daemon ->
                  recycle AegisNids -> fail-closed clean preflight -> arm
                  SYSTEM finalizer at EXACTLY T + 24 h (same file).
  -Mode finalize: run by that SYSTEM task at T + 24 h -> real final check ->
                  verify installed hashes unchanged -> result.json.

  No runtime swap inside the window. No AEGIS_LOSS_BUDGET.
  No --loss-budget / --shed-budget. No gate/threshold/verdict change.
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
$BuildSource = 'c01e8091995e3afb9e93e48ea3bd1d7cb6ae5cce'
$Daemon      = 'aegis_nids.exe'
$OtherFiles  = @('aegis-nose.exe','aegis_pep.dll')

# Fresh daemon rebuilt from current source on 2026-11-29; carries AEGIS-003 fields.
$PinDaemon = 'F0E8E4E44C9776F0FC6FF20BF88122C3A08C072F60886A238D7E9AB9BEBD561F'
# Already-installed, already-validated nose/PEP. VERIFY ONLY — do not replace.
$ExpectedOther = @{
  'aegis-nose.exe' = '8C05FE485D2548DF50C83F5BEA792F4228FEAE387306668A439912A39A7D24D4'
  'aegis_pep.dll'  = '6E05AAE1BAE000C8D2C1A841EFF9B65035E5131066FFB43800AD414659564926'
}
$ToolsDir    = Join-Path $Repo 'tools'
$RepoDaemon  = Join-Path $Repo 'zig-out\bin\aegis_nids.exe'
$CheckScript = Join-Path $ToolsDir 'host_soak_check.py'
$ScriptPath  = $PSCommandPath

function Log { param($m) $line = '[{0}] {1}' -f (Get-Date -Format 'yyyy-MM-ddTHH:mm:ssK'), $m; Add-Content -LiteralPath $script:LogFile -Value $line }
function HashOf { param($p) if (Test-Path -LiteralPath $p) { (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash } else { 'MISSING' } }
function ReadJson { param($p) Get-Content -LiteralPath $p -Raw | ConvertFrom-Json }
function WriteJson { param($o,$p) $o | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath $p -Encoding UTF8 }
function ProbeHealth {
  param($py,$helper,$tools)
  # Native stderr under ErrorActionPreference=Stop becomes a terminating
  # NativeCommandError. Capture it as text and judge by exit code instead.
  $prev = $ErrorActionPreference
  $ErrorActionPreference = 'Continue'
  try {
    $raw = & $py $helper $tools 2>&1 | Out-String
    $code = $LASTEXITCODE
  } finally { $ErrorActionPreference = $prev }
  if ($code -ne 0) { throw "health probe failed (exit $code): $raw" }
  return ($raw | ConvertFrom-Json)
}

if ($Mode -eq 'start') {
  $Stamp  = Get-Date -Format 'yyyyMMdd-HHmmss'
  $RunDir = "D:\aegis-tmp\owner-soak-current-c01e809-$Stamp"
  New-Item -ItemType Directory -Path $RunDir -Force | Out-Null
  $script:LogFile = Join-Path $RunDir 'transcript.txt'
  if ([string]::IsNullOrWhiteSpace($PythonPath)) { $PythonPath = (Get-Command python).Source }

  # Read-only health probe helper (prints JSON only, so ConvertFrom-Json is safe).
  $probePy = Join-Path $RunDir 'probe_health.py'
  @'
import json, sys
sys.path.insert(0, sys.argv[1])
from aegisctl.client import AegisClient
print(json.dumps(AegisClient().send("health").get("data", {})))
'@ | Set-Content -LiteralPath $probePy -Encoding ASCII

  # A. provenance — fresh daemon from source; nose/PEP untouched.
  $srcHash = HashOf $RepoDaemon
  if ($srcHash -ne $PinDaemon) { throw "repo daemon hash $srcHash != $PinDaemon; rebuild from source first" }
  foreach ($f in $OtherFiles) {
    $h = HashOf (Join-Path $Install $f)
    if ($h -ne $ExpectedOther[$f]) {
      throw "installed $f hash $h != expected $($ExpectedOther[$f]); STOP and investigate (do not replace nose/PEP)"
    }
  }
  Log "SOURCE_DAEMON_PINNED_$BuildSource hash=$PinDaemon"
  Log 'INSTALLED_NOSE_PEP_VERIFIED_UNCHANGED'

  # B. fail-closed host environment (no budget relaxation anywhere).
  $svcEnv = ((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\AegisNids' -Name Environment -ErrorAction SilentlyContinue).Environment -join '|')
  if ($svcEnv -match 'AEGIS_LOSS_BUDGET') { throw "AEGIS_LOSS_BUDGET present: $svcEnv" }
  $iface = [Environment]::GetEnvironmentVariable('AEGIS_NOSE_IFACE','Machine')
  if ($iface -ne '\Device\NPF_Loopback') { throw "AEGIS_NOSE_IFACE=$iface (expected \Device\NPF_Loopback)" }
  foreach ($s in @('AegisNids','AegisAggregator','AegisWfp','AegisMinifilter')) {
    if ((Get-Service $s).Status -ne 'Running') { throw "$s is not Running" }
  }

  # C. audit snapshot + backup of what was installed before this owner action.
  $base = [ordered]@{
    service_status=(Get-Service AegisNids).Status.ToString()
    service_startmode=(Get-Service AegisNids).StartType.ToString()
    minifilter_status=(Get-Service AegisMinifilter).Status.ToString()
    service_env=$svcEnv; machine_nose_iface=$iface; hashes=@{}
  }
  foreach ($f in @($Daemon) + $OtherFiles) { $base.hashes[$f] = HashOf (Join-Path $Install $f) }
  WriteJson $base (Join-Path $RunDir 'baseline.json')
  New-Item -ItemType Directory -Force -Path (Join-Path $RunDir 'backup') | Out-Null
  foreach ($f in @($Daemon) + $OtherFiles) {
    Copy-Item -LiteralPath (Join-Path $Install $f) -Destination (Join-Path $RunDir "backup\$f") -Force
  }
  Log 'PRE_INSTALL_BACKUP_WRITTEN'

  # D. Stop BOTH the daemon and the minifilter before the window.
  #    * Windows locks a running .exe, so overwriting aegis_nids.exe while
  #      AegisNids is Running fails (observed 09:18 2026-11-29).
  #    * minifilter_ring_dropped is a KERNEL-side cumulative counter polled
  #      from the driver via GET_STATS (src/capture/minifilter_reader.zig:278).
  #      Restarting only the daemon cannot reset it; only a driver reload can.
  #      Observed 09:21: daemon recycled but ring stayed at 100723 -> DEGRADED.
  try {
    Stop-Service AegisNids -Force -ErrorAction Stop
    Start-Sleep -Seconds 1
    Stop-Service AegisMinifilter -Force -ErrorAction Stop
    Start-Sleep -Seconds 2
    Log 'DAEMON_AND_MINIFILTER_STOPPED_FOR_INSTALL'
  } catch {
    $why = $_.Exception.Message
    Start-Service AegisMinifilter -ErrorAction SilentlyContinue
    Start-Service AegisNids -ErrorAction SilentlyContinue
    throw "could not stop AegisNids/AegisMinifilter: $why; services restart attempted; no install, no task"
  }

  # E. install ONLY the daemon if it is not already the pinned build.
  #    nose/PEP are never replaced. On failure restore the backup and restart.
  $installedHash = HashOf (Join-Path $Install $Daemon)
  if ($installedHash -ne $PinDaemon) {
    try {
      Copy-Item -LiteralPath $RepoDaemon -Destination (Join-Path $Install $Daemon) -Force -ErrorAction Stop
      $installedHash = HashOf (Join-Path $Install $Daemon)
      if ($installedHash -ne $PinDaemon) { throw "post-install hash $installedHash != $PinDaemon" }
      Log "INSTALLED_CURRENT_SOURCE_DAEMON hash=$installedHash"
    } catch {
      $why = $_.Exception.Message
      Copy-Item -LiteralPath (Join-Path $RunDir "backup\$Daemon") -Destination (Join-Path $Install $Daemon) -Force -ErrorAction SilentlyContinue
      Start-Service AegisMinifilter -ErrorAction SilentlyContinue
      Start-Service AegisNids -ErrorAction SilentlyContinue
      throw "daemon install failed: $why. Original binary restored from $RunDir\backup; services restart attempted; no task armed"
    }
  } else {
    Log "DAEMON_ALREADY_CURRENT_SOURCE hash=$installedHash (recycle only)"
  }

  # F. reload the minifilter first (fresh kernel counters), then start the
  #    daemon. No runtime swap happens after this point, before T.
  try {
    Start-Service AegisMinifilter -ErrorAction Stop
    Start-Sleep -Seconds 2
    Start-Service AegisNids -ErrorAction Stop
    Log 'MINIFILTER_AND_DAEMON_RESTARTED'
  } catch {
    $why = $_.Exception.Message
    Start-Service AegisMinifilter -ErrorAction SilentlyContinue
    Start-Service AegisNids -ErrorAction SilentlyContinue
    throw "service restart after recycle failed: $why. Backup in $RunDir\backup; do NOT start soak"
  }
  Start-Sleep -Seconds 3
  foreach ($s in @('AegisNids','AegisAggregator','AegisWfp','AegisMinifilter')) {
    if ((Get-Service $s).Status -ne 'Running') { throw "after recycle $s is not Running; do NOT start soak" }
  }
  Log 'SERVICES_ALL_RUNNING_AFTER_RECYCLE'

  # G. wait for genuinely clean health (degraded=false, all loss counters 0).
  $clean = $false; $bad = @()
  for ($i = 0; $i -lt 30; $i++) {
    $h  = ProbeHealth $PythonPath $probePy $ToolsDir
    $di = $h.data_integrity
    $bad = @()
    if ($h.degraded -eq $true -or "$($h.state)".ToUpper() -eq 'DEGRADED') { $bad += 'DEGRADED' }
    foreach ($k in @('queue_dropped_total','nose_frames_rejected','nose_frames_dropped','nose_pipe_errors','minifilter_ring_dropped','minifilter_pipeline_dropped')) {
      if ($null -ne $di.$k -and [int]$di.$k -ne 0) { $bad += "$k=$($di.$k)" }
    }
    if ($bad.Count -eq 0) { $clean = $true; break }
    Start-Sleep -Seconds 3
  }
  if (-not $clean) {
    Log "HEALTH_NOT_CLEAN $($bad -join '; ')"
    throw "preflight health not clean after recycle: $($bad -join '; '); no task armed"
  }
  Log 'HEALTH_CLEAN_AFTER_RECYCLE degraded=false loss_counters=0'

  # H. T is set only AFTER clean health; initial gate with no budget flags.
  $T = (Get-Date).ToString('yyyy-MM-ddTHH:mm:ss')
  Log "SOAK_START=$T BUILD_SOURCE=$BuildSource"
  $prev = $ErrorActionPreference
  $ErrorActionPreference = 'Continue'
  try {
    & $PythonPath $CheckScript --start $T --hours 24 --baseline auto `
        --baseline-out (Join-Path $RunDir 'soak.baseline.json') `
        --json (Join-Path $RunDir 'soak-initial.json') 2>&1 | Add-Content -LiteralPath $script:LogFile
    $initialExit = $LASTEXITCODE
  } finally { $ErrorActionPreference = $prev }
  Log "INITIAL_EXIT=$initialExit"
  $init = ReadJson (Join-Path $RunDir 'soak-initial.json')
  if ($init.verdict -ne 'IN_PROGRESS' -or $init.problems.Count -ne 0 -or $init.daemon_health_state -ne 'RUNNING') {
    throw "preflight not clean: verdict=$($init.verdict) health=$($init.daemon_health_state) problems=$($init.problems -join '; ')"
  }
  foreach ($k in @('queue_dropped_total','nose_frames_rejected','nose_frames_dropped','nose_pipe_errors','minifilter_ring_dropped','minifilter_pipeline_dropped','shed_overload')) {
    $v = $init.counters_absolute.$k
    if ($null -eq $v -or [int]$v -ne 0) { throw "preflight counter $k = $v; no task armed" }
  }
  Log 'PREFLIGHT_CLEAN verdict=IN_PROGRESS health=RUNNING all_loss_counters=0'

  # I. arm SYSTEM finalizer at EXACTLY T + 24 h; same file, -Mode finalize.
  $c = [Globalization.CultureInfo]::InvariantCulture
  $target = [datetime]::ParseExact($T,'yyyy-MM-ddTHH:mm:ss',$c).AddHours(24)
  $taskName = "AegisNidsSoakFinalizeCurrentC01E809_$Stamp"
  $arg = '-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "{0}" -Mode finalize -RunDir "{1}" -PythonPath "{2}"' -f $ScriptPath,$RunDir,$PythonPath
  $action    = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $arg
  $trigger   = New-ScheduledTaskTrigger -Once -At $target
  $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
  Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Principal $principal -Force | Out-Null
  $info = Get-ScheduledTaskInfo -TaskName $taskName
  if ([Math]::Abs(($info.NextRunTime - $target).TotalSeconds) -gt 0) {
    Unregister-ScheduledTask -TaskName $taskName -Confirm:$false
    throw "NextRunTime $($info.NextRunTime) != target $($target.ToString('yyyy-MM-ddTHH:mm:ss')); task DISARMED"
  }
  Log "FINALIZER_TASK=$taskName NEXT_RUN=$($info.NextRunTime.ToString('yyyy-MM-ddTHH:mm:ss'))"

  $start = [ordered]@{
    run_id=$Stamp; run_dir=$RunDir; build_source=$BuildSource
    installed_daemon=$installedHash; nose_pex_verified_unchanged=$ExpectedOther
    swap='daemon installed BEFORE T; NONE inside window'
    soak_start=$T; target_end=$target.ToString('yyyy-MM-ddTHH:mm:ss')
    finalizer_script=$ScriptPath; task_name=$taskName
    next_run_time=$info.NextRunTime.ToString('yyyy-MM-ddTHH:mm:ss')
    python_path=$PythonPath; initial_verdict=$init.verdict
    pre_install_hashes=$base.hashes; status='SOAKING'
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
  $prev = $ErrorActionPreference
  $ErrorActionPreference = 'Continue'
  try {
    & $PythonPath $CheckScript --start $T --hours 24 `
        --baseline (Join-Path $RunDir 'soak.baseline.json') --json $resultPath 2>&1 |
        Add-Content -LiteralPath $script:LogFile
    $exit = $LASTEXITCODE
  } finally { $ErrorActionPreference = $prev }
  Log "FINAL_CHECK_EXIT=$exit"
  $report = ReadJson $resultPath
  Log "CHECK verdict=$($report.verdict) elapsed=$($report.elapsed_hours) problems=$($report.problems -join '; ')"

  # No restore and no swap inside the window. Verify the installed set is still
  # exactly what the owner installed at start; drift is recorded, not hidden.
  $now = @{}
  foreach ($f in @($Daemon) + $OtherFiles) { $now[$f] = HashOf (Join-Path $Install $f) }
  $drift = @()
  foreach ($f in @($Daemon) + $OtherFiles) {
    $want = if ($f -eq $Daemon) { [string]$start.installed_daemon } else { [string]$start.nose_pex_verified_unchanged.$f }
    if ($now[$f] -ne $want) { $drift += "$f=$($now[$f]) expected=$want" }
  }
  $report | Add-Member -NotePropertyName restore -NotePropertyValue ([ordered]@{
    verified=($drift.Count -eq 0)
    note='no runtime swap inside window; installed hashes compared to start.json'
    hashes=$now; drift=$drift; check_exit=$exit
    service_status=(Get-Service AegisNids).Status.ToString()
  }) -Force
  Log "POST_WINDOW_HASHES_VERIFIED=$($drift.Count -eq 0) drift=$($drift -join '; ')"

  WriteJson $report $resultPath
  Log "RESULT_WRITTEN verdict=$($report.verdict) restore=$($report.restore.verified) OWNER_SOAK_FINALIZE_DONE"
}
