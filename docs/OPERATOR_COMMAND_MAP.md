# AEGIS Operator Command Map (EVT-170)

Deep analysis showed the confusion is NAMING, not redundancy: almost
nothing is truly duplicated. This map says who uses what, and why the
look-alikes both exist. Anything not listed here is lab tooling, retired
with a pointer, or a support script -- ask before running it on prod.

## Roles

### Daily operator (double-click level)

| Command | When |
|---|---|
| `run_aegis.bat` | Open everything (service+nose+brain+4 displays) |
| `run_aegis.bat --status` | Check anytime, starts nothing |
| `aegisctl dashboard [--watch]` | Live terminal view |
| `aegisctl bridge` | Brain-channel honesty (RB-017 step 3) |
| `aegisctl brain` | Tier-2 counters + inbox tail (labeled, not verdicts) |
| `aegisctl components` | The five as concepts (Core/Brain/Nose/Mouth/Bridge) |
| `aegisctl console` | Menu over all of the below (Thai, role-gated) |
| web `http://127.0.0.1:5000` | Cards, feed, rules, components |
| `aegis_open.py displays --stop` | Close the windows (core keeps running) |

### Incident responder

| Command | When, and how it differs from its twin |
|---|---|
| `events count/tail/stats` | Raw evidence firehose (193K records live) |
| `alerts` | Filtered alert-level view only (quiet hosts: empty is normal) |
| `mark-fp <event_id> --runtime-id <32-hex> [--reason ...]` | Advisory local FP mark keyed by `(runtime_id,event_id)` (FP-FEEDBACK-001); writes `logs/fp_feedback.ndjson`, verified by re-read. Never suppresses detection or touches policy/rules/PEP |
| `fp count` / `fp list` | Read the advisory local FP marks; count is operator feedback, not a detection counter |
| `incidents list` | Threat-tracker counters + open-incident detail (highest score first) |
| `incidents top` | Top firing rules, ring-derived grouping |
| `xdr list/verify` | Advisory XDR evidence, read-only (never a host action) |
| `forensic show/search/verify/export` | Targeted: one record / one field / chain / export |
| `forensics list/verify` | Bulk: ring pages + chain (different granularity, keep both) |
| `enforce status` | PEP truth: mode, gate, receipts (detection-only here) |
| `block list` | Block candidates (mutations PEP-gated, refused on prod) |
| `diagnose` | Structured snapshot when something looks wrong |
| `authority` | Invariant check (HELD/VIOLATED; auditor + incident) |
| `help` | This map's source of truth for names (topics below) |
| RB-001/002/003 | Copy-paste procedures for the above |

### Maintainer (admin shell)

| Command | When |
|---|---|
| `aegis_open.py keep` + `keep --install-task` | Watchdog converge + task (GAP-016 backstop) |
| `aegis_open.py close [--with-service]` | Stop supervised (service stays unless asked) |
| `rules validate/reload/list` | Ruleset changes (validate first, always) |
| `policy verify/validate` | Trust posture (unsigned default is normal) |
| `policy enable` / `policy disable` | POLICY-MUTATE-001: privileged evidence-verdict label on/off; read-back postcondition; never gates detection, rules, or host effects |
| `policy reload` | POLICY-MUTATE-001: privileged re-read of `configs/policies.json` + atomic live-set swap; postcondition reports the new generation |
| `forensic verify` | Ring integrity (~5s, never during measurements) |
| `upgrade_rollback.py snapshot/report/rollback` | Recovery (RB-004) |
| `truth.py verify` + `release_engineering.py --verify` | Gates (seconds, read-only) |
| `sc.exe ...` | Service control -- always with `.exe` (bare `sc` is Set-Content) |

### Lab / developer (lab host only, never prod)

`simulate` (traffic), `canary` (tests), `graph` (triage HTML),
`federation` (standalone here), `quarantine` (add/remove/list),
`enforce simulate` (posture projection), full pytest, per-toolchain
rebuilds (`build_truth.json`), `scripts/run_*` kit/canary runners,
`kali_*.py`, generators (`generate_*`, `create_test_vectors.py`).

### Auditor

`truth.py verify`, `release --verify`, `fresh_deploy.py --plan`,
`check_summary.py`, `check_evidence.py`, EVIDENCE_INDEX.json,
`metrics` + `events stats` as numbers.

## Web operator console (`http://127.0.0.1:5000`) and its CLI twins

The console is a projection, never a second engine: every action it offers
runs the `aegisctl` command in the right column through the same entry point.
The row set lives in `tools/aegisctl/web_dashboard/capabilities.py` and is
served at `/api/capabilities`; `tests/tools/test_web_dashboard.py` fails if a
row names a subcommand that does not exist.

| Console surface | Role | Command it projects |
|---|---|---|
| Overview cards | read | `aegisctl status --json`, `aegisctl snapshot`, `aegisctl metrics --json` |
| Sensor bar (adapters + bind) | privileged | `aegisctl sensor list --json` / `aegisctl sensor bind <adapter>` |
| Detection feed | read | `aegisctl events tail --json`, `aegisctl incidents list --json` |
| Correlation (XDR) | read | `aegisctl xdr list --json` |
| Local alerts | read | `aegisctl alerts` |
| Kernel sensors + queue by source | read | `aegisctl queue --json`, `aegisctl forensics list` |
| Rules table + editor | read / privileged | `aegisctl rules list`, `rules validate`, `rules add\|update\|delete`, `rules reload` |
| Enforcement panel | read | `aegisctl enforce status`, `aegisctl policy list` |
| Operations map | read | `/api/capabilities` (one row per command below) |
| System panel | read | `aegisctl status --json`, `aegisctl components --json`, `aegisctl forensics verify --json` |

### Screen → API → runtime/data source

The Flask console (`python -m tools.aegisctl.web_dashboard.app`) is distinct
from both `aegisctl dashboard` (terminal projection) and the optional Rust/egui
application in `aegis_dashboard/`. The screen rows below map to the Flask
routes and their authoritative source. `CAPABILITIES` is the exact CLI action
registry shown on Operations; these screen APIs are projections and do not add
runtime authority.

| Screen | Browser API | Runtime / data source | Action class |
|---|---|---|---|
| Overview | `GET /api/snapshot` | `aegisctl snapshot`, `status`, `metrics`, event/incident views, and bounded local evidence projections | read |
| Sensor | `GET /api/sensor`, `POST /api/sensor/bind` | `aegisctl sensor list --json` / `sensor bind <adapter>` through the control client | read / privileged acquisition rebind |
| Detection | `GET /api/incidents`, `/api/snapshot` | runtime incident state plus bounded detection feed projection | read |
| Correlation | `GET /api/snapshot` | `aegisctl xdr list --json`; advisory XDR evidence only | read |
| Alerts | `GET /api/snapshot` | fixed local `D:\AEGIS\logs\alerts.ndjson` projection | read |
| Kernel | `GET /api/kernel`, `/api/snapshot` | `aegisctl forensics list`, `queue --json`; kernel telemetry is observe-only | read |
| Rules | `GET /api/snapshot`, `POST /api/rules/mutate`, `POST /api/rules/reload` | `aegisctl rules list/add/update/delete/reload`; validated catalog writes then live reload | read / privileged config mutation |
| Policy & Host-Effect Status | `GET /api/snapshot` | `aegisctl enforce status`, `policy list`; production host-effect activation is out of scope | read |
| Forensics | `GET /api/evidence`, `POST /api/policy/reload` | `aegisctl forensics verify`, `policy validate/verify/reload`; evidence and policy verdict views | read / privileged policy reload |
| Integrity | `GET /api/integrity` | `aegisctl readiness`, `authority`, and bridge-channel diagnostics | read |
| Operations | `GET /api/session`, `/api/capabilities` | impersonated-token role plus capability registry in `capabilities.py` | read |
| System | `GET /api/status`, `/api/components` | `aegisctl status --json`, `components --json`, worker and forensic health | read |
| Live updates | `GET /stream` | same snapshot projection as above; no client-invented events | read |

Additional routes include `GET /health`, `/health/check`, `/rules`, `/api/receipt`.
Rule mutation and policy reload are gated by the capability registry and
delegated to the CLI/control plane. Sensor binding is privileged but only
changes acquisition selection; it is not a host effect. The `/api/receipt`
view reports recorded evidence and must not be read as proof of a host effect.

Role model: the daemon decides from the impersonated client token
(`src/control/authorization.zig`), so an elevated console session is
`privileged` and anything else is `read`. The browser form gates on the same
fact (`/api/session` reports the console's own token) and, when it refuses,
prints the CLI command to run from an administrator shell instead.

Rule editing is a two-step path by design: `rules add|update|delete` validate
and atomically rewrite `configs/Rules.json`, then `rules reload` swaps the live
set in the daemon and reports the new generation. The console performs both and
shows the exit status of each, so a written-but-not-reloaded rule is visible
rather than assumed.

## Look-alike pairs (why both exist)

- `status` / `health` / `diagnose` / `readiness`: four depths of the
  same truth (process rows / single shot / structured doc / gate
  verdict). Start with `status`; escalate inward.
- `metrics` / `queue`: disjoint keys (totals vs depth/sources/stages).
  `queue` also carries the `wfp` telemetry-health block (EVT-211): provider
  state + reads + rows + last_bytes, so kernel-flow absence is a labeled
  state, not a silent zero.
- `snapshot` (daemon doc, now carries `components`) vs web snapshot
  (adds feed/incidents/threat/forensic-cache) vs `components` (identity).
- `version` (static 7 incl pep/shield/aggregator) vs `components`
  (live 5). Both, different questions.
- `dashboard` one-shot probes deep (same answer as `components`);
  `dashboard --watch` stays shallow for cheap polling (EVT-180).
- `block` (candidates) / `enforce` (PEP state) / `quarantine` (lab
  path) / `policy` (signed lifecycle) / `rules` (detection content).
- `aegisctl start/stop` ask the DAEMON over the pipe; the opener owns
  OS processes. Different layers, not duplicates. `restart` honestly
  refuses (needs an external manager): stop, then start.
- `iptest` is a bounded latency sample (cap 100), never a flood.

## Scripts (49 files): which hat

- Daily: `aegis_open.py`, `aegisctl.py` entry points only.
- Lab runners: `run_*observe_only*`, `run_22rules_kit.py`,
  `run_phase8_lab_scenarios.py`, `*_canary_scan.py`, `kali_*.py`,
  `gen_kali_22.py`, `ml_train.py`, `create_test_vectors.py`.
- Analysis (repaired, pinned): `analyze_vectors.py`,
  `check_evidence.py`, `read_vectors.py`, `check_summary.py`.
- Retired with true pointers (do not run): `aegis_console*.py`,
  `aegis_graph.py`, `aegis_status.py`, `aegis_api.py`,
  `aegis_notifier.py`, `aegis_block.py`, `aegis_unblock.py`,
  `analyze_existing.py`, `Dashboard.py`.
- Honest opt-ins: `aegis_metrics.py` (:9100), `aegis_alerts.py`
  (viewer+ack in logs/), `aegis_event_gen.py` (lab traffic).
- Quarantined (never run on prod): direct-UDP block/unblock flows.

## Entry points (one engine)

`run_aegis.bat` (double-click) -> `scripts/aegis_open.py` (owns all
logic) -> service/nose/brain/displays. `aegisctl console` is the
interactive menu over the same engine. `scripts/aegis.ps1` wraps the
same commands (`tui`/`console`/`web`/`gui`/`graph` route live; `test
golden-path` is the sanctioned canary). Do not reimplement startup
anywhere else.

## Security boundaries (read before hardening)

Audited adversarially (EVT-174). All listeners are loopback-only
(:5000 web, :9999 brain, control/sensor pipes); the web surface is
GET-only; the service DACL is query-only for non-admins; control
mutations are role-gated by impersonated token (unit-tested), with
blocks/quarantine/shutdown privileged-only; the tree carries no secrets
(gitleaks green). Three accepted costs to know:
- The repo tree and `configs/Rules.json` are writable by Authenticated
  Users, while the keeper task executes repo scripts as SYSTEM and any
  authenticated user may trigger `rules.reload` (`.privileged` role, enforced
  by `src/control/authorization.zig` on the impersonated token). Until
  hardened, ANY local user can reach SYSTEM (via the task path) and
  mute detection (via rules+reload). Harden with the ADMIN icacls block
  in EVT-174 (root RX + logs/ M, backup first), then non-admin pytest
  needs `-o cache_dir` outside the tree.
- `AEGIS_BRAIN_SECRET` lives in machine env: world-readable by design
  (loopback model trusts local). Local malware voids it like any local
  secret; rotation = setx + restart both ends (RB-016).
- The WFP driver is test-signed (expires 2029): WHQL is the proper fix.
  Testsigning state reviewed 2026-10-16 (elevated `bcdedit`): `Yes` --
  it must be off (plus a WHQL driver) before the host is called hardened.

## Troubleshooting (earned the hard way)

- **Non-elevated `close`/`stop` cannot stop keeper-spawned parts**
  (nose/brain run elevated under the SYSTEM task): expect honest
  `[FAIL] ... (elevate?)`, then use an elevated shell. Never silent.
- **Watch window frozen?** Look for a `Select ` prefix in its title:
  QuickEdit selection pauses console output. Press Enter/Esc to resume.
- **`displays` exit 2 with OK rows** means skipped surfaces, never
  failure (pinned exit-code contract, EVT-147).
- **In PowerShell, always `sc.exe`** (with the extension): bare `sc`
  is the Set-Content alias and writes junk files (EVT-163).
- **Second daemon exits 3, fast.** A second `aegis_nids.exe` while the
  pipe is owned refuses in <1s (GAP-020 preflight, before workers arm)
  instead of lingering. Exit 3 = owned elsewhere, not a crash; check
  `status` for the live owner pid.
