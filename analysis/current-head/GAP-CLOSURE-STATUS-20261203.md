# AEGIS NIDS Windows — Gap Closure Status

**Date:** 2026-12-03  
**Records HEAD:** `011108f`
**Build source:** `0f290e1f223a9e8d6db6f5ecf33a205fd1be4b60`
**Branch:** `codex/o2-etw-context`

This is a current-head triage of the approved four-slice plan. It does not treat an old report as proof for the current build. The repository has pre-existing user worktree changes; no reset, clean, broad staging, binary installation, service restart, capture-topology change, or soak-baseline change was performed.

## Status matrix

| Item | Current truth | Classification | Evidence / next gate |
|---|---|---|---|
| Soak guard schema and first-writer latch (#57) | Required service, counter, baseline, absolute-counter and delta fields are checked fail-closed; exclusive-create latch is regression-tested. | **Closed** (`6d61d74` + soak PASS) | E2 evidence `SOAK-MONITOR-FAILCLOSED-E2-20261203`: 29 focused pytest tests passed, Python compile passed, PowerShell parse passed. 24 h soak PASS: `admin-evidence/e5-soak-20261204/soak-24h-final.json` (24.17/24.0 h, no problems, queue_dropped_total delta 3057<=3500, shed_overload delta 0<=20000, no nose/minifilter drops/pipe errors, no SCM restarts). |
| Regex fields in `configs/Rules.json` | `configs/Rules.json` and `config/Rules.json` now declare `pattern_contract.match_pattern=zig_authoritative` and `regex_pattern=tier2_advisory`. Zig still compiles only `match_pattern`; the Python Tier-2 compiler fails closed unless the split is declared. | **Closed as an explicit advisory contract** (`aefbbc7`) | E2 evidence `RULE-COVERAGE-001-E2-20261203`: contract pin test plus fail-closed compiler test. No regex execution is claimed in the Zig detector. |
| R9006/R9007 on Nose/Npcap | ContextFlags carries TCP flags for the canonical Nose path; the queued in-memory sidecar and matcher are tested. | **Closed for the Nose path** | Existing E2/E5 evidence; unchanged by this transaction. |
| R9006/R9007 on WFP | Producer now encodes outbound TCP flags behind `AEGIS_EVENT_FLAG_TCP_FLAGS_VALID`, the Zig parser keeps a valid zero distinct from absent evidence, and the WFP L4 gate requires the validity bit. | **Source/test closed; host open** (`aefbbc7`) | E2 evidence `RULE-COVERAGE-001-E2-20261203` (7-case helper harness). The installed signed `aegis_wfp.sys` does not contain the producer, so no E3/E5 WFP-flag claim is made; a driver rebuild + re-sign + soak is required for host proof. |
| R2003 false positives on TLS | Layered automata and `ruleLayerIndexForSource` prevent KERNEL_PROCESS rules from matching network payloads. The old 366-row finding is explicitly historical. | **Closed** | E5 negative-control evidence is recorded in `docs/DETECTION_VALIDATION.md`. |
| R2003 false negatives for command line | Current ETW/minifilter process rows do not carry a command line. Adding it to the canonical wire event would require all six codecs and a shared vector in one patch. | **Open limitation** | Requires a real ETW process-command-line producer path or an additive, contract-complete schema change. No fabricated command-line extraction. |
| 23-rule validation matrix | `docs/DETECTION_VALIDATION.md` now carries the full 23-rule matrix (layer, severity, configured action, fixture, qualification, proof, E-level) and is pinned to `configs/Rules.json` by `tests/security/test_rule_matrix_consistency.py`; the FP/FN register and the detection-only vocabulary are in the same document. Per-rule levels are still honest: most rules are E1 (synthetic fixture only), R9002/R9007 are E1+E5, R9006 is E1+E5+E6. | **Matrix closed; per-rule host evidence still open** (`RULE-MATRIX-001`) | Evidence `RULE-MATRIX-001-E2-20261203`: 3 consistency tests pass (23 rows, id/layer/severity/action match, every row has proof and E-level). Upgrading a rule past E1 needs its own sensor-specific host evidence; the pin does not upgrade anything. |
| WFP primary visibility | WFP telemetry and the canonical event path exist, but the current source map still has multiple topology/selection seams and the WFP adapter is not proof of full packet visibility. | **Architecture/host qualification gap** | Requires a controlled topology decision and Windows E5 measurement; do not silently replace Nose or claim multi-interface coverage. |
| Payload reassembly | Recorded as a formal limitation in `docs/PAYLOAD_REASSEMBLY_LIMITATION.md`: Nose carries ≤1024 payload bytes **with** a completeness label (`PayloadComplete`/`Truncated`/`MetadataOnly`/`Unavailable`); WFP copies ≤4096 bytes **without** a completeness bit, so a clamped copy is indistinguishable from a complete one. `stream_reassembly.zig` is test-only. | **Limitation recorded and pinned** (`LIM-REASSEMBLY-001`) | Evidence `LIM-REASSEMBLY-001-E2-20261203`: 5 pins on both bounds, the missing bit, the test-only module and the doc. Closing it needs a header completeness bit (driver rebuild + re-sign + soak) or a fully wired reassembly slice. |
| Detection-only notifier/SIEM | CEF/SIEM forwarder code and runbooks exist, but live network forwarding is opt-in and not proven on this host. | **Source exists; delivery evidence open** | File-sink/failure-spool tests can be run locally; network delivery requires a lab sink and explicit egress scope. No production forwarding claim. |
| Authenticated rule mutation and signed policy promotion | Authority is OS-token based: the local pipe DACL admits SY/BA/AU (no Everyone), the role is derived from the impersonated client token (`ImpersonateNamedPipeClient` → `OpenThreadToken` → `TokenElevation`), the JSON never supplies a role, every mutation requires `privileged` (whole-enum Zig assertion), and every dispatch is audited with role/pid/request id. Signed policy **promotion does not exist**: the IR mirror is loaded once at startup and its Ed25519 verdict is observe-only. | **Authority model closed; signed promotion explicitly absent** (`CTRL-AUTH-MODEL-001`) | Evidence `CTRL-AUTH-MODEL-001-E2-20261203`: 7 pins (DACL, token role, mutation-role assertion, audit fields, no promote/import command, verdict read only in observe-only files, doc). Adding a promotion command requires signature/trust/audit/rollback evidence in the same patch. |
| Misleading policy commands / host-effect wording | All 41 registered handlers were audited: read-only, detection-config, evidence-export, observe-only replay, refusal-only host-effect verbs, receipt+postcondition cleanup, PEP ceremony, and process lifecycle. No active handler adds a WFP filter or reports a host effect. Three CLI help strings and one docstring that implied a carried-out mutation were corrected. | **Closed at E2** (`ENFORCE-WORDING-001`) | Evidence `ENFORCE-WORDING-001-E2-20261203`: `tests/security/test_candidate_labels.py` 6 passed (help text pinned to detection-only/refused, `block add` exits 4 with `UNAVAILABLE_NOT_IMPLEMENTED` and writes nothing). Historical lab runbooks stay lab-labeled. |
| Shed/backpressure and data integrity | `shed_overload` and several source-specific counters already exist in current Zig sources. The remaining issue is whether ingress policy under storm is acceptable and whether all report surfaces expose the counters consistently. | **Partially implemented; qualification open** | Focused counter/schema tests are source evidence; representative Windows storm windows are required for E4/E5. |
| Boot-id and counter reset semantics | `queue.stats` now carries `boot_id`, `boot_started_ms` and `uptime_ms`; `health` carries `boot_id`; the boot stamp is written once (first caller wins) and `counterDelta()` returns null across a boot change or a backwards counter. | **Source/test closed** (`BOOT-ID-001`, E2) | E2 evidence `BOOT-ID-001-E2-20261203`: unit test plus `queue.stats` parse test, `zig build test` 3344/3354 passed, production `zig build` green. A live restart observation needs an approved E5 window. |
| Latency/resource/TP-FP metrics | `metrics.snapshot` now carries a `provenance` object: `boot_id`, `derivation:"process_counters"`, `lifetime:"per_boot"`, `host_effect_capable:false`, and `tp_fp_available:false` with a reason. Consumers are told to re-baseline on a `boot_id` change and never to derive TP/FP, precision or recall from these counters. The dashboard passes the document through verbatim. | **Provenance closed at E2; labelled quality metrics absent by design** (`METR-PROV-001`) | Evidence `METR-PROV-001-E2-20261203`: Zig provenance test, `zig build test` 3345/3355, `zig build` green, dashboard pins 21 passed. A real TP/FP rate needs labelled ground truth, which does not exist on this host; the surface refuses instead of inventing one. |

## Current completion boundary

Closed at source/test (E2) and committed: the soak-guard repair (#57), the
`RULE-COVERAGE-001` WFP flag contract, the advisory regex contract, the explicit
`wfp_primary` selector, boot identity (`BOOT-ID-001`), the enforcement-wording
audit (`ENFORCE-WORDING-001`), the 23-rule matrix (`RULE-MATRIX-001`), metrics
provenance (`METR-PROV-001`), the payload-reassembly limitation
(`LIM-REASSEMBLY-001`) and the control-plane authority model
(`CTRL-AUTH-MODEL-001`). R2003 FP is already closed by the current source/evidence
record.

What still cannot be closed by a source-only patch, and why:

| Item | Why it is open | What would close it |
|---|---|---|
| R2003 FN (command line) | ETW ProcessStart v0–v4 and the minifilter carry no command line | A real producer, or a six-codec wire change with a shared vector |
| WFP-flag host proof | The installed signed `aegis_wfp.sys` has no flag producer | Driver rebuild + re-sign + 24 h soak (new binary, new release) |
| WFP primary visibility | The selector exists; no host measurement | Approved restart with `AEGIS_CAPTURE_PRIMARY=wfp` and an E5 window |
| SIEM live delivery | File sink and spool are unit-proven; no live sink | Approved restart with a configured sink and a lab collector |
| Shed/backpressure | Counters and policy exist; no storm measurement | A Windows storm window with the counters sampled |
| Boot-id host observation | Fields are pinned at E2; not yet published by the installed build | Approved restart on the new build |
| Per-rule E3+ coverage | Most rules have only synthetic fixtures | Sensor-specific host evidence per rule |
| Labelled TP/FP | No ground truth exists on this host | A labelled dataset; the surface now refuses to invent one |

Each open item is a host operation or a missing external input, not an unapplied
source edit. None of them is marked closed above.


## 2026-12-05 update (records-only)

- Release gates: with the documented owner-approved trust anchor (`docs/gates/RELEASE_TRUST_ANCHOR.md`, env `AEGIS_RELEASE_TRUSTED_PUBLIC_KEY`), `python tools/final_audit.py --release-check` reports **SHIPPABLE 6/6 PASS** (including `release_signature` PASS for `release/T20-final/b64a8de` and `soak_24h` PASS for `admin-evidence/e5-soak-20261204/soak-24h-final.json`).
- `GAP-QLOSS-ISOLATION-002` closed in `EVIDENCE_INDEX.json` because its stated next step (24 h soak, loss_budget 3500, shed_budget 20000) is satisfied by the PASS soak artifact above; storm/ingress evidence was already recorded.
- Live read-only observation (no elevation, no restart, no deploy): running `AegisNids` PID 11100 on installed/candidate-identical exe (`583D9EDD...`, 5,268,992 bytes, 2026-12-03 17:36:37) reports `boot_id`/`boot_started_ms` in `queue.stats` and `provenance` in `metrics` (`derivation=process_counters`, `lifetime=per_boot`, `host_effect_capable=false`, `tp_fp_available=false`), `enforcement_mode=detection-only`, `prevention_gate=closed`, `tier3_enforcing=false`, `siem.enabled=false`. Health is `DEGRADED` due cumulative `queue_dropped_total` 10073 > loss_budget 3500 while delta over the recorded soak window passed; this is a state/budget display condition, not a new host-effect or capture failure.
- SIEM file-sink contract tests pass locally: `python -m pytest -q tests/security/test_siem_contract.py` => 5 passed (E2). Live SIEM delivery still needs an approved elevated manual-console window (SCM env-cache constraint) and/or a lab sink.
- Still open (not source-only / not fabricatable): boot-id scripted E5 deploy window result (`scripts/e5_bootid_window.ps1`), SIEM live delivery window, WFP-primary visibility measurement, storm/backpressure host qualification, R2003 command-line producer/schema (6-codec+vector), WFP flag host proof (driver rebuild+re-sign+24h soak+new release), per-rule E3+ host evidence, labelled TP/FP (no ground truth). Permanent/external limitations: D1 EV cert + Partner Center/HLK/attestation, true clean-machine boot model.
