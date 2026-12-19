# AGENTS.md — AEGIS NIDS Windows
## Version 2.0 — Current-HEAD Vertical Slice Workflow

**RECORDS HEAD:** `git rev-parse HEAD` at read time (as of 2026-12-17: records head 3aefe64+, build source 9c7ff59; soak window e5-soak-20261215 dispositioned CONTRACT-VOID — checker-PASS 24.33/32.33h but monitor-contract closure never achieved; fresh window e5-soak-20261217-fresh armed with unique latch; see admin-evidence/e5-soak-20261215/SOAK-WINDOW-DISPOSITION-20261217.md) (records-only commits do not move the build source; see ADR-0008)
**BUILD SOURCE HEAD:** `73dfa9104204a0ddcdb744f5ef8feb1473eb1148` (current build source under ADR-0008; records HEAD is read with `git rev-parse HEAD`; the remainder of this paragraph is the HISTORICAL 2026-12-11-era snapshot, superseded by the 2026-12-19 addendum below). Phase 1 census gate is PASS at current-head census level; see `analysis/current-head/PHASE-1-CLOSEOUT-20261210.md`. Phase 2 repository proof is PASS at E2/E3; see `analysis/current-head/PHASE-2-CLOSEOUT-20261210.md`. Phases 3–5 remain recorded at their claimed historical source levels in `docs/gates/PHASE-GATES-20261209.md`. Phase 6: the Windows E5 qualification window EXECUTED at current source on 2026-12-11 (E5-01..E5-17 PASS — signed drivers install/load/unload, canonical bundle deploy, sensor ingress observe-only with zero loss, golden path, permission negatives, reconnect, lifecycle cycles; E5-18 rollback re-execution, E5-19 uninstall/cleanup and E5-21 browser proof remain NOT_PROVEN); see `analysis/current-head/PATCH-PHASE-6-E5-WINDOWS-20261211.md`. Phase 7: the `release_signature` gate is PASS via the owner-delegated ed25519 signature over the bc213cc bundle SHA256SUMS (owner production EV signing remains a separate owner decision); see `release/release-status.json`. Phase 8: the 24h soak is the last release gate — window `e5-soak-20261211` was VOIDED on 2026-12-12 (host reboot 06:29:43 restarted the daemon mid-window at 11.68 h; guard latched FAIL honestly; environment event, not a software verdict — see `analysis/current-head/SOAK-VOID-REBOOT-20261212.md`) for the deployed bc213cc bundle (runtime SHA-256 `53A04449659D8E4BC9F3DFF4CDFB6AE473EEC21E4BF34E54C7D5ED87E0DB3267`); A new window `e5-soak-20261212` is ARMED (started 2026-12-13T00:54:29, task `AegisSoakMonitor_20261212`, closes itself at ≥ 24 h) for the deployed bundle from source `44d8c01` (repo source has since advanced to `6c570cf` — LEN-RULE-100; live bundle re-qualification rides the next deploy + fresh window) (runtime exe SHA-256 `04FF9F6C67611086DAF068EBC96CAA61E03C243193999D0A6F0A2A18AA0DCD6B`; first monitor pass IN_PROGRESS with 0 problems; Windows Update paused 7 days to protect the window). #72's bounded stop was proven at the SCM level on this binary (stop 3.1 s/4.6 s/4.6 s, pipe RELEASED each round). CONTRACT-11 is version 2 (explicit `v` field). Open kernel/network qualification items: issues #50 (unload-drain remainder; ring teardown race fixed in cce04ce) and #51 (network production parity — decoder wiring, QinQ unwrap, Go nose sentinel/counters landed in cce04ce; E5 re-qualification deferred to the next soak window); live-evidence event-ID minting is #58 (CLOSED 2026-12-12 with live-evidence confirmation). The voided soak window e5-soak-20261211 was bound to the deployed bc213cc bundle; the cce04ce source changes require a fresh deploy + a new soak window. Window `e5-soak-20261212` CLOSED PASS on 2026-12-14 at 24.03/24.0 h with zero problems (first soak PASS for the deployed 44d8c01 bundle; runtime exe SHA-256 `04FF9F6C…`; see `EVI-SOAK-PASS-20261214`) — `soak_24h` is PASS; the current-head board is 6/6 PASS at the repository_worktree_disposition level; release is NOT SHIPPABLE pending the owner EV signature over a tree containing the current runtime (`release_signature` re-evaluated at current source 6c570cf: signed tree bc213cc predates the shipped runtime) and a fresh elevated E5 preflight recording the 04FF9F6C bundle (`clean_host_e5`). See `docs/PROJECT-COMPLETION-PLAN.md`, `release/release-status.json` and `analysis/current-head/PATCH-HOUSEKEEPING-20261212.md`; do not treat older-source proofs as current.
**CURRENT-HEAD ADDENDUM — 2026-12-19 (supersedes conflicting era layers above):** Branch `dev/fresh-eyes-100` build source = `73dfa9104204a0ddcdb744f5ef8feb1473eb1148` (RING-DYNAMIC-001 dynamic chunked minifilter ring + E2 host harness; Windows-Verified recorded-preflight rule at `c9632e5`; earlier `4bbac96` review fixes W1-01 + W3-02..07 + fail-closed soak latch collector, `de2b47c` F-01..F-11 reconciliation). **Current-head board at `73dfa91` is 2/6 PASS, 4/6 OPEN — NOT SHIPPABLE** (verified by `python tools/final_audit.py --release-check`): `truth_artifacts` PASS, `evidence_debt` PASS; `component_audit` OPEN (Part II Windows-Verified 4/5: no recorded current-source host preflight/deploy; ignored build/x64/*.sys files are not evidence), `release_signature` OPEN (owner-signed `02f1f19c` tree predates this source; signed source was `9c7ff59`), `clean_host_e5` OPEN (no deploy/preflight from this source), `soak_24h` **FAILED** — live window `e5-soak-20261217-postboot` (deployed `9c7ff59` bundle) latched failure at `2026-12-18T14:59:05+07:00`; latest recorded `check-20261219-141902.json` FAIL at 47.33/24.0 h: daemon `DEGRADED` (services RUNNING), `minifilter_ring_dropped` 5961 above loss budget 0. Root cause: the fixed 16 MiB minifilter ring overflowed during a ~10 h host hibernate/fast-resume burst. RING-DYNAMIC-001 (dynamic chunked ring, 16 MiB retained budget / 64 MiB hard ceiling, counted drops) is implemented at 73dfa91 with an E2 host harness only; WDK rebuild, host deploy/E5, owner signature, clean-host preflight and a fresh 24 h window are still required. Issue state: #50 CLOSED, #65 CLOSED, open issues 0. Phase 6 residuals E5-18 (rollback re-execution), E5-19 (uninstall/cleanup), E5-21 (browser proof) remain NOT_PROVEN; F-01 forensic chain HMAC key provisioning (`scripts/provision-forensic-chain-key.ps1`) prepared but NOT executed. Deep code-level audit: `analysis/current-head/DEEP-AUDIT-ALL-LAYERS-20261217.md`; external review rounds: `analysis/current-head/EXTERNAL-REVIEW-ROUNDS-20261218.md`; ring patch: `analysis/current-head/PATCH-RING-DYNAMIC-001-20261219.md`.

**Applies to:** All human + AI agents contributing to AEGIS NIDS Windows

**AI entry point:** Read [`docs/AI-START-HERE.md`](docs/AI-START-HERE.md) before repository work. It points to the current phase ledger, gate state and AI-worktree reconciliation. `docs/PROJECT-COMPLETION-PLAN.md` owns project phase numbering; FOR/FFI/VER/REL are workstream IDs, not an alternate phase sequence.

---

## PRIME DIRECTIVE

Do not patch files in isolation.

First understand the system behavior.

The unit of reasoning is: **SYSTEM FLOW**
The unit of implementation is: **VERTICAL SLICE**
The unit of modification is: **PATCH TRANSACTION**
The unit of proof is: **EVIDENCE**

---

## CONTROL LOOP

```
CURRENT HEAD
  ↓
TRUTH SNAPSHOT
  ↓
SYSTEM MAP
  ↓
ONE FLOW CONTRACT
  ↓
ONE PATCH TRANSACTION
  ↓
REAL VERIFICATION
  ↓
EVIDENCE
  ↓
COMMIT
  ↓
REBASE SYSTEM MAP
```

After every patch, rebuild the machine maps. Never use a pre-patch architecture map as current truth.

---

## SOURCE OF TRUTH HIERARCHY

When sources disagree, use this order:

1. Actual runtime behavior
2. Current source code at current HEAD
3. Current build configuration
4. Current-head machine-readable manifests
5. AGENTS.md and ADRs
6. Current-head evidence
7. Reports tied to current HEAD
8. README
9. AI assumptions

Never treat an old report as current truth. If a report's recorded source commit is not the current build source commit, mark it HISTORICAL.

---

## MACHINE-READABLE TRUTH

| Artifact | Path | Role |
|---|---|---|
| AI Context | `AI_CONTEXT.md` | First document an agent reads |
| System map | `SYSTEM_MAP.json` | Component inventory + roles |
| Flow map | `FLOW_MAP.json` | Data/decision/enforcement flows |
| Authority map | `AUTHORITY_MAP.json` | Language ownership + security authority |
| Contract map | `CONTRACT_MAP.json` | Cross-language contracts + schemas |
| Evidence index | `EVIDENCE_INDEX.json` | All evidence artifacts |
| Build truth | `build_truth.json` | Build commands → artifacts |
| Runtime manifest | `runtime_manifest.json` | Canonical entrypoints |
| Inventory | `inventory.json` | File inventory + classifications |
| Reference map | `reference_map.json` | File → role mapping |

Every machine map includes: `head_sha`, `created_at`, `generator_version`.

Machine maps carry the **build source commit** — the last commit that touched the source/build tree — not the records commit (ADR-0008). `python tools/truth.py verify` checks that the maps carry the source commit, that it is an ancestor of HEAD, and that the source paths are clean. A records-only commit does not make a map stale; a source/build change does.

---

## CANONICAL RUNTIME

```
zig build                                   → aegis_nids.exe       (Tier-1: runtime spine)
cargo build --release                       → aegis_pep.dll        (Tier-3: Rust PEP)
cmake -B build && cmake --build build       → 3 C DLLs             (native adapters)
cd nose && go build -o aegis-nose.exe .     → aegis-nose.exe       (Go: packet acquisition)
python brain/windows_brain.py               → (interpreted)        (Tier-2: analytics)
cd ts_policy && npm run typecheck && npm run test:all   → (advisory only, no output)   (policy authoring, advisory)
```

**ONE production runtime. No duplicates.**

Rust PEP (`cargo build --release` -> `aegis_pep.dll`) is built, linked and on
the canonical detection path (FLOW_MAP step 9), but it is a **detection-only
policy/evidence authority**: no component in this product authorizes a host
effect (RETIRE-HOST-EFFECT-001, issue #25; AUTHORITY_MAP.json). Historical
enforcement language in older ADRs/docs is marked HISTORICAL, not current truth.

---

## LANGUAGE OWNERSHIP

| Language | Owns | Does NOT Own |
|---|---|---|
| Zig | Runtime fabric, event, flow, dispatcher, detection, correlation, forensics | Privileged enforcement, crypto |
| Go | Packet acquisition (Nose), collectors, I/O | Policy, enforcement |
| C++ | Windows native adapters (ETW, FIM, Registry, WFP) | Policy decision, enforcement |
| Python | Brain (Tier-2), analytics, RAG | Privileged OS calls, enforcement |
| Rust | Crypto, trust, Ed25519/TLS, detection-only PEP evaluation, authorization evidence, federation TLS | Host effects, WFP mutation, detection logic, policy decisions |
| TypeScript | Policy authoring, simulation, compiler | Enforcement, runtime |
| Cython | Measured Python hot loops only (after profiling) | New logic |

---

## STOP-THE-LINE TRIGGERS

Halt all coding immediately and file an issue when any of these is detected:

- ABI mismatch
- Memory corruption / use-after-free
- Race condition or deadlock
- Silent event loss
- Policy bypass
- PEP bypass
- Unauthorized enforcement
- Crypto verification bypass
- Privileged IPC exposure
- Driver contract mismatch
- Duplicate runtime
- Duplicate authority
- Forensic inconsistency
- Production mock
- Build/runtime mismatch
- Stale evidence
- Contradictory source-of-truth documents

Do not work around these silently.

---

## CURRENT HEAD SNAPSHOT

Before changing code, execute and record:

```powershell
git rev-parse HEAD
git branch --show-current
git status --short
git log -1 --oneline
git ls-files
```

Read: `AI_CONTEXT.md`, `SYSTEM_MAP.json`, `FLOW_MAP.json`, `AUTHORITY_MAP.json`, `CONTRACT_MAP.json`, `EVIDENCE_INDEX.json`

If any machine map does not carry the build source commit, or the source paths changed since that commit: MARK STALE. Do not use it as current truth.

---

## VERTICAL SLICE REQUIREMENT

The slice must cross all relevant layers.

Example FOR-001:
```
Event → forensic record → sequence → hash → CRC → persistence → read → verify → replay → audit → CLI → evidence
```

A vertical slice is not complete when only the storage struct changes.

---

## PATCH REQUIREMENTS

Each patch must declare:

```
PATCH-ID
FLOW-ID
TARGET HEAD
TARGET FILES
TARGET SYMBOLS
IN-SCOPE / OUT-OF-SCOPE
CONTRACT IMPACT
ABI IMPACT
AUTHORITY IMPACT
STATE IMPACT
TEST IMPACT
EVIDENCE IMPACT
```

Each patch must produce:

```
PATCH-ID
FLOW-ID
TARGET HEAD
FINAL HEAD
FILES CHANGED
OLD FLOW → NEW FLOW
INVARIANT
BUILD RESULT
TEST RESULT
WINDOWS RESULT (if applicable)
EVIDENCE LEVEL
EVIDENCE ARTIFACTS
ROLLBACK
REMAINING RISK
OPEN BLOCKERS
COMPLETION GATE
```

---

## POST-PATCH REBASELINE

After every successful patch:

1. Record final HEAD
2. Rebuild affected machine maps
3. Update evidence index
4. Update current phase status
5. Identify newly closed gaps
6. Identify remaining blockers

Do not continue using the pre-patch architecture map as if it were current.

---

## TEST MATRIX

| Level | Description |
|---|---|
| E0 | No evidence |
| E1 | Static inspection |
| E2 | Unit test proof |
| E3 | Component integration |
| E4 | System integration |
| E5 | Windows host verification |
| E6 | Production simulation |
| E7 | Release verification |

Do not claim a higher level from a lower-level test.

---

## TEST HYGIENE

Coupling investigation (2026-10-04) proved three coupling classes. All
slices must respect them:

1. No import-time host effects. Product modules (brain, CLI, tools) must
   be importable with no socket bind, no serve loop, no banner on stdout,
   and no `sys.exit` under a test runner's argv. Pinned by
   `tests/brain/test_import_hygiene.py` (subprocess import probe).
2. No test writes to tracked tree state. Tests write to `tmp_path` (or
   cwd-scoped scratch). `analysis/*` result stamps, `logs/*.json`
   bookkeeping, and `tests/contracts/**/*.bin` are producer-owned (lab
   reruns, CLI, vector generator) — a test that rewrites them dirties
   every tree and invalidates `truth.py`/release gates.
3. One schema, N codecs. `CanonicalEvent` exists in Zig/Go/C++/Python ×2
   plus the golden tuple-map; any wire change updates all six plus a
   shared `event_v*` vector in the SAME patch (staged pattern:
   `shared/protocol/wire_v2.md`).

---

## PRE-COMMIT CHECKS

```powershell
# No build artifacts tracked
git ls-files | Select-String -Pattern '\.(exe|dll|pdb|obj|o|so|ilk|exp|lib)$'   # empty

# No cache dirs tracked
git ls-files | Select-String -Pattern '^(\.zig-cache|target|__pycache__|zig-out|shield/target|build/|dist/)/'  # empty

# No runtime state tracked
git ls-files | Select-String -Pattern '^logs/'   # empty

# No legacy root lib.rs
git ls-files lib.rs   # empty

# Required truth artifacts exist
Test-Path AI_CONTEXT.md   # True
Test-Path SYSTEM_MAP.json   # True
Test-Path FLOW_MAP.json   # True
Test-Path AUTHORITY_MAP.json   # True
Test-Path CONTRACT_MAP.json   # True
Test-Path EVIDENCE_INDEX.json   # True

# Truth artifacts carry the build source commit (ADR-0008)
python tools/truth.py verify   # TRUTH_VALID, exit 0
```

---

## EXECUTION ORDER

The canonical project sequence and exit criteria are in
[`docs/PROJECT-COMPLETION-PLAN.md`](docs/PROJECT-COMPLETION-PLAN.md): Phase 1
census → Phase 2 forensic integrity (FOR-001/002/003) → Phase 3 multi-language
integration (FFI-001/002/003/004) → Phase 4 reliability/security/lifecycle →
Phase 5 operator surfaces/dashboard → Phase 6 verification (VER-001/002/003/004)
→ Phase 7 release engineering (REL-001/002/003/004) → Phase 8 final soak.
Earlier numbering that called FOR/FFI/VER/REL Phases 6/7/8/9 was inconsistent
and is superseded; the workstream IDs remain valid.

Phase 0 in the project plan is a protective operating guardrail for the already-running candidate; it does not block repository-only development. Phases 1–7 prepare, integrate, verify and release-engineer the candidate. Phase 8 soak is the final release qualification and closes the release gate. Phase 9 is post-release operational readiness and is outside the gate for declaring that release complete. No implementation phase may begin until its predecessor's Completion Gate = PASS. Do not infer PASS from implementation, a branch name, or historical evidence.
