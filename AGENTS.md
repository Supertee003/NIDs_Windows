# AGENTS.md — AEGIS NIDS Windows
## Version 2.0 — Current-HEAD Vertical Slice Workflow

**Baseline policy:** This is a workflow contract, not a live branch or release-status report. Use the dated checkout and release snapshot below, then verify the actual worktree before acting.
**Applies to:** All human + AI agents contributing to AEGIS NIDS Windows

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

## CHECKOUT AND RELEASE BASELINE - snapshot 2026-11-16

This is a dated audit snapshot, not a live status. Confirm the actual worktree
and refresh evidence before relying on it.

- The active source folder is `D:\NIDs_Windows`, branch
  `codex/o2-etw-context`, commit `f30a8ee`. This is the current release
  workline; its build source commit is `7c604d5`.
- GitHub's public default branch `main` is a separate line at `daf9088`.
  The clean checkout at `C:\Users\User\.copilot\repos\NIDs_Windows` is also
  on `main`, not the active source folder or codex release workline.
- A worktree created from the codex line is isolated; verify its own branch,
  path, and HEAD before making changes. Do not switch to `main` as a shortcut
  or treat it as the continuation of codex work.
- Do not merge or promote the codex workline to `main` automatically.
  Integration and promotion remain unresolved decisions requiring an explicit
  owner decision and fresh evidence.
- The 02:05+07 release snapshot recorded five of six gates passing and the
  original `soak_24h` window `IN_PROGRESS`. That window later returned `FAIL`
  (24.95 h elapsed, daemon uptime 16.03 h); preserve its raw artifact and status.
  On 2026-11-16 the owner changed the active release soak requirement to
  12 h (`soak_12h`). The original 24 h artifact remains FAIL. At the owner's
  later direction, a distinct retrospective record evaluates the post-reboot
  16.03 h run as a 12 h PASS using source-defined zero counter initialization
  and conservative absolute-counter bounds. The separate 22:43 baseline
  attempt remains IN_PROGRESS and is superseded for the gate; neither raw
  artifact is altered. The latest audit has `component_audit` PASS after both
  documented WDK outputs were built in this worktree; `release_signature` and
  `clean_host_e5` remain open. See
  `analysis/current-head/GAP-TRIAGE-20261116.md` and
  `analysis/current-head/SOAK2-CLOSEOUT-20261116.md`.
- T20 figures are timestamped snapshots, not live gate results: the 6.32-hour
  sample is from 23:09 and the later 7.85-hour sample from 00:42. Do not infer
  a current verdict from either sample or from an older generated gate report.
- `AI_CONTEXT.md` is provenance-stamped by `tools/rebuild_truth.py`; its
  `Current Operational Truth - 2026-10-31` section is historical and
  superseded for this release snapshot. Use the current-head records above and
  `docs/ai-context/10-current-phase.md` for the dated phase context. Edit the
  source documents, not generated context or manifests by hand.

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

---

## LANGUAGE OWNERSHIP

| Language | Owns | Does NOT Own |
|---|---|---|
| Zig | Runtime fabric, event, flow, dispatcher, detection, correlation, forensics | Privileged enforcement, crypto |
| Go | Packet acquisition (Nose), collectors, I/O | Policy, enforcement |
| C++ | Windows native adapters (ETW, FIM, Registry, WFP) | Policy decision, enforcement |
| Python | Brain (Tier-2), analytics, RAG | Privileged OS calls, enforcement |
| Rust | Crypto, trust, PEP, authorization, WFP/security enforcement | Detection logic |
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

```
Phase 6: Forensic Integrity          (FOR-001, FOR-002, FOR-003)
Phase 7: Multi-Language Integration  (FFI-001, FFI-002, FFI-003, FFI-004)
Phase 8: Testing & Verification      (VER-001, VER-002, VER-003, VER-004)
Phase 9: Release Engineering         (REL-001, REL-002, REL-003, REL-004)
```

No slice may begin until the previous slice's Completion Gate = PASS.
