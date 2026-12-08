# AGENTS.md — AEGIS NIDS Windows
## Version 2.0 — Current-HEAD Vertical Slice Workflow

**RECORDS HEAD:** `git rev-parse HEAD` at read time (records-only commits do not move the build source; see ADR-0008)
**BUILD SOURCE HEAD:** `f42a5365c83bf2540fb0e1f661a67619585e5a45` (last commit touching the source/build tree; 2026-12-08 EVENT-IDENTITY-001: Zig queue admission now assigns runtime-scoped event IDs and operator projections use `(runtime_id,event_id)`; focused E2 tests passed. See `analysis/current-head/PATCH-EVENT-IDENTITY-001-20261208.md`. The deployed soak artifact remains `a03cc3f8f059537f259283471452b2fa59eecd34`; its armed window and 2/6 OPEN board apply only to that bundle, not the newer repository source. `soak_24h` remains OPEN — NOT SHIPPABLE. See `analysis/current-head/SOAK-WINDOW-20261208.md`. All proofs at `87a038b`, `c01e809` and earlier are HISTORICAL here. Predecessor `87a038bb7b7e6b3b2170a64a2976c060bb875799` carried 2026-11-30 AEGIS-SOAK-LOOP A+B+C: absolute `D:\AEGIS\logs` writers, counted FIM self-write exclusion, 100 MB × 7 alert rotation; fix proven E2 only, NOT host-installed, `soak_24h` still OPEN, board 5/6 PASS — NOT SHIPPABLE; see `analysis/current-head/ROOT-CAUSE-SOAK-FAIL-C01E809-20261130.md`; all proofs at `c01e809` are HISTORICAL here. Predecessor `c01e8091995e3afb9e93e48ea3bd1d7cb6ae5cce` carried AEGIS-003 additive health diagnostics, owner option B authorized 2026-11-28, E2 only; see ADR-0008 and `analysis/current-head/AEGIS-003-HEALTH-ADDITIVE-E2-20261128.md`. Predecessor `473b3fe` carried AEGIS-004b v1 field gates and the reject-counter pin at E2 plus a narrow private-pipe E3; predecessor `3c78c96` carried AEGIS-008 hermetic sensor coverage and a pipe sink seam at E2; predecessor `3e7e591` carried AEGIS-004a validation-only codec strictness at E2; predecessor `aa3b7b0` selects a DLT_NULL-compatible BPF on the exact Npcap loopback selector; see `analysis/current-head/MASTER-AUDIT-LOOPBACK-BPF-E6-AA3B7B0-20261126.md`. P2-44 advanced it to `9105ff5`, P2a to `d2f129e`, P2b to `661fb76`, P8 source-truth to `2129dcd`, P8-I44 observability to `e406cbb`, P8-I44-E3 isolated `-inject` proof to `03bb86d`, P1/P8 hygiene to `a26c573`, final P4 F1/F2 Go comment hygiene to `43a8bcc`, C6 capture visibility/shutdown/monotonic source slice to `7822f4c`, S1 R2003 read-only command-line producer to `493648f`, S2 active control-v2 nonce/replay/freshness to `4bc8244`, S3 durable v3 producer identity issuance/admission to `f1f89c1`, S4 versioned canonical policy bytes to `2673bd2` with brain seam registration to `4dd3393`; P3–P7 and P8 V&R-08 are records-only. E3/E4/E5 proof at `43a8bcc` is HISTORICAL; E3 PASS at `7822f4c`, narrow E4/E5 PASS at `7822f4c` and all `4dd3393` records are HISTORICAL relative to `aa3b7b0`; the narrow E6 loopback result in `analysis/current-head/MASTER-AUDIT-LOOPBACK-BPF-E6-AA3B7B0-20261126.md` is HISTORICAL at `3e7e591`, `3c78c96`, `473b3fe` and `c01e809`. Full current-head Windows E5 / kernel IDS qualification remains NOT_PROVEN. All `aa3b7b0` host proofs are HISTORICAL at `3e7e591`, `3c78c96`, `473b3fe` and `c01e809`; the owner later delegated completion of the owner-only signature on 2026-11-28: an additional signed tree at records commit `128c7f5` contains `c01e809`, but that signature does NOT cover the current runtime `a03cc3f`, so `release_signature` is OPEN again and `soak_24h` is OPEN pending the armed window — no gate threshold, waiver or soak rule was changed.)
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

```
Phase 6: Forensic Integrity          (FOR-001, FOR-002, FOR-003)
Phase 7: Multi-Language Integration  (FFI-001, FFI-002, FFI-003, FFI-004)
Phase 8: Testing & Verification      (VER-001, VER-002, VER-003, VER-004)
Phase 9: Release Engineering         (REL-001, REL-002, REL-003, REL-004)
```

No slice may begin until the previous slice's Completion Gate = PASS.
