# RUNTIME-LIFECYCLE-CONTRACT-RECONCILIATION-001

**PATCH-ID:** `RUNTIME-LIFECYCLE-CONTRACT-RECONCILIATION-001`  
**FLOW-ID:** `CONTROL-001`, `MINIFILTER-TEARDOWN-001`, runtime health/lifecycle  
**TARGET RECORDS HEAD:** `8249149d6dff52dbced0d0520482d08954fae31b`  
**TARGET BUILD SOURCE:** `8396bf01c312378a717000d891c989d40b4594ef`  
**TARGET FILES:** `docs/runtime/RUNTIME_CONTRACT.md`, `docs/runtime/HEALTH_MODEL.md`, `docs/AI-START-HERE.md`, `docs/PHASE-1-CLOSEOUT.md`, this report  
**TARGET SYMBOLS:** `SystemState`, `SystemState.canTransition`, health state vocabulary  
**IN SCOPE:** reconcile current state names, numeric values and structurally permitted transitions to current Zig source; mark unsupported legacy operational assertions as historical guidance.  
**OUT OF SCOPE:** runtime changes, ABI/schema changes, lifecycle implementation, host/driver/soak/release operations.  
**CONTRACT IMPACT:** documentation only; no wire or runtime contract change.  
**ABI IMPACT:** none.  
**AUTHORITY IMPACT:** `src/control/state_machine.zig` is explicitly authoritative for daemon `SystemState`; runtime contract sections 3–8 no longer assert behavior absent current implementation evidence.  
**STATE IMPACT:** none.  
**TEST IMPACT:** documentation/truth checks only.  
**EVIDENCE IMPACT:** closes a current-facing state-name/numeric-ID contradiction at E1; does not establish lifecycle integration.

## Result

- **OLD FLOW:** health guide pointed to a runtime contract that claimed five states, listed six, omitted `RECOVERING`/`STOPPING`, and assigned `FAILED=5`; source defines eight states and `FAILED=7`.
- **NEW FLOW:** source enum and `canTransition` define the state table; current guide mirrors it; timeout, restart, PID/logging and signal requirements are explicitly historical until source and evidence prove them.
- **INVARIANT:** documentation cannot claim a lifecycle state or guarantee that disagrees with current code.
- **BUILD RESULT:** no build/source files changed; build source remains `8396bf0`.
- **TEST RESULT:** `python tools/truth.py verify`, `python scripts/check_summary.py`, `python scripts/doc_checker.py`, `git diff --check`.
- **WINDOWS RESULT:** not run; no E5 claim.
- **EVIDENCE LEVEL:** E1 (source-to-document static reconciliation).
- **ROLLBACK:** revert this records-only documentation transaction; do not revert the source enum.
- **REMAINING RISK:** per-component lifecycle and failure handling still require source reachability review and phase-appropriate runtime/Windows evidence.
- **OPEN BLOCKERS:** Phase 1 remains OPEN; Phase 6 Windows lifecycle qualification remains NOT_PROVEN; release remains NOT SHIPPABLE.
- **COMPLETION GATE:** PASS for this documentation contradiction only, pending final truth/doc checks; not a Phase 1 completion decision.

STOP-THE-LINE finding and acceptance were filed in [issue #64](https://github.com/Supertee003/NIDs_Windows/issues/64).
