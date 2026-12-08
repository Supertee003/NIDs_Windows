# BRAIN-SEVERITY-001 — Contract and Severity Preservation

**PATCH-ID:** BRAIN-SEVERITY-001
**FLOW-ID:** BRAIN-002 (optional Brain advisory and sensor return)
**TARGET HEAD:** `6bdade2c92f2af447c4164eef83cf844bd6e8381`
**FINAL SOURCE HEAD:** `3557b83b6c7c8aec504a24fb2b0083afeab3d2b1`
**TARGET FILES:** `brain/windows_brain.py`, `src/core/nids_capture.zig`, `shared/protocol/brain_advisory_v1.md`, `shared/vectors/brain_sensor_v1.json`, `FLOW_MAP.json`, `CONTRACT_MAP.json`, focused regressions.
**TARGET SYMBOLS:** `build_sensor_payload`, `applyJsonMetadata`.
**IN SCOPE:** observed optional Brain UDP offer and admin-only named-pipe return contract; numeric severity serialization; map edge ownership.
**OUT OF SCOPE:** wire version redesign, stricter parser/auth, pipe acknowledgement, policy changes, host effects, Windows qualification, soak.
**CONTRACT IMPACT:** adds CONTRACT-11 as a description of the current legacy-unversioned wire; marks it not frozen.
**ABI IMPACT:** no CanonicalEvent or C ABI bytes changed.
**AUTHORITY IMPACT:** Brain remains optional advisory/telemetry; cannot authorize policy or host effects.
**STATE IMPACT:** numeric detector severity is converted to the labels Zig already understands.
**TEST IMPACT:** shared vector exercises Low/Medium/High/Critical in Python and Zig.
**EVIDENCE IMPACT:** E2 only.

## Flow

Old flow: Python emitted numeric 0–3 severity → Zig accepted only JSON strings → Brain finding could enter with default `.info` severity.

New flow: Python serializes `Low|Medium|High|Critical` → Zig maps those labels to `info|warning|alert|critical` → fresh Brain-provenance event enters the normal queue. The UDP offer and NDJSON evidence projections are independent optional branches.

**Invariant:** a Brain transport write is not proof of queue admission; Brain remains advisory and no host effect is authorized.

## Verification

- `python -m pytest tests/brain/test_sensor_pipe.py tests/security/test_map006_runtime_truth.py tests/security/test_detection_only_gate.py -q` — 33 passed.
- `zig build test` — exit 0.
- `python tools/rebuild_truth.py` — `TRUTH_VALID` after rebaseline.
- Windows named-pipe E5: NOT_PROVEN.

**ROLLBACK:** revert commit `3557b83` and its records rebaseline; do not edit the owner-maintained soak/T20 artifacts.
**REMAINING RISK:** legacy Brain schema has no on-wire version, permissive parsing, optional UDP HMAC, admin ACL on return pipe and no acknowledgement.
**OPEN BLOCKERS:** Phase 1 census; Brain wire hardening/Windows qualification; issue #50 kernel qualification/signing.
**COMPLETION GATE:** source contract slice PASS at E2; Phase 1 remains OPEN; Phases 2–7 not started because the preceding gate has not passed.
