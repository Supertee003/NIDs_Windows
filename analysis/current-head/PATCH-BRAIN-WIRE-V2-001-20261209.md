# PATCH-BRAIN-WIRE-V2-001

**PATCH-ID:** BRAIN-WIRE-V2-001
**FLOW-ID:** BRAIN-002, DATA-001
**TARGET HEAD:** `fd56a83` (records), build source `8396bf0`
**FINAL HEAD:** `d775b4f`
**TARGET FILES:** `brain/windows_brain.py`, `src/core/nids_capture.zig`, `src/pipeline/event_processor.zig`, `shared/protocol/brain_advisory_v1.md`, `shared/vectors/brain_sensor_v2.json`, `tests/brain/test_sensor_pipe.py`, `tests/brain/test_brain_udp_auth.py`, `CONTRACT_MAP.json`, `EVIDENCE_INDEX.json`
**TARGET SYMBOLS:** `build_sensor_payload`, `wire_version_disposition`, `_health_response`, `applyJsonMetadata` (`Admission`), `brainInspect`
**IN-SCOPE:** CONTRACT-11 version negotiation, strict refusal, shared vectors, contract text, evidence.
**OUT-OF-SCOPE:** pipe authentication, acknowledgement, Windows cross-process run, driver work.

## Old flow → new flow

Old: both Brain directions sent JSON with no version. The Zig reader applied any field it recognized, so a future or hostile document could mint brain provenance; the Brain side accepted any object.

New, Direction B (Brain → Zig pipe): `build_sensor_payload` emits `"v": 2`. The Zig reader first negotiates the version: absent `v` is legacy v1 and still accepted, `v != 2` returns `rejected_bad_version` before any field is applied, and a v2 Brain document with an unknown severity, a `rule_id` outside `1..u32`, or an unparsable `src_ip` returns `rejected_malformed`. A refused document is not queued; the sensor path logs the reason and increments its rejected-document counter.

New, Direction A (Zig → Brain UDP): `brainInspect` emits `"v": 2`. `wire_version_disposition` accepts `2` and legacy `1`/absent, refuses any other version as `bad_version`, refuses a non-object body as `malformed`, and HEALTH reports `wire_version` plus the v2/v1_legacy traffic split.

## Invariant

A document that does not declare a supported version, or a v2 Brain finding with unusable identity fields, can never produce a brain-provenance event or reach the Brain's detection path.

## Verification

```
pytest tests/brain/test_sensor_pipe.py tests/brain/test_brain_udp_auth.py -q   -> 26 passed
zig build test                                                               -> exit 0
```

**EVIDENCE LEVEL:** E2 (source/unit + shared cross-language vectors). No Windows pipe/UDP run.
**EVIDENCE ARTIFACTS:** `BRAIN-WIRE-V2-001-E2-20261209` in `EVIDENCE_INDEX.json`; `shared/vectors/brain_sensor_v2.json`.
**ROLLBACK:** revert `d775b4f`; the v1 vector remains in the tree, so the old reader path is intact.
**REMAINING RISK:** the pipe still has no message MAC and no acknowledgement; legacy v1 senders remain accepted until the owner ends the migration.
**OPEN BLOCKERS:** Phase 6 cross-process Windows proof; issue #65 (browser proof) is unrelated.
**COMPLETION GATE:** Phase 3 contract/hardening portion PASS at E2; Windows transport integration stays under Phase 6.
