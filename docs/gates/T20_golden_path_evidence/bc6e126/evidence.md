# AEGIS Final Golden Path - Evidence Package (T20 AC2)

- Commit: `bc6e126`
- OS / platform: Windows-11-10.0.26300-SP0
- Generated: 2026-12-09T14:22:19.470548+00:00

## Evidence inventory

- **event_trace**: canonical event schema + captured sample (logs/runtime/audit.ndjson)
- **decision_trace**: mandated 8-link decision trace (action -> pep_request -> policy -> verdict -> evidence -> correlation -> event -> source)
- **policy_artifact**: configs/Rules.json (digest-verified) + core/policy_signing.zig (ed25519)
- **signature_proof**: core/policy_signing.zig (ed25519 signing + TrustStore) gate
- **pep_result**: rust-src/lib.rs (Rust PEP, detection-only evidence; block/quarantine -> ESCALATE reason 8) + tests/pep
- **wfp_result**: drivers/wfp_callout/*.sys observe-only capture; block IOCTL returns STATUS_NOT_SUPPORTED + tests/wfp
- **windows_evidence**: ETW/FIM helpers, win32 modules, real telemetry sources (npcap)
- **forensic_record**: logs/runtime/audit.ndjson (append-only) + core/forensics_engine.zig
- **replay_result**: core/replayable_security.zig (rules/policy/context atom replay) + core/replay_engine.zig
- **metrics**: docs/gates/T17_benchmark_results.md + perf gates
- **logs**: git log + audit/forensic NDJSON
- **environment**: OS / machine / python / zig / rustc / go / node
- **commit_sha**: git HEAD (short)

## Golden path chain (Step 61)

1. real event
2. go/c++ acquisition
3. canonical_event
4. event_fabric
5. flow
6. detection (evidence)
7. verdict
8. correlation
9. threat_intel
10. rag (context)
11. brain (advisory)
12. policy (decision)
13. policy signing (ed25519)
14. rust pep (detection-only evidence)
15. wfp (windows observe-only boundary)
16. federation (cross-node incident)
17. federation TLS (mTLS transport)
18. forensics (immutable trace)
19. replay

Golden-path modules exercised: core/npcap_capture.zig, nose/capture.go, windows_capture.zig, brain/windows_brain.py, brain/cython/cython_regex_scan.pyx, bridge/aegis_adapter.cpp + aegis_adapter.hpp, core/flow_types.zig, core/flow_engine.zig, core/detection_engine.zig, core/correlation_engine.zig, core/rag_intelligence.zig, core/brain_engine.zig, core/policy_engine.zig, core/policy_signing.zig, shield/src/pep.rs, core/wfp_production.zig, core/forensics_engine.zig, core/replay_engine.zig.

## Gate results

- Zig module gates: 0 pass, 12 fail
  - `core/canonical_event.zig` FAIL
  - `core/flow_engine.zig` FAIL
  - `core/detection_engine.zig` FAIL
  - `core/correlation_engine.zig` FAIL
  - `core/policy_engine.zig` FAIL
  - `core/policy_signing.zig` FAIL
  - `core/wfp_production.zig` FAIL
  - `core/forensics_engine.zig` FAIL
  - `core/replay_engine.zig` FAIL
  - `core/decision_trace.zig` FAIL
  - `core/replayable_security.zig` FAIL
  - `core/authority_review.zig` FAIL
- Pytest scopes (forensics/pep/wfp/policy_signing/ips_xdr): 3 pass, 2 fail
  - forensics FAIL
  - pep PASS
  - wfp FAIL
  - policy_signing PASS
  - ips_xdr PASS
