# STOP-THE-LINE INVESTIGATION — EVENT IDENTITY — 2026-12-08

**TRACKING:** GitHub issue [#58](https://github.com/Supertee003/NIDs_Windows/issues/58)
**PATCH-ID:** NOT ASSIGNED — implementation blocked on identity authority decision
**FLOW-ID:** event-admission-to-forensic-record
**TARGET HEAD:** `ff1a33e90bd5d0545fa7b9511053d1261e5bd236` (records); build source `a03cc3f8f059537f259283471452b2fa59eecd34`
**INVESTIGATION TARGET:** `src/pipeline/event_queue.zig`, `src/pipeline/event_processor.zig`, `src/pipeline/telemetry_threads.zig`, `src/pipeline/packet_callback.zig`, `src/contract/event.zig`, `src/capture/producer_identity.zig`, `nose/`
**IN-SCOPE:** Trace zero IDs from production producers to forensic persistence; determine all ID authorities and correlation keys; define a single invariant before implementation.
**OUT-OF-SCOPE:** Source changes, wire layout changes, runtime deployment, Windows host operations, soak, or unrelated features.
**CONTRACT IMPACT:** Unresolved. The frozen schema says event IDs are unique, but current producers use multiple independent counters and Nose also carries producer identity.
**ABI IMPACT:** None observed.
**AUTHORITY IMPACT:** STOP-THE-LINE: duplicate identity authorities may create collisions if a local fallback counter is added without resolving the system contract.
**STATE IMPACT:** No repository source change remains; runtime/host state untouched.
**TEST IMPACT:** `zig build test` returned exit 0 with an experimental fallback present, then that fallback was reverted. This result is not current-source fix evidence.
**EVIDENCE IMPACT:** The live log sample and source-path findings are diagnostic only. No updated truth maps are claimed.

## Observed flow and open invariant

FIM/Registry create default-zero `IpcEvent`s and pass them to `pushEvent`; the Npcap callback reads a packet counter that begins at zero, so first-event ordering must be confirmed. `pushEventFull` publishes the supplied ID unchanged; the event processor writes it into evidence/alert rows. Its zero check applies only to XDR receipt creation, not general event admission. A C++ adapter also leaves the wire ID zero, but its current runtime reachability was not established. Separately, Zig, ETW/host telemetry, Npcap, and Go Nose use independent identity sources. A fallback assignment may turn zero into duplicate IDs; choose the key and minting authority before implementation.

## Finding / disposition

Stop-line finding recorded in [issue #58](https://github.com/Supertee003/NIDs_Windows/issues/58), with the investigation update at [comment 7516651696](https://github.com/Supertee003/NIDs_Windows/issues/58#issuecomment-7516651696). Source work remains blocked until identity semantics, producer reachability, and collision handling have an evidence-backed contract.
