# Phase 6 Windows E5 Qualification Matrix

**Document ID:** `PHASE-6-E5-QUALIFICATION-MATRIX-20261211`

**Prepared:** 2026-12-11

**Repository records HEAD at preparation:** `b8ae830950218e6c3abb3594dd118a4dcec36e6f`

**Build source:** `bc213cce3a7a033585d4d52ead690e4c8847673b`

**Disposition:** EXECUTED 2026-12-11 — see [`PATCH-PHASE-6-E5-WINDOWS-20261211.md`](PATCH-PHASE-6-E5-WINDOWS-20261211.md). Rows E5-01..E5-17 have current-source E5 artifacts (E5-04 with the discovered unload-ordering contract); E5-18 rollback re-execution, E5-19 uninstall/cleanup and E5-21 browser proof remain NOT_PROVEN and require separate authorized windows. Phase 7 signing and Phase 8 soak remain owner-gated.

## Purpose and boundary

This matrix is the execution contract for a future authorized Windows qualification window. It does not qualify the current source, the protected host, a release candidate, or the final soak. Every executed row must identify the exact source commit, package digest, OS/build, privilege level, tool versions, command transcript, raw output paths, and final disposition.

The product scope remains detection-only / observe-only. No row authorizes prevention, persistent blocking, host-effect policy, or a change to the WFP enforcement posture. Any unexpected host effect, ABI mismatch, silent event loss, policy bypass, driver contract mismatch, or lifecycle race is a stop-the-line result.

The current protected-host rule remains in force: do not install, load, unload, restart, replace, or otherwise mutate the deployed candidate while an owner-controlled soak or qualification window is active. The owner must explicitly open and identify the target host window before execution.

## Preconditions before opening the host window

- The owner confirms that the protected/previous soak window is closed or explicitly permits the new window.
- The candidate bundle is rebuilt from the declared build source and its manifest includes every shipped byte and SHA-256 digest.
- Owner-held signing material is available outside the repository; private keys must not be copied into chat or committed.
- The OS version/build, architecture, Secure Boot state, administrator context, available rollback image, and restore path are recorded.
- The exact package is staged outside the running candidate's installation path.
- A read-only baseline captures service state, driver state, installed files, hashes, event counters, forensic sink state, and process generations.
- A stop/restore decision owner and a maximum change window are named before the first mutation.

## Evidence rules

A row is `PASS` only when its raw artifact exists, is parseable, names the tested candidate digest, and proves the stated invariant. A source test or build result alone is E2 and cannot promote a row to E5. A failed, interrupted, or incomplete row is `FAIL`, `VOID`, or `NOT_PROVEN`; it must not be silently omitted. Historical artifacts for another source or installed bundle do not satisfy current-source rows.

Recommended artifact layout:

```text
admin-evidence/phase6-e5-<date>/
  window.json
  baseline/
  package/
  drivers/
  dlls/
  sensors/
  lifecycle/
  permissions/
  persistence/
  upgrade-rollback/
  closeout.md
```

Each raw artifact should include: UTC timestamp, row ID, command, exit code, source/build identity, artifact digest, host identity, privilege, and whether host restoration completed.

## Qualification rows

| Row | Capability | Procedure / invariant | Required evidence | Gate |
|---|---|---|---|---|
| E5-01 | Clean baseline | Capture host and deployed-candidate baseline before any change. No unexplained service, driver, file, task, or process mutation. | Signed baseline JSON, hashes, service/driver/task inventory, OS/build record | PASS required before mutation |
| E5-02 | Package identity | Verify package manifest, source commit, all artifact hashes, signer/catalog metadata, and expected install paths. | Manifest verification transcript and digest report | PASS |
| E5-03 | WFP driver install | Install the signed WFP driver package on the qualification host. Observe-only posture must remain unchanged. | Install transcript, SCM/driver state, signature verification, event log excerpt | PASS or explicit supported limitation |
| E5-04 | WFP driver load/unload | Load, inspect, unload, and confirm cleanup. No orphan callout, stale provider-owned filter, leaked service state, or unexpected host effect. | Before/after driver state, WFP inventory, unload transcript, cleanup proof | PASS; issue #50 remains open until this row passes |
| E5-05 | Minifilter install/load | Install and load the signed minifilter. Confirm altitude, instance, communication port, and expected access permissions. | `fltmc`/service state, signature, port state, event log | PASS |
| E5-06 | Minifilter unload/teardown | Exercise orderly disconnect and unload. Confirm client-port/server-port teardown, callback removal, ring cleanup, and no stuck unload. | Timed unload transcript, port state, process/handle evidence, repeat result | PASS; issue #50 remains open until this row passes |
| E5-07 | Native DLL loading | Load ETW, FIM, and WFP user-mode DLLs through the canonical path. Verify exports, architecture, dependencies, and error mapping. | Loader/ABI harness output, dependency report, DLL hashes | PASS |
| E5-08 | ETW ingress | Start the canonical ETW path and generate controlled process/file/registry telemetry. Verify source identity and bounded queue behavior. | Raw event samples, counters, source IDs, loss accounting | PASS |
| E5-09 | FIM/minifilter ingress | Generate controlled file activity and verify canonical event admission, attribution, persistence, and shutdown behavior. | Event/forensic records, source identity, counters, raw sensor log | PASS |
| E5-10 | WFP telemetry ingress | Generate a controlled observe-only network event. Verify event capture without asserting host blocking or mutation. | Packet/event evidence, WFP state, no-blocking proof, loss/duplicate counters | PASS |
| E5-11 | Go Nose ingress | Run the supported capture path with a bounded positive and negative control. Verify reconnect/stop behavior and canonical event handoff. | Capture transcript, event samples, counters, shutdown transcript | PASS |
| E5-12 | Cross-layer golden path | Prove sensor ingress → Zig admission → detection/correlation → forensic receipt → CLI/dashboard retrieval. | Correlated IDs, receipt verification, CLI/dashboard output, raw bundle | PASS |
| E5-13 | Permission negatives | Run non-admin and restricted-user cases. Verify safe refusal, honest status, and no privilege bypass. | Identity/ACL record, command output, expected error assertions | PASS |
| E5-14 | Disconnect/reconnect | Interrupt sensor or consumer connections and recover within declared bounds. No silent loss or stale READY state. | Timeline, reconnect counters, health transitions, loss accounting | PASS |
| E5-15 | Shutdown/lifecycle | Start and stop the canonical runtime repeatedly. Verify bounded joins, control-pipe behavior, no orphan processes, and no deadlock. Issue #72 must be diagnosed rather than bypassed. | Repeated lifecycle transcript, process tree, timeout evidence, issue disposition | PASS or explicit blocker |
| E5-16 | Persistence/rotation | Fill the forensic sink within safe test limits. Verify rotation, CRC/hash verification, restart/read, retention, and corruption handling. | Sink inventory, verification output, rotation records, corruption negative test | PASS |
| E5-17 | Upgrade | Upgrade from the approved prior package to the current-source signed package without losing configuration or forensic integrity. | Before/after manifest, migration transcript, hashes, health and receipt checks | PASS |
| E5-18 | Rollback | Restore the prior approved package after upgrade and verify service/driver/sink state. | Rollback transcript, hashes, health, forensic verification | PASS |
| E5-19 | Uninstall/cleanup | Remove the candidate using the supported uninstall path. Verify drivers, services, files, tasks, ACLs, and temporary state are cleaned or explicitly retained. | Post-uninstall inventory, cleanup report, restore proof | PASS |
| E5-20 | Reinstall/recovery | Reinstall only if required by the declared matrix. Verify the host returns to the documented supported state. | Reinstall transcript, final inventory, health and evidence checks | PASS |
| E5-21 | Browser/operator proof | Exercise the supported browser workflow with current-source status and security/authorization assertions. No unsupported mutation is inferred from a visible screen. | Browser proof artifact, request/response evidence, issue #65 disposition | PASS or accepted limitation |
| E5-22 | Final host closeout | Restore the host to the agreed state, compare final baseline, classify every row, and seal the evidence bundle. | Final diff, closeout, owner sign-off, row ledger | PASS before release engineering |

## Stop conditions

Stop immediately and preserve raw artifacts if any of the following occurs: unexpected prevention/blocking behavior, unsigned or mismatched binary, ABI mismatch, driver load/unload hang, stale kernel object, leaked handle or process, silent event loss, forensic verification failure, unauthorized privilege escalation, service recovery loop, uncontrolled disk growth, or divergence between CLI/dashboard and canonical runtime state.

A stop condition does not justify an in-place workaround during the same window. Record the failure, restore the host if safe, open or update the relevant issue, and do not promote later rows until the owner approves a new attempt.

## Completion rule

Phase 6 remains `PARTIAL` until all required rows for the declared supported Windows matrix have current-source E5 artifacts. A successful build, signature, or isolated repository test cannot close Phase 6. Phase 7 may consume the qualified artifacts only after the owner-held signing and package/provenance gates pass. Phase 8 remains the final exact-signed-candidate soak and must not be started from this matrix alone.

## Current repository evidence boundary

As of this document, current-source builds are recorded in `analysis/current-head/PATCH-PHASE-6-BUILD-PREFLIGHT-001-20261211.md` and commit `b8ae830`. Both kernel drivers compile successfully, but no driver signing, installation, load/unload, sensor ingress, upgrade/rollback/uninstall, browser proof, or Windows E5 execution is claimed by this document.
