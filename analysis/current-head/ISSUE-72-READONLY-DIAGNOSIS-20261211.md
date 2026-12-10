# Issue #72 — Read-only shutdown/pipe diagnosis

**Date:** 2026-12-11
**PATCH-ID:** `REC-ISSUE-72-DIAG-001` (records-only; no product source change)
**FLOW-ID:** `CONTROL-001` / daemon lifecycle shutdown
**Target records HEAD:** `6d821751797a4e6d5affacb2afab95b252bb71ba`
**Current build source:** `86b4d2aa32c8efbd4937a07b3d46e4c29029eb86`
**Tracked issue:** [#72 — diagnose reported daemon shutdown timeout and retained control pipe](https://github.com/Supertee003/NIDs_Windows/issues/72)

## Scope and declaration

This is a read-only source/evidence diagnosis. It does not reproduce the failure, operate a service or pipe, inspect or alter the host, change candidate/soak state, or modify product code.

- **Target files/symbols:** `src/daemon.zig` (`RuntimeSupervisor.requestStop`, `shutdown`, Windows main control flow); `src/platform/win32_pipe.zig` (`serveWindowsPipe`, `wakeControlPipe`); `src/platform/win32_service.zig` (`serviceControlHandler`); regression report `PATCH-FINAL-REGRESSION-REPORTING-001-20261211.md`.
- **In scope:** establish source-level shutdown flow, exact report provenance, source-file change relationship, and evidence gaps.
- **Out of scope:** asserting root cause, reproducing on Windows, changing stop semantics, terminating any process, restarting services/drivers, or changing protected soak state.
- **Contract/ABI impact:** none.
- **Authority impact:** none; detection-only/observe-only remains unchanged.
- **State impact:** none to runtime/host.
- **Test/evidence impact:** documentary E1 diagnosis only; no runtime test was run and no evidence level is promoted.

## Provenance and certainty

The regression record states that `AegisNids` did not stop within 90 seconds and that the named control pipe remained owned by PID `3340`. Its metadata identifies target HEAD `78b61d3813ad1a92326d283d4cae03d7315594cc` (2026-12-10 18:00:06 +0700). Current build source is `86b4d2aa32c8efbd4937a07b3d46e4c29029eb86` (2026-12-11 02:20:42 +0700). The three directly relevant source files listed above have no diff between those commits. This makes the recorded control-flow implementation relevant to the current source, but does **not** establish that the timed-out process ran a binary built from `86b4d2a` or identify its binary hash.

The report does not provide PID `3340`'s executable path, command line, parent/child relation, process generation, image hash, handle owner evidence, pipe client identity, blocked thread/operation, worker completion states, or raw trace. It therefore does not prove that PID `3340` was the daemon, does not prove a deadlock, and does not identify a defective worker. Treat the timeout and PID association as a reported observation from the report's run, not a current-source Windows E5 result.

## Current source-level flow

1. **SCM stop path:** `serviceControlHandler` sets `g_stop_requested`, requests bridge shutdown, reports `SERVICE_STOP_PENDING`, then calls `wakeControlPipe()`.
2. **Pipe wake path:** `wakeControlPipe()` opens the control endpoint synchronously and immediately closes the client handle. It is intended to release a server blocked in `ConnectNamedPipe`; its effect against a server already blocked in a client's incomplete request or response drain is not demonstrated by repository tests or host evidence reviewed here.
3. **Control server path:** `serveWindowsPipe()` creates a single-instance message-mode `PIPE_WAIT` endpoint, then synchronously calls `ConnectNamedPipe`, `ReadFile`, and `FlushFileBuffers`. It flushes a response before disconnecting the client. The server loop runs on the daemon's main thread. Once the loop returns, `runDaemon()` calls `supervisor.requestStop()`.
4. **Join path:** the supervisor's deferred `shutdown()` requests stop and then performs sequential, unbounded joins. It joins registry, host network, pipe monitor, FIM, and ETW before terminating the Go Nose child; it then joins the Nose supervisor/readers, WFP/lifecycle/minifilter/direct-capture/sensor/pipeline workers and finally shuts down the SIEM forwarder. `STOPPED` is published only after those joins.

## Candidate blocking points (hypotheses only)

- A client connected to the single-instance control pipe but not completing a message can leave synchronous `ReadFile` waiting; the service wake client cannot be assumed to dislodge an already connected client.
- `FlushFileBuffers` may wait for the connected client to consume the response before the server disconnects. A client that does not read may therefore delay the control loop's exit.
- Any worker whose loop or underlying native/pipe I/O does not observe the stop request can block its `join()`. The source has no per-join timeout or diagnostic identifying which join is pending.
- Because the Go child is terminated only after several earlier joins, a stall in an earlier worker could prevent reaching that termination step.

These are source-derived test targets, not findings about the observed PID or the actual cause. No one hypothesis should be selected for a code fix without runtime thread/handle evidence or a deterministic reproducer.

## Required evidence to resolve #72

On a separately authorized, non-overlapping Windows window, preserve an exact run identity: source commit, executable path and SHA-256, process PID and generation/start identity, service/console mode, OS build, and raw logs. At timeout, collect process tree and pipe-owner/client identity, thread stacks or wait chains, service status/checkpoint, control client state, and each worker's stop/completion state. Use controlled cases for idle `ConnectNamedPipe`, a client that connects but sends no complete frame, a client that does not read a response, ordinary stop, and repeated stop. First establish which operation/worker fails to make progress; then specify bounded cancellation, handle cleanup, and STOPPING-to-STOPPED invariants before a source patch.

Repository-only deterministic tests may probe these blocking cases using isolated temporary/test endpoints, but they cannot establish Windows service/driver E5 qualification or identify a production-host process.

## Completion record

- **Files changed:** this new records-only diagnosis note.
- **Old flow → new flow:** no runtime flow changed; the shutdown sequence and unproven blocking hypotheses are documented separately.
- **Invariant:** no root cause or current-source host proof is claimed without evidence; no protected host/soak action occurred.
- **Build/test result:** no build or tests run; `python tools/truth.py verify` is required after recording.
- **Windows result:** none; no host operation.
- **Evidence level:** E1 source/document inspection only.
- **Evidence artifacts:** cited regression report and current source files; no raw process/pipe/thread artifact was available in the reviewed record.
- **Issue update:** [read-only diagnosis comment](https://github.com/Supertee003/NIDs_Windows/issues/72#issuecomment-7599779085); issue remains OPEN.
- **Rollback:** revert this records-only file as one unit.
- **Remaining risk:** shutdown may still block; exact deployed identity and blocking operation are unknown.
- **Open blockers:** obtain an authorized, non-overlapping Windows reproduction and raw evidence; diagnose before source modifications.
- **Completion gate:** diagnosis remains **OPEN**; issue #72 must not be closed and Phase 4 remains **OPEN**.


## Supplemental isolated Win32 API probes (2026-12-11)

These bounded experiments were run after the source-only diagnosis. They used unique temporary named-pipe names and did not open `aegis_control`, contact an installed service, alter a binary, load a driver, or change soak state.

- **Idle connected-client pattern:** a one-instance synchronous message pipe accepted a client that sent no request. A second open, modeling the current wake-client strategy, returned Win32 error `231` (`ERROR_PIPE_BUSY`), while the server remained blocked in synchronous `ReadFile`. This reproduces the *pipe pattern* and demonstrates that a second client cannot wake that already-connected read. It does not identify PID 3340's executable, prove that the reported run had this client state, or establish the historical timeout's root cause.
- **Cancellation API probe:** a separate child-process harness used a unique pipe and a hard 5-second parent timeout. `CancelSynchronousIo` returned success for the server thread; the pending read completed with Win32 error `995` (`ERROR_OPERATION_ABORTED`), and the server thread exited within 1 second. This establishes only that the Win32 API can cancel the harness's synchronous read. It does not test AEGIS production code, cancellation races, handle lifetime/rights in the service path, `ConnectNamedPipe`, `FlushFileBuffers`, response delivery, or worker joins. It is a design lead, not a fix or product evidence promotion.
- **`DisconnectNamedPipe` probe:** the cross-thread attempt did not return within the harness's 20-second bound and the harness process was stopped. No completion or cancellation semantics are inferred from that attempt; do not repeat it without a process-level hard timeout.

Microsoft API documentation reviewed for this probe states that `CancelSynchronousIo` targets synchronous I/O issued by a specified thread and requires a thread handle with `THREAD_TERMINATE`; cancellation is asynchronous and completion must still be observed. `DisconnectNamedPipe` may discard unread data, while `FlushFileBuffers` waits for the client to consume written data. Therefore any production change must preserve response-drain semantics and prove safe stop races, thread-handle lifetime, cancellation completion/error handling, and cleanup with a regression seam exercising the production helper/path. The isolated probe alone is not sufficient to implement or close that slice.

**Evidence disposition:** supplementary standalone Win32 API behavior only; no AEGIS product E2/E3/E5 promotion. The original diagnosis remains E1, issue #72 remains OPEN, Phase 4 remains OPEN, and release remains NOT SHIPPABLE. No source code, machine maps, host state, candidate, signing material, or owner-maintained soak/T20 record was changed.
