# PATCH-CONTROLPIPE-BOUNDED-STOP-001 — 2026-12-12

## Declaration

| Field | Value |
|---|---|
| PATCH-ID | PATCH-CONTROLPIPE-BOUNDED-STOP-001 |
| FLOW-ID | daemon lifecycle: SCM STOP → control-pipe server release → worker joins → STOPPED |
| TARGET HEAD | cce04cee0b435dd46862a4861e9fba7eda6a9ecf |
| TARGET FILES | `src/platform/win32_pipe.zig`, `src/platform/win32_service.zig`, `src/daemon.zig` |
| TARGET SYMBOLS | `serveWindowsPipe` (split: create + `controlPipeLoop`), new `runControlServerSupervised`/`waitForServerRelease`/`registerControlServerHandle`/`abortControlServerPipe`, `serviceControlHandler` |
| IN-SCOPE | Issue #72 required resolutions 3–4: bounded stop invariants, STOPPING→STOPPED postcondition, pipe release, repeated stop, stalled client |
| OUT-OF-SCOPE | Overlapped-I/O rewrite of the control pipe (larger blast radius: handler_registry chunked WriteFile framing); Go-nose/nose-reader join analysis (bounded on their own flags); E5 qualification of the fix (needs the next soak window — the fix binary is not the deployed one) |

## Root cause (reproduced live)

The old shutdown had two unbounded-wait layers, both removed:

1. **Worker joins were unbounded.** `RuntimeSupervisor.shutdown` called
   `std.Thread.join()` on every worker. Any worker parked in an uncancelable
   synchronous syscall — a stalled named-pipe client (`ReadFile` never
   completes on a message-mode pipe; `FlushFileBuffers` waits for a client
   that never reads), or a blocking device read — held STOPPED hostage. The
   deployed bc213cc binary reproduced exactly this: `sc stop AegisNids` left
   the service `Running` at 90.2 s with 18 threads parked at CPU ≈ 0. No
   cross-thread signal reliably cancels synchronous I/O on a non-overlapped
   handle (`CancelIoEx` included — proven ineffective by a deterministic
   test in this patch).
2. **The control-pipe serve loop ran on the SCM main thread**, so even the
   loop's own park blocked the shutdown owner from ever reaching the join
   sequence; `wakeControlPipe` only unblocks an IDLE `ConnectNamedPipe`.

The reported record (86b4d2a: no stop in 90 s, control pipe owned by PID
3340) matches both layers: the wedged process keeps the pipe instance alive
for as long as it lives.

## Reproduction (2026-12-12 ~17:40 local, deployed bc213cc bundle)

1. `sc.exe stop AegisNids` → **still `Running` after 90.2 s**; `aegis_nids.exe`
   PID 20492 alive with 18 threads at CPU ≈ 0 (parked in blocking syscalls).
2. `\\.\pipe\aegis_control` still **connectable** — the pipe instance was
   still owned by the live wedged PID (a released pipe answers FILE_NOT_FOUND).
3. Recovery: `Stop-Process -Force` + `sc.exe start` → 4/4 services RUNNING,
   soak checker functional. The window `e5-soak-20261211` was already
   FAIL-latched (voided by the 06:29 host reboot), so no live evidence was
   damaged by the restart.

## Fix (invariants)

1. **No shutdown step waits unboundedly on a thread parked in an uncancelable
   synchronous syscall.** Every RuntimeSupervisor worker join is bounded
   (`joinBounded`, 4 s per worker; 13 workers ≈ 52 s worst case, inside the
   SCM's 90 s). A released worker is joined normally; a wedged one is
   DETACHED with an honest WARN **naming the worker** — the next window's
   log names the exact wedge point; the OS reclaims everything at process
   exit, which follows immediately.
2. **The control-pipe serve loop runs on its own thread** with a 5 s release
   budget (`runControlServerSupervised`); the main thread is always free to
   run the bounded shutdown. Create failure still exits fast (GAP-020): the
   child's `error.ControlPipeCreateFailed` is relayed through an atomic and
   re-raised so `daemon.zig` keeps its exit(1) behavior.
3. **Loop hygiene on stop**: the flush before disconnect is skipped when stop
   is already requested; a stop-requested ReadFile failure breaks instead of
   logging a fault; `abortControlServerPipe()` (CancelIoEx, idempotent, safe
   before registration/repeat) is called from the SCM handler as
   belt-and-braces.
4. **Repeated stop** is a safe no-op (invalid-handle CancelIoEx harmlessly
   fails; flags are sticky; detached threads free themselves on exit).

Documented tradeoff: during abandonment an in-flight request may get no
response — the client observes a broken pipe, the honest outcome for a
service that is going away. No enforcement/authority surface is touched.

## Tests (deterministic, no SCM service needed)

- `bounded stop: silent client disconnect releases the parked server loop`
  — real local message pipe, real `controlPipeLoop` thread; client connects
  and sends nothing (server parks in ReadFile — the reported stall); client
  disconnect + stop flag → loop exits bounded (≤5 s), join succeeds.
- `bounded stop: supervisor abandons a wedged server after the budget` —
  the bounded wait gives up on a never-released server instead of hanging,
  and reports joinable when the flag arrives.
- `bounded stop: abort is idempotent and safe without a live server` —
  repeated/early/invalid-handle aborts never crash.

`zig build test` 3435/3435.

## Windows result

- Reproduction on the DEPLOYED bc213cc binary: FAIL to stop in 90.2 s (above).
- **Postconditions proven on the FIXED binary (source 44d8c01, deployed
  bundle 2026-12-13 00:46, deploy evidence
  admin-evidence/e5-soak-20261212/deploy-bundle-20261213-004559/deploy.json,
  proof stop-proof-20261212.json):**
  - Round 1: `sc stop AegisNids` STOPPED in **3.1 s** (round-1 deploy binary)
  - Round 2: STOPPED in **4.6 s**; pipe probe after stop: win32 error 2 —
    **RELEASED** (no instance); service restarted to RUNNING both rounds
  - Round 2 deploy (00:46) ran the FIXED supervised-wait binary
    (aegis_nids.exe 04FF9F6C…) — daemon served, survived stop/start cycles,
    and stayed RUNNING after the proof (first monitor pass IN_PROGRESS,
    0 problems at 00:55).
  - First deploy attempt (22:59) exposed a wrapper bug — the supervised
    wait abandoned a HEALTHY server after the budget and shut the daemon
    down at start; fixed (budget applies only once stop is requested) and
    pinned by the healthy-server regression test.

The reported failure record stands as a faithful observation of the old
binary; the fix is proven at the SCM level on the deployed current source.

## Rollback

Revert the three-file source commit; the deployed bundle is unaffected.

## Completion gate

E2/E3 PASS (deterministic tests + full suite). Host-level E5 proof of the
fixed binary deferred to the next soak window. Release stays NOT SHIPPABLE;
`soak_24h` OPEN.
