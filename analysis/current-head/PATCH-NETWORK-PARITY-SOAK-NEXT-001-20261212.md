# PATCH-NETWORK-PARITY-SOAK-NEXT-001 — 2026-12-12

## Declaration

| Field | Value |
|---|---|
| PATCH-ID | PATCH-NETWORK-PARITY-SOAK-NEXT-001 |
| FLOW-ID | FLOW-MAP capture→ingest (npcap/Go nose → queue → detector); driver ring lifecycle |
| TARGET HEAD | bc213cce3a7a033585d4d52ead690e4c8847673b |
| TARGET FILES | `drivers/minifilter/aegis_minifilter_comm.c`, `src/pipeline/packet_callback.zig`, `src/capture/npcap_capture.zig`, `nose/main.go`, `nose/capture.go`, `nose/talkers_live.go`, `ts_policy/tests/zig_enum_parity.test.ts`, `tools/release_candidate.py`, `tools/final_audit.py`, `tests/tools/test_sign_release.py`, `tests/release/test_release_board.py`, `.github/workflows/ci.yml` |
| TARGET SYMBOLS | `AegisRingDestroy`/ring write/read/stats (`aegis_minifilter_comm.c`); `packetCallback` (`packet_callback.zig`); `parsePacket`/`classifyEthernetFrame` (`npcap_capture.zig`); sentinel-timeout handling + delivery counters (`nose`); `verifySums`/`evaluateSignature` (`release_candidate.py`); `_gate` (`final_audit.py`); `test_a_signed_tree_passes_the_release_gate` (`test_sign_release.py`) |
| IN-SCOPE | Issue #50 ring teardown race/UAF; #51 network production parity (decoder wiring, QinQ double-tag, Go nose timeout/counters, enum parity); #52/#53 release-gate depth and coverage reporting; #73 items 1/3/4 |
| OUT-OF-SCOPE | Any host/deployment/soak interaction (Phase 0 forbids installing/loading a different build during window `e5-soak-20261211`); issue #50's unload-drain remainder (SCM-observable drain behavior needs the post-soak window); #72 (needs daemon restart) |

## Motivation

Deep audit 2026-11-27 item #51 found production `packet_callback.zig` carried a
weaker inline Ethernet/IP parser than the tested `packet_decoder.zig` (no VLAN
unwrap, no IPv6 extension walk, no fail-closed truncation). Item #50's ring
teardown left a reader-vs-destroy race. Issue #52 found `verify_sums` recorded
results without independently re-verifying, and the signature gate accepted a
63-hex-digit placeholder. Issue #73 flagged TS/Zig enum drift (EVT-012).

## Flow change

OLD: npcap callback inline byte-offset parser (ethertype at bytes 12–13 only;
VLAN/QinQ and IPv6 extension chains mis-parsed; lenient truncation) → queue.
Go nose: expired reads counted as deliveries; ports/addresses counted
pre-delivery; read errors surfaced only as unexplained talker deltas.

NEW: npcap callback delegates to the fuzz-tested `packet_decoder.zig`
(fail-closed on truncated frames, VLAN/802.1ad unwrap, IPv6 extension walk;
BE identity convention preserved) → queue. `npcap_capture.zig parsePacket`
unwraps up to two VLAN tags (802.1Q + 802.1ad). Go nose treats
`NextErrorTimeoutExpired` as sentinel (no delivery, no error log), counts
`canonical`/`delivered`/`bytesTotal` only after `SendWithPayload` succeeds,
tracks `malformed` and `liveTalkersReadErrors`.

Driver ring: spinlock moved to file-scope `g_RingLock` with a `g_RingActive`
liveness gate; `AegisRingDestroy` marks inactive under the lock BEFORE freeing;
all writers/readers/stats re-validate liveness inside the lock, eliminating
the reader-vs-destroy window.

Release gate: `_gate` re-verifies every SHA256SUMS entry via
`release_candidate.verify_sums(tree)` (fail-closed when absent);
`evaluate_signature` rejects non-64-hex digests; signature test fixtures use a
real 64-hex digest and both tamper directions are pinned.

## Invariant

1. A truncated or malformed frame never reaches the queue with half-filled
   fields (fail-closed), and never panics the capture thread.
2. Ring memory is never read or written after `AegisRingDestroy` frees it
   (all access is inside `g_RingLock` against `g_RingActive`).
3. Expired reads and failed deliveries are never counted as delivered bytes.
4. The release gate's SHA256SUMS check re-verifies digests, never trusts the
   recorded verdict; the signature gate requires a real 64-hex digest.
5. EVT-201 BE identity and `tcp_flags` byte extraction are preserved bit-for-bit
   through the decoder switch.

## Verification (all at the new source commit)

| Check | Result |
|---|---|
| `zig build test --summary all` | 3432/3432 passed (BYTE-ORDER-096 pair updated to complete, untruncated frames per the fail-closed decoder contract) |
| `zig build` (Tier-1 exe) | OK |
| WDK minifilter build | BUILD OK, `aegis_minifilter.sys` SHA-256 `7F3F6F097B135C4E…` |
| `go build` / `go vet` / `go test` | OK / clean / ok |
| `ts_policy` typecheck + `zig_enum_parity.test.ts` | 3/3 |
| `python -m pytest tests/ -m "not host_live"` | 1659 passed, 2 failed — both pre-existing env-only (live daemon pipe: `test_bridge_ipc::test_live_round_trip_when_connected`, `test_harness_integration::test_core_reaches_running_within_startup_timeout`); CI skips them |
| `release_engineering.py --manifest` → `--verify` | 716/716 at source bc213cc (pre-commit); re-recorded at the source commit in the records commit |
| `truth.py verify` | TRUTH_VALID (after records rebaseline) |
| Coverage workflow (`#53`) | CI uploads `coverage.xml` for `tools`+`brain`; thresholds intentionally deferred until first measurement |

## Contract / ABI / Authority / State impact

- CONTRACT: no wire-format change; six-codec CanonicalEvent untouched; the
  decoder preserves the pinned `event_v*` vectors.
- ABI: no IPC/driver IOCTL contract change; ring struct layout unchanged
  (lock/gate are file-scope state, not struct fields).
- AUTHORITY: none — capture-side parsing and driver ring hygiene only; the
  detection-only PEP boundary is untouched.
- STATE: no persisted state migration; guard/report schemas unchanged.

## Rollback

Revert the source commit; ring lock/gate and decoder wiring are single-commit
reversible. The deployed bc213cc bundle is unaffected during the soak window.

## Remaining risk

- #50's SCM-visible unload drain (in-flight ring readers at stop time) is
  mitigated by the liveness gate but only the post-soak E5 window can prove
  the drain behavior on a real host.
- Go nose runtime behavior needs a post-soak live window (ingress soak) to
  move above E3; the current window's verdict remains bound to bc213cc.

## Completion gate

Gate: PASS at E2/E3 (build + full test batteries, WDK compile). Host-level
re-qualification (E5) deliberately deferred to the next soak window by the
owner, per the user-approved plan ("ยังไงก็ต้อง re-soak").
