# LIM-REASSEMBLY-001 — payload reassembly limitation record

**PATCH-ID:** `LIM-REASSEMBLY-001`
**FLOW-ID:** `DETECTION-L7-PAYLOAD`
**TARGET HEAD:** `011108f`
**FINAL HEAD:** recorded by the commit titled `PATCH-ID: METR-PROV-001-20261203`

## Problem

The status matrix carried "payload reassembly" as an *explicit scope
limitation* in prose, but nothing in the tree pinned it. Three different
statements existed in three places — the WFP module header, the Nose v3
envelope, and a rule document — with no test connecting them, and
`src/capture/stream_reassembly.zig` sat in the tree unimported by any production
module. A reader could reasonably (and wrongly) assume "payload bytes present"
meant "stream reconstructed".

## What was recorded

`docs/PAYLOAD_REASSEMBLY_LIMITATION.md` now states, in one place:

| Path | Bound | Completeness signal | Reassembly |
|---|---|---|---|
| Nose (Go) | 1024 bytes per canonical event | wire v3 envelope: `PayloadUnavailable` / `PayloadComplete` / `PayloadTruncated` / `PayloadMetadataOnly`, plus `OriginalLen` and CRC32 | none |
| WFP ring | 4096 bytes per record | **none** — `payload_length` only, no truncated bit | none |

The WFP asymmetry is the important honest finding: a clamped 4096-byte copy is
indistinguishable from a genuinely complete 4096-byte payload, because the frozen
48-byte header has no completeness bit. IPv6 records lose another 32 bytes to the
identity sidecar. The document lists what therefore cannot be detected
(cross-segment patterns, out-of-order/retransmit assembly, overlapping-segment
evasion, encrypted payload, bodies past the bound) and what would be needed to
close it (a spare `flags` bit in the header + driver rebuild/re-sign/soak, or a
fully wired reassembly module with memory/timeout/loss evidence).

## Pins

`tests/security/test_payload_reassembly_limitation.py` (5 tests):

1. `AEGIS_MAX_PAYLOAD_SIZE` is exactly `4096` in `drivers/wfp_callout/aegis_wfp.h`.
2. Nose keeps `EventV3MaxPayload = 1024` and all four completeness values.
3. `src/capture/wfp_telemetry.zig` still states that it performs no stream
   reassembly **and** does not reference `stream_reassembly`.
4. `stream_reassembly` is referenced only by `src/all_tests.zig` and its wrapper
   test — i.e. it is test-only.
5. The limitation document states both bounds, the module path and the missing
   completeness signal.

A change that wires the module in, moves a bound, or drops the statement fails
the suite before it can ship.

## Verification evidence

- `python -m pytest tests/security/test_payload_reassembly_limitation.py -q`:
  **5 passed**.
- The pins read the real headers and sources; no fixture mirrors the constants.
- Zig source was not changed by this record; the last full run at this tree is
  `zig build test --summary all` (fresh cache) **3345/3355 passed, 10 skipped,
  8/8 steps**.

## Evidence level and boundary

**E2** (documentation and constant pins). No host stimulus was run, so no claim
is made about how often the WFP bound is hit in live traffic — that needs a
capture window and is listed as the remaining measurement gap.

## Invariants

- The 4096 and 1024 bounds are pinned, not merely documented.
- `stream_reassembly.zig` stays off the production path until a complete slice
  with memory/timeout/loss evidence lands.
- No rule description may claim cross-segment matching.

## Rollback and remaining risk

Rollback is the document plus the test file; no product behaviour changed.
Remaining risk: the WFP payload remains bounded **and unlabeled** — consumers
cannot tell a truncated copy from a complete one until the header gains a
completeness bit, which requires a driver rebuild and a new soak.
