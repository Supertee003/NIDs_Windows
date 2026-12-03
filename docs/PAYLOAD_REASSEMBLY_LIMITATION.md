# Payload reassembly — scope limitation (LIM-REASSEMBLY-001)

**Status:** explicit limitation, not a defect and not a promise
**Build source at record time:** `0f290e1`
**Pinned by:** `tests/security/test_payload_reassembly_limitation.py`

This document states what AEGIS actually does with payload bytes on each
capture path, what it does **not** do, and what would have to change for a
"stream reassembly" claim to become true. It exists so that no report, dashboard
or rule description can quietly read "payload seen" as "stream reassembled".

## 1. Two paths, two different bounds

| Path | Per-unit payload bound | Completeness signal | Reassembly |
|---|---|---|---|
| Nose (Go) → named pipe → Zig | **1024 bytes** per canonical event (`EventV3MaxPayload`) | **Yes** — wire v3 envelope carries `PayloadUnavailable` (0), `PayloadComplete` (1), `PayloadTruncated` (2), `PayloadMetadataOnly` (3), plus `OriginalLen` and a CRC32 over the copied bytes | No |
| WFP kernel ring → Zig | **4096 bytes** per record (`AEGIS_MAX_PAYLOAD_SIZE`) | **No** — the 48-byte header carries `payload_length` but no truncated/complete bit | No |

The WFP bound is a hard constant in `drivers/wfp_callout/aegis_wfp.h`. The
driver copies at most 4096 bytes per record; the reader rejects any record whose
`payload_length` exceeds that bound as a ring-alignment fault. A copy clamped to
4096 bytes is therefore indistinguishable at the header level from a payload
that happened to be exactly 4096 bytes. That is the honest gap: **WFP payload is
bounded and unlabeled**, while Nose payload is bounded and labeled.

IPv6 records shrink the WFP body budget by the 32-byte identity sidecar
(`AEGIS_V6_SIDECAR_SIZE`), so the L7 body for a v6 record is at most
4096 − 32 bytes.

## 2. What "no reassembly" means concretely

For both paths, each event carries bytes from **one** capture unit — one Nose
frame or one WFP record. Consequently:

- A pattern split across two TCP segments does not match, even when the bytes
  are adjacent in the stream.
- Out-of-order and retransmitted segments are not reordered or de-duplicated
  into a stream before matching.
- Overlapping-segment evasion is not modeled.
- Encrypted payload (TLS, QUIC, SSH) is never decrypted; only the ciphertext is
  visible, so content rules cannot match inside it.
- Large request/response bodies are truncated at the bound above, so a pattern
  past 1024 bytes (Nose) or past the WFP body budget is invisible.

`src/capture/stream_reassembly.zig` exists in the tree, but it is imported only
by `src/tests/capture/stream_reassembly.zig` and the test aggregator
`src/all_tests.zig`. It is **not** on the production path, and
`src/capture/wfp_telemetry.zig` does not reference it. A test pins both facts:
wiring the module in without updating this record fails the build.

## 3. What is safe to claim today

- "AEGIS inspects a bounded payload window per capture unit on both paths."
- "Nose labels each payload as unavailable, complete, truncated or
  metadata-only."
- "WFP payload is bounded to 4096 bytes per record and is unlabeled beyond
  `payload_length`."

What is **not** safe to claim: "AEGIS inspects full request/response bodies",
"AEGIS reconstructs TCP streams", or "AEGIS detects patterns that span
segments".

## 4. What would close this limitation

Any one of these, each with its own evidence:

1. **Label the WFP bound.** Add a payload-completeness flag to the frozen
   48-byte header (a spare `flags` bit), set it when the copy was clamped, parse
   it in `src/capture/wfp_telemetry.zig`, and carry it into the canonical event.
   This requires a driver rebuild, re-sign and soak window; it cannot be closed
   by a Zig-only change.
2. **Wire real stream reassembly.** Put `stream_reassembly.zig` on the
   production path with memory bounds, idle/flush timeouts, out-of-order and
   overlap policy, and loss accounting — then measure it on a host.
3. **Declare the limitation permanent** for the product and remove any rule or
   document that assumes cross-segment matching.

Until one of those lands with evidence, this file is the authoritative statement
of the limitation.

## 5. Related records

- `docs/DETECTION_VALIDATION.md` — per-rule proof levels; L7 rules are mostly
  E1 (synthetic fixture) and none claim reassembled streams.
- `src/capture/wfp_telemetry.zig` module header — states the bounded copy and
  that the loop performs no L7 matching itself.
- `nose/canonical.go` — the v3 envelope and its completeness vocabulary.
