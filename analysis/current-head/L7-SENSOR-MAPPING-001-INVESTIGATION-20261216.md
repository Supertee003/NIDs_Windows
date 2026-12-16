# L7-SENSOR-MAPPING-001 — Investigation record (P1, open)

**Build source:** `9c7ff59` · **Live bundle:** 02f1f19c (30-rule config) · **Date:** 2026-12-16
**Symptom:** L7 payload rules (R9059 `<script>`, R9064 `;whoami`, R0088 `/etc/passwd`) do not fire on live wire traffic, while L4 metadata rules (R9112 PROTO:TCP, R9100 LEN:20) and deep-offset Windows-path rules (R1001 on SMB frames) DO fire.

## What was tested live (2026-12-16)

| Probe | Result | Rules out |
|---|---|---|
| Real outbound HTTP:80 `GET /?q=<script>alert(1)</script>` (raw socket to example.com) | captured ✓ (packets_captured delta +14), **no R9059 fire** | capture BPF/snaplen (65535, `ip or ip6` filter — passes) |
| Same probe twice (encoded + raw bytes) | same result | URL-encoding artifact |
| L7 fixtures via sensor pipe (elevated, 9/9 sent) | no detections from them | sensor-pipe is a verification-only lane, not a detection lane (recorded in complete-100 transcript) |
| Golden-path E2 test (CI, every run) | **R9059 FIRES** through queue+processor+forensics | pipeline logic (queue, layered AC, matcher gate) |
| November E5 re-measurement (RULE-LAYER-SCOPE-001) | **R9059 FIRED** on an injected mixed frame | layered-automaton selection |

## Layers ruled out (each with evidence)
1. **Capture** — BPF `(ip or ip6)…` passes the packet; snaplen 65535; delta counter moves on my traffic.
2. **Payload transport** — Go v3 lane attaches raw frame bytes bounded 1024 with `PAYLOAD_PRESENT` + CRC (`nose/capture.go` captureAttachment).
3. **Queue plumbing** — `pushEventFull` copies attached bytes and sets `payload_len = bytes present` (full frame); matcher slice `qe.payload[0..qe.payload_len]` therefore contains the frame incl. `<script>` at offset ~60.
4. **Automaton build** — `ruleLayer()` maps `"L7"` → `.network` (default); unit test pins `network.matchFirst("GET /?q=<script>…")` fires with R9059's hash.
5. **Matcher gate** — `payload_len > 0` holds; `resolveRuleAutomaton` layered swap correct (g_layer_ac[0] = network AC).

## Remaining suspect (next cycle's first instrument)
The live delta must be in the **actual bytes reaching the AC on the live wire path** — i.e., whether the frames delivered by the DEPLOYED nose→pipe lane on THIS host carry the payload lane at all (e.g., payload-present frames vs metadata-only frames ratio). Next-cycle plan:
1. Instrument: add a payload-present counter on the Zig v3 decode path (per-source), surface in `queue`/`diagnose`.
2. Reproduce: controlled loopback-lab harness sending a known frame through the REAL nose process and asserting the R9059 forensic row.
3. Fix whatever the instrument indicts (nose attachment config / Zig decode), ship as the next src patch + fresh 24h window (per the one-cycle doctrine).

## Scorecard impact
Detection stays 17/20 until a live wire fire of an L7 rule is recorded in the forensic log (the honest bar set by docs/detection/DETECTION_ACCURACY_REPORT.md). Nothing here is claimed.
