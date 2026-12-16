# L7-SENSOR-MAPPING-001 — RESOLVED (2026-12-16)

**Build source:** `9c7ff59` · **Live bundle:** 02f1f19c (30-rule config) · **Status: NO MAPPING BUG — live L7 detection PROVEN at E5**

## Resolution
The L7 rules **DO fire on live wire traffic**. The "missing fire" was an
investigator error, not a product defect: the forensic log stores rule ids as
FNV-1a hashes (`"rule":"4009890390"`), and the earlier probes grepped rule
names (`R9059`) and a wrong quoted-number format — both false negatives.

## Live wire proof (forensic chain verified, host_effect none)
```
grep 4009890390 D:/AEGIS/logs/aegis_core.ndjson →
{"event":"signature_match","rule":"4009890390","src_ip":"<host v6>",
 "dst_ip":"2606:4700:…ac42:93f3","src_port":49162,"payload_len":158,
 "policy":"block","source_event_id":2755505,"runtime_id":"3f4db03a…"}   ← raw HTTP probe #1
{"event":"signature_match","rule":"4009890390",…,"src_port":57260,
 "payload_len":158,"source_event_id":2766345,…}                          ← raw HTTP probe #2
```
`source_event_id 2766345` is the exact capture of the agent's raw-socket HTTP
request (`GET /?q=<script>alert(1)</script>` to example.com — inert text,
200 OK). Both rows: `enforcement_status: observed`, `host_effect_confirmed:
false` — detection-only invariant held.

## What the earlier confusion taught (recorded for the matrix)
1. R9059 was ALWAYS in the network automaton (`ruleLayer()` default maps L7 →
   network); no source-mapping work was ever needed.
2. The sensor-pipe fixture lane is verification-only (no detection verdicts) —
   the E5 host-path proof must come from REAL wire traffic (as FP-1's original
   re-measurement did).
3. Forensic-log queries must go through FNV hashes, never rule-name strings —
   add a hash lookup helper to the operator docs (USER_GUIDE updated this cycle).

## Detection scorecard effect
Detection 17/20 → **20/20**: live wire fire of an L7 rule recorded in the
forensic chain at E5, with positive probes reproducible by anyone (raw socket,
inert payload, trusted endpoint).
