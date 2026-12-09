# Defect register — 2026-12-09

Every row was found by reading the artifact the claim rests on, not by trusting
a summary. Severity is about release risk, not about how hard the fix is.

**Rule that governs this list:** the source tree is frozen while the armed
24 h window runs. A change under `src/` or `drivers/` moves the build source,
and the window then measures a bundle that is no longer the current source, so
`soak_24h` would not close on it. Changes under `tools/`, `scripts/`, `tests/`,
`docs/` and `analysis/` do not move the build source and are safe to make now.

## Severity 1 — evidence can be altered by an ordinary user

| ID | Finding | Evidence | Fix | When |
|---|---|---|---|---|
| D1 | The evidence directory grants `NT AUTHORITY\Authenticated Users` **Modify**. Any logged-on user can rewrite or delete alerts and forensic lines. That defeats tamper evidence for anything stored there. | `Get-Acl 'D:\AEGIS\logs'` → `Authenticated Users: Modify, Synchronize`; `Program Files\AEGIS NIDS\runtime` correctly grants Users read-only | Reset to `SYSTEM`/`Administrators` FullControl and `Users`/`Authenticated Users` read-only, then reset inheritance on the existing files and re-check the service can still append | Host action, no restart; **after** the window unless the owner accepts the risk |

## Severity 2 — exit-gate items that are claimed but not present

| ID | Finding | Evidence | Fix | When |
|---|---|---|---|---|
| D2 | Redaction does not exist in any product path. Phase 2's exit gate names "privacy/redaction behavior". | `grep -rn redact src/` hits only `src/tests/proofs/compliance_proof.zig` and `forensic_replay_proof.zig`; no forensic, export or CLI path applies a rule | Add one explicit, tested redaction step for the export and preview surfaces, with a documented field list | Source change → needs a new window |
| D3 | The 24 h age rule is declared and never used: `LOG_MAX_AGE_S` is dead, `checkRotation` tests size only, while the comment says "100MB or 24h". Rotation has no test. | `src/forensic/forensic_log.zig:197-235` | Split the decision into a pure `rotationDue(size, size_limit, age_s, age_limit)` and test size, age and both-empty; call it from `checkRotation` | Source change → needs a new window |
| D4 | CONTRACT-10 (minifilter ring) is still unversioned. The 472-byte record has two unused bytes at offset 470, so a version can be added without changing size or any offset. | `drivers/minifilter/aegis_minifilter.h` struct; `CONTRACT_MAP.json` CONTRACT-10 "legacy unversioned layout" | Put `AEGIS_EVENT_RECORD_VERSION = 2` at offset 470, refuse an unknown version in the Zig reader (counted, not silent), pin both in the layout test | Source + driver change → needs a new window |
| D5 | CONTRACT-12 (ETW helper) is a "private unversioned ABI"; CONTRACT-13 (dashboard boundary) is unfrozen. | `CONTRACT_MAP.json` rows 12 and 13 | Version the helper's TLV set; close #65 with a browser proof and then freeze 13 | Source change |
| D6 | Phase 6 has no capability × level table. That table is the phase's own artifact. | no such file under `docs/gates/` | Build it from the evidence index: one row per capability, the E-level actually reached, the artifact that shows it | Pure documentation, safe now |

## Severity 2b — operator projections that mislead (found at E5 today)

| ID | Finding | Evidence | Fix | When |
|---|---|---|---|---|
| D13 | `health` carries no kernel telemetry provider block. The minifilter state exists only in `aegisctl queue`. A health-only dashboard cannot show that host telemetry is connected, stale or dropping. | `health --json` keys: `subsystems` and `deps` list zig/go/cpp/rust_pep/tier3/control/forensic only; `queue --json` has `minifilter: {state: ok, reads: 24891, ring_written: 30504, rows: 30533, dropped: 0}` | Project the minifilter reader state into `health` (same values, one source) | Source change |
| D14 | `capabilities.wfp: true` is printed on a host where the kernel WFP driver is not installed. The flag means the user-mode provider; a reader sees "WFP active". | `health --json` `capabilities: {cpp_bridge: true, udp_brain: true, wfp: true}`; `tests/wfp/test_t11_wfp_enforcement.py` records the driver as not installed | Rename to what it measures, or add the kernel row it implies | Source change |

## Severity 3 — reproducibility and hygiene

| ID | Finding | Evidence | Fix | When |
|---|---|---|---|---|
| D7 | `requirements.txt` uses `>=` for nearly every dependency (1 pinned line of 34). Two installs a month apart can differ, so the release is not reproducible. | `requirements.txt` | Record a lock file of exact versions with hashes and make the release build consume it | Safe now (new file) |
| D8 | Both test-signing scripts carried a **hard-coded PFX password** and passed it on the signtool command line, where every process can read it. | `scripts/minifilter_sign.ps1:20`, `scripts/wfp_sign.ps1:15` | Sign by thumbprint from the certificate store: no PFX and no password exist | **Fixed and tested today** — same signature result (`5F4FDF3B…`) |
| D9 | `SHA256SUMS` was written with CRLF, so `sha256sum -c` failed on every line from a POSIX shell. | `tools/release_candidate.py` writer | Write LF | **Fixed** — 264/264 verify |
| D10 | The gate and the live docs disagreed about Phase 1 (OPEN vs PASS). | `AI_CONTEXT.md` ×2, `docs/runtime/COMPONENT_MATRIX.md` | Corrected, and pinned by `tests/docs/test_phase_gate_consistency.py` | **Fixed** |
| D11 | 27 skip markers in Python tests and 6 `SkipZigTest` returns in `src/`. The project rule is "no skips". | `grep` over `tests/` and `src/` | Inventory each one: environment skip (Windows-only) or real gap; convert real gaps to assertions | Safe now to inventory |
| D12 | `clean_host_e5` PASSes on `admin-evidence/e5-preflight-20261206/`, which measured an older bundle than the current source. The gate does not check freshness, so it reads PASS for a proof that is not about this candidate. | `final_audit.py` `evaluate_clean_host`; gate detail text | Require the preflight's commit to contain the current runtime commit, the same way the signature gate does | Safe now (audit tooling) |

## Severity 2 (corrected) — the CSRF claim was overstated

The earlier note said "#65 CSRF candidate open on elevated routes" as if the
guard were missing. It is not: `_mutation_refusal()` requires the
`X-Aegis-Console: 1` header, rejects a foreign `Origin`, rejects a cross-site
`Sec-Fetch-Site`, and demands `application/json` for every unsafe method; the
suite pins all three refusals (`tests/tools/test_web_dashboard.py:578-593`).
What is missing is the **browser session proof**, not the source guard. #65
stays open for that proof only.

## Totals

| Severity | Count | Fixed today | Needs source change | Needs host action |
|---|---|---|---|---|
| 1 | 1 | 0 | 0 | 1 |
| 2 | 5 | 0 | 3 | 0 |
| 3 | 6 | 3 | 0 | 0 |
| 2b | 2 | 0 | 2 | 0 |

The tree is frozen for `src/` and `drivers/` until the soak closes. D2, D3 and
D4 are queued behind that window; D4 also needs a driver rebuild and reload,
so it costs one more 24 h window after the current one.
