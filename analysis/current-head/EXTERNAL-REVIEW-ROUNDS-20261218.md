# External Review Rounds Log — 2026-12-18 (append-only)

Protocol: `EXTERNAL-REVIEW-CHATGPT-WEB-PLAN-20261218.md`. One section per
round, appended in order; older sections are never edited. Each round records
the prompt version used, the reviewer's findings table and STATE block, and
the per-claim disposition made after in-repo verification
(CONFIRMED→FIXED / CONFIRMED→DEFERRED(with plan) / REJECTED(with reason)).
No claim is acted on without in-repo verification.

Reviewer route: free ChatGPT web, no identity. Review base commit: `de2b47c`
(F-01..F-11 reconciliation slice) on `dev/fresh-eyes-100`, draft PR #96.

---

## Round W1 — web backend (`tools/aegisctl/web_dashboard/app.py`, PROMPT-W1)

- Status: COMPLETED 2026-12-18 — reviewer: GPT-6-Luna (cross-provider,
  excerpts-only protocol; round 1 via Codex hit the provider usage limit,
  re-run via DeepAI catalog)
- Findings:

| ID | SEVERITY | file:line | claim | minimal fix |
|---|---|---|---|---|
| W1-01 | MED | app.py:1986-2032 | If the rule mutation succeeds but `rules reload` fails, the endpoint still returns HTTP 200 because its status depends only on `result`. Clients may treat the change as fully applied while the running rules remain stale. | Return a non-success status when reload fails and report the partial-success state explicitly. |

- STATE block (reviewer): Reviewed only the pasted Flask backend excerpts:
  mutation guard, snapshot cache, rule mutation, read routes, SSE, and server
  startup. One issue identified: rule mutation can return HTTP 200 even when
  reload fails. No other actionable findings from these excerpts.
- Dispositions:
  - W1-01: **CONFIRMED → FIXED** (2026-12-19) — verified in-repo at
    app.py:2017-2042 (`return jsonify(payload), (200 if result.get("ok")
    else 409)` ignored reload failure). `POST /api/rules/mutate` now emits
    top-level `ok`/`partial`, returns HTTP 409 with `error: reload_failed`
    when the write succeeded but `rules reload` failed, and the console
    renders the partial-success state. Regression:
    `tests/tools/test_web_dashboard.py::test_rules_mutation_reports_partial_success_when_reload_fails`
    and `::test_rules_mutation_success_and_failed_write_are_distinct`.
- Previously attempted (superseded): anonymous ChatGPT-web round BLOCKED
  (backend-anon 401, no-identity constraint); no findings produced.

## Round W2 — native egui dashboard (`aegis_dashboard/src/main.rs`, PROMPT-W2)

- Status: IN PROGRESS — round 1 (Claude Opus 4.6 via OpenRouter) failed:
  OpenRouter has no paid credits. Round 2 (Claude Opus 5.5 via DeepAI)
  failed: account Theos quota, refreshes 2026-12-18T22:34Z. Will re-run when
  quota refreshes or on an alternate reviewer model.

## Round W3 — mouth presenter + aegisctl console (`mouth/windows_sec_monitor.rs` + `tools/aegisctl.py`, PROMPT-W3)

- Status: COMPLETED 2026-12-18 — reviewer: Kimi K3 (cross-provider,
  excerpts-only protocol; round 1 attempts hit provider usage limits,
  re-run via DeepAI catalog)
- Findings:

| ID | SEVERITY | file:line | claim | minimal fix |
|---|---|---|---|---|
| W3-01 | MED | tools/aegisctl.py:739-797 | Error containment stops after the control queries; `dict(enforcement)`, `project_operator_state(...)`, `health.get(...)` run unguarded; a non-dict health/enforcement payload escapes the `is None` check as a raw traceback + non-JSON stdout. | isinstance(dict) checks + try/except around the document build emitting a structured `snapshot_build_exception` + rc 3. |
| W3-02 | MED | mouth/windows_sec_monitor.rs:792-796 | `\uXXXX` arm accepts fewer than 4 hex digits (`"\u41"` decodes to `A`) — inconsistent strictness in the presenter parser. | Require exactly 4 hex chars before decoding, else `None`. |
| W3-03 | LOW | mouth/windows_sec_monitor.rs:818-823 | `starts_with("true")/"false"` with no token-boundary check (`truex` → `"true"`); `null` unhandled → `None`, indistinguishable from field-absent. | Delimiter check after literal match; explicit `null` arm. |
| W3-04 | LOW | mouth/windows_sec_monitor.rs:884-898 | First-match-in-document-order wins between top-level `field` and `data.field`; no stated precedence. | Define and document precedence. |
| W3-05 | LOW | tools/aegisctl.py:491-499 | Exit code 3 conflates daemon refusal (JSON output) and unreachable daemon (plain text); scripts keying on exit codes cannot distinguish. | Distinct codes (3 = refusal, 4 = unreachable) and/or same JSON shape with `reason: daemon_unreachable`. |
| W3-06 | LOW | tools/aegisctl.py:747-750, 774 | `verify_authority_invariant()` exception is coerced to `authority_held = False` → reported as `invariant: VIOLATED`; a verifier error is indistinguishable from a real breach. | Third state (e.g. `UNKNOWN`/`CHECK_ERROR`) while keeping presentation fail-closed. |
| W3-07 | LOW | tools/aegisctl.py:753-760 | `components_status` exception degrades to `components: []` while `available: true` — probe failure indistinguishable from an empty set. | Emit `components: null` or `components_error` on the exception path. |

- STATE block (reviewer): reviewed W3 excerpts only
  (mouth/windows_sec_monitor.rs:768-915, tools/aegisctl.py:469-499 +
  :700-793); 7 findings, none HIGH; claims UNVERIFIED until re-checked
  at cited lines.
- Dispositions (in-repo verification 2026-12-18):
  - W3-01: **REJECTED** — the claimed unguarded crash is not reachable on
    the production path: `_query_daemon` enforces `isinstance(response,
    dict)` and returns dict-or-None only (`tools/aegisctl/api/control_api.py`
    response guard: non-dict envelope → None; non-dict `data` → returns the
    envelope dict), `get_health_payload()` returns a dict on every path,
    and `project_operator_state` (tools/aegisctl/contracts.py:76) uses only
    `.get()` with defaults. The `None` case is already handled structurally
    (`control_query_failed`, rc 3).
  - W3-02: **CONFIRMED → FIXED** (2026-12-19) — `unescape_json_string`
    now requires exactly four ASCII hex digits before `\u` decoding; a short
    or non-hex escape returns `None`. Test:
    `receipt_tests::unicode_escape_requires_four_hex_digits`.
  - W3-03: **CONFIRMED → FIXED** (2026-12-19) — `parse_json_value_top`
    checks a JSON token boundary after `true`/`false`/`null`, and parses
    `null` explicitly. Test:
    `receipt_tests::literals_require_token_boundary_and_null_is_explicit`.
  - W3-04: **CONFIRMED → FIXED** (2026-12-19) — top-level `field` has fixed
    precedence over `data.field` regardless of document order; the nested
    value is returned only when no top-level field exists. Test:
    `receipt_tests::top_level_field_precedes_nested_data_field`.
  - W3-05: **CONFIRMED → FIXED** (2026-12-19) — exit-code contract decision:
    rc 3 = daemon refusal (refusal JSON preserved), rc 4 = daemon unreachable
    (same JSON shape with `reason: daemon_unreachable`). Tests:
    `tests/tools/test_aegisctl_snapshot_contract.py::test_control_query_refusal_keeps_rc3_with_refusal_envelope`
    and `::test_control_query_unreachable_is_rc4_json_not_rc3_prose`.
  - W3-06: **CONFIRMED → FIXED** (2026-12-19) — verifier exceptions now
    report `authority.invariant: CHECK_ERROR` + `authority.error`; VIOLATED
    and CHECK_ERROR stay fail-closed in presentation (no controlled mode or
    confirmed host effect without `HELD`). Tests:
    `test_aegisctl_snapshot_contract.py::test_snapshot_authority_verifier_error_is_check_error_fail_closed`
    and `::test_snapshot_authority_violation_is_not_controlled_enforcement`.
  - W3-07: **CONFIRMED → FIXED** (2026-12-19) — a `components_status`
    exception yields `components: null` plus `components_error` instead of an
    empty list with `available: true`. Test:
    `test_aegisctl_snapshot_contract.py::test_snapshot_components_probe_exception_is_null_with_error`.

## Round W4 — control envelope + aggregator REST (`src/control/handler_registry.zig` + `go/aggregator`, PROMPT-W4)

- Status: NOT RUN
- Findings: (none recorded yet)
- STATE block: (none yet)
- Dispositions: —

## Round W5 — reconciliation (PROMPT-W5)

- Status: NOT RUN (starts after W1–W4 dispositions are recorded)
- Merged findings: (none yet)
- Verdict: (none yet)

---

## Claim ledger (dispositions verified in-repo)

| Claim ID | Round | Severity | file:line | Claim | Disposition | Verified by / evidence |
|---|---|---|---|---|---|---|
| W1-01 | W1 | MED | tools/aegisctl/web_dashboard/app.py:2032 | 200 returned even when `rules reload` fails after a successful mutation | CONFIRMED → FIXED | app.py `api_rules_mutate` partial/409 + `tests/tools/test_web_dashboard.py` W1-01 tests, 2026-12-19 |
| W3-01 | W3 | MED | tools/aegisctl.py:739-797 | unguarded snapshot build crashes on non-dict payload | REJECTED (not reachable) | in-repo read: control_api.py `_query_daemon` dict-or-None guard + get_health_payload dict return + contracts.py:76 `.get()`-only, 2026-12-18 |
| W3-02 | W3 | MED | mouth/windows_sec_monitor.rs:792-796 | `\uXXXX` accepts short hex | CONFIRMED → FIXED | `unescape_json_string` exact-4 hex + `receipt_tests::unicode_escape_requires_four_hex_digits`, 2026-12-19 |
| W3-03 | W3 | LOW | mouth/windows_sec_monitor.rs:818-823 | literal boundary unchecked; `null` → `None` | CONFIRMED → FIXED | `parse_json_value_top` boundary + null + `receipt_tests::literals_require_token_boundary_and_null_is_explicit`, 2026-12-19 |
| W3-04 | W3 | LOW | mouth/windows_sec_monitor.rs:884-898 | no top-level vs `data.*` precedence | CONFIRMED → FIXED | `extract_json_field` top-level wins + `receipt_tests::top_level_field_precedes_nested_data_field`, 2026-12-19 |
| W3-05 | W3 | LOW | tools/aegisctl.py:491-499 | rc 3 conflates refusal vs unreachable | CONFIRMED → FIXED | `_print_control_query` rc3 refusal / rc4 JSON unreachable + `tests/tools/test_aegisctl_snapshot_contract.py`, 2026-12-19 |
| W3-06 | W3 | LOW | tools/aegisctl.py:747-774 | verifier error reported as VIOLATED | CONFIRMED → FIXED | `cmd_snapshot` CHECK_ERROR + fail-closed presentation + `tests/tools/test_aegisctl_snapshot_contract.py`, 2026-12-19 |
| W3-07 | W3 | LOW | tools/aegisctl.py:753-760 | components probe failure reads as empty set | CONFIRMED → FIXED | `cmd_snapshot` components null + components_error + `tests/tools/test_aegisctl_snapshot_contract.py`, 2026-12-19 |
