# External Review via Free ChatGPT Web — Plan & Prompt Pack (2026-12-18)

**Owner instruction (2026-12-18):** use free ChatGPT through the web link only
(no app, no paid plan, no identity disclosure), as an independent external
reviewer. The web page has limited context depth, so the review is split into
multiple unlimited rounds and **we stitch the rounds ourselves**. The project
route for the reviewer is the GitHub repository. Report back when the plan is
complete.

**Status:** PLAN READY — prompts below are ready to paste, one per chat round.

## Why this method is safe and correct

- No login/identity is required to paste a prompt into a web chat; nothing in
  the prompts identifies the operator or the host (no paths with usernames, no
  credentials, no secrets, no customer data — only source-line excerpts).
- Every external claim is treated as UNVERIFIED. We re-verify each claim
  against the actual code before acting (the F-01..F-11 round already
  established this discipline: verify-then-fix).
- The review is advisory only. Authority maps are unchanged; no external text
  can authorize host effects or contract changes.

## Why the depth problem is solved by stitching

ChatGPT web cannot read our repo deeply in one pass. Instead:

1. Each round reviews ONE surface, with the exact source excerpts pasted
   inline (self-contained — the reviewer never needs the whole repo).
2. Each round ends with a compact "state block" (findings list so far) that we
   copy and paste at the top of the next round. This is the stitching seam.
3. A final reconciliation round receives ALL findings and is asked only to
   rank, deduplicate, and identify contradictions — not to re-review.

## GitHub route

Reviewer-facing context (safe to paste; it is public):

- Repository: https://github.com/Supertee003/NIDs_Windows
- Branch: `dev/fresh-eyes-100` — draft PR #96
- Review base commit: `de2b47c` (F-01..F-11 reconciliation slice)

The reviewer does not need repo access: every prompt carries its own excerpt.
If the reviewer still wants "the repo", the GitHub link above suffices for
orientation only; claims must cite the pasted lines, not the link.

## Round plan (one prompt per fresh chat)

| Round | Surface | Prompt | Key pasted sources |
|---|---|---|---|
| W1 | Web backend | PROMPT-W1 | `app.py` route/guard/SSE sections |
| W2 | Native egui frontend | PROMPT-W2 | `aegis_dashboard/src/main.rs` excerpts |
| W3 | Terminal presenter (mouth) + aegisctl console | PROMPT-W3 | `mouth/windows_sec_monitor.rs` + `tools/aegisctl.py` excerpts |
| W4 | Control envelope + aggregator REST | PROMPT-W4 | `handler_registry.zig` envelope section + `go/aggregator/main.go` |
| W5 | Reconciliation | PROMPT-W5 | stitched findings from W1–W4 |

Each round's output format is pinned in the prompt: a findings table
(ID / severity / file:line / claim / minimal fix), max 8 findings, plus a
`STATE:` block we can carry forward. Already-fixed items from the internal
audit (F-01..F-11, FB-1..FB-6) are listed in the prompt as KNOWN so the
reviewer does not burn its budget rediscovering them.

## Stitching protocol (what we do between rounds)

1. Paste PROMPT-Wn into a fresh free chat.
2. Copy the reply's findings table + STATE block into
   `analysis/current-head/EXTERNAL-REVIEW-ROUNDS-20261218.md` (append-only log).
3. Verify each new claim against the code (`file:line`) BEFORE any fix;
   disposition each claim: CONFIRMED→FIXED / CONFIRMED→DEFERRED(with plan) /
   REJECTED(with reason).
4. Carry the STATE block + disposition summary into the next round's prompt.
5. W5 aggregates all rounds; remaining actionable items enter the backlog
   (S15 bucket or a new patch transaction per the AGENTS.md workflow).

## Success criteria

- All five rounds returned findings tables with line citations.
- Every claim has a disposition recorded in the rounds log.
- No claim was acted on without in-repo verification.
- A closing report back to the owner summarizes confirmed findings, fixes,
  and residuals — like the F-01..F-11 reconciliation table.

---

## PROMPT-W1 — web backend (`app.py`)

```
You are an independent senior reviewer. Review ONLY the design/quality of the
Python web backend excerpts below from an open-source Windows NIDS project
(https://github.com/Supertee003/NIDs_Windows, branch dev/fresh-eyes-100).
Do not review anything not pasted. Do not request files.

Output format (mandatory):
1) A findings table: ID | SEVERITY (HIGH/MED/LOW) | file:line | claim | minimal fix. Max 8 rows.
2) STATE: a 3-6 line summary of what was reviewed and what remains, that I can paste into a follow-up chat.

Known/already-fixed (do NOT report): kpi() sub-escaped (FB-1); snapshot cache
single-flight lock; CSRF checks (custom header + Origin + Sec-Fetch-Site +
strict JSON); SSE per-tick failure tolerance + retry directive.

--- BEGIN app.py excerpts ---
(paste: app.py lines 55-130 CSRF guards; 640-660 + 826-843 snapshot cache;
2100-2160 routes + SSE; the writeJSON/josnify error-shape section)
--- END ---
```

## PROMPT-W2 — native egui dashboard

```
You are an independent senior reviewer. Review ONLY the Rust egui dashboard
excerpts below (same project, branch dev/fresh-eyes-100, PR #96).

Output format: findings table (ID | SEVERITY | file:line | claim | minimal
fix), max 8 rows; then STATE: 3-6 lines I can paste forward.

Known/already-fixed (do NOT report): sensor commands on background threads
with mpsc try_recv; CREATE_NO_WINDOW spawn flags.

--- BEGIN main.rs excerpts ---
(paste: spawn_sensor_cmd + refresh_sensor; the update() polling cadence; the
health/alert state ingest)
--- END ---
```

## PROMPT-W3 — mouth presenter + aegisctl console

```
You are an independent senior reviewer. Review ONLY the terminal-presenter
Rust excerpts and the Python CLI console excerpts below (same project).

Output format: findings table (ID | SEVERITY | file:line | claim | minimal
fix), max 8 rows; then STATE: 3-6 lines.

Known/already-fixed (do NOT report): extract_json_field is now an escape-aware
path-aware scanner (top-level + data.* fields); unescape_json_string handles
standard escapes and \uXXXX.

--- BEGIN excerpts ---
(paste: mouth/windows_sec_monitor.rs extract_json_field + parse_json_value_top
+ unescape_json_string; tools/aegisctl.py console render/alert-print paths)
--- END ---
```

## PROMPT-W4 — control envelope + aggregator REST

```
You are an independent senior reviewer. Review ONLY the Zig control-plane
envelope code and the Go aggregator REST handlers below (same project).

Output format: findings table (ID | SEVERITY | file:line | claim | minimal
fix), max 8 rows; then STATE: 3-6 lines.

Known/already-fixed (do NOT report): errorEnvelope uses encodeJsonString +
parse-validate; request_id is a validated 32-hex echo (client_request_id),
nonce is the single replay key; audit uses ctx.failure_code; registerHandler
capacity assert; aggregator GetAll/GetByHash/GetCritical return copies under
lock; REST GET-only guards + JSON 404/405 + buffered writeJSON; collector
consumes only newline-terminated lines with rotation reset.

--- BEGIN excerpts ---
(paste: src/control/handler_registry.zig successEnvelope/errorEnvelope/dispatch;
go/aggregator/main.go handlers; go/aggregator/collector.go readNewLines)
--- END ---
```

## PROMPT-W5 — reconciliation (final round)

```
You are the reconciliation reviewer. Below are the stitched findings from four
independent review rounds of the same project. Do NOT review code. Deduplicate
overlapping findings, flag contradictions, rank the remaining UNRESOLVED items
by risk, and output: (1) a merged findings table with a FINAL ID, (2) a one-
paragraph verdict on the overall design quality, (3) STATE: 3 lines summarizing
what future review rounds should cover next.

--- BEGIN stitched findings ---
(paste the four findings tables from W1-W4 with their dispositions)
--- END ---
```
