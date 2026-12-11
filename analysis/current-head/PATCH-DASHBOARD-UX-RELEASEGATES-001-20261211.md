# Dashboard UX: release-gates panel, feed rule names, adapter labels — 2026-12-11

**PATCH-ID:** `DASHBOARD-UX-RELEASEGATES-001`
**FLOW-ID:** `OPERATOR-SURFACE-001` (read views only)
**Build source:** `bc213cce3a7a033585d4d52ead690e4c8847673b`
**Records HEAD at patch:** `65d6da5c5d821b964370a3bb4ea2b5f1a92f5d8b`

## Scope

Operator-console usability while the armed 24h soak
(`e5-soak-20261211`) runs. Read-only views in
`tools/aegisctl/web_dashboard/app.py` plus tests; no daemon, service,
driver, installer or soak-monitor file is touched, nothing is written
anywhere on the host, and no gate threshold, budget or rule changed.

1. **Release Gates panel** (`REL-GATE-VIEW-001`): a new read-only panel
   + nav entry mirroring `release/release-status.json`
   (`current_head_board`: gates_passed/total, release_signature,
   clean_host_e5, evidence_boundary) and the newest
   `admin-evidence/e5-soak-*/check-*.json` the owner's monitor wrote
   (verdict, elapsed/required hours, progress bar with projected close,
   daemon state, 4/4 services, problems count). Server-side
   `_read_release_gates()` + `_read_newest_soak_check()` are read-only
   with a 30s cache, additive snapshot key `release`, and degrade to
   `available:false` when files are missing — the panel shows the gap
   instead of guessing a gate state. `release-status.json` remains the
   single gate authority; the panel states it is never an enforcement
   or shippability claim of its own.
2. **Detection Feed rule names**: feed rows now resolve raw fnv1a32
   rule hashes to catalog ids/names through the same
   `ruleNameByHash()`/`fnv1a32` mapping the kernel tables already use
   (new `feedRuleCell` with a non-numeric raw-id pill fallback), so the
   operator sees `R1001 System32 Write Attempt` instead of
   `3813986375`.
3. **Sensor adapter labels**: `adapterLabel()` strips the trailing
   bracketed `{GUID}` from the friendly description (the dropdown got
   ~180px narrower per row); the full raw interface name with GUID
   stays in the option `title` and the option `value` is unchanged, so
   bind requests are byte-identical.
4. **Scroll-spy fix**: `syncNav()` ran once before the first snapshot
   filled the panels, leaving e.g. "Sensor" highlighted at the top of
   the page. It now re-runs at the end of every render pass, so the
   highlighted nav link matches the panel the operator is reading.

## In / out of scope

- IN: the four items above; tests in `tests/tools/test_web_dashboard.py`.
- OUT: any write path, any privileged action, any soak/monitor/process
  change, any contract/ABI/authority change.

## Impact

- **CONTRACT:** none (additive JSON snapshot key `release`; schema
  string unchanged).
- **ABI:** none.
- **AUTHORITY:** none — the panel is a projection; the release status
  file stays authoritative, detection stays observe-only.
- **STATE:** none (reads only; the console still writes nothing except
  its own log).
- **TEST:** 5 new tests (board+soak newest-wins read, honest degrade,
  additive snapshot key, index panel presence + read-only note,
  feedRuleCell wiring). Suite: 53 passed.
- **EVIDENCE:** E2 (unit-level; the live host view was inspected in a
  browser against the real running console, but that is operator
  observation, not a new E5 proof).

## Old flow → new flow

- Release readiness: owner reads release-status.json by hand →
  one operator page mirrors board + live soak progress.
- Feed Rule cell: raw fnv1a32 hash → catalog id + name (same hash
  mapping as the kernel tables).
- Adapter dropdown: `description [{GUID}] [raw\Device\NPF_…]` →
  friendly description, GUID kept in tooltip.

## Rollback

Revert this commit; the panel is additive and self-contained.

## Remaining risk / open blockers

- `soak_24h` OPEN (window closes itself at ≥24h, ≈2026-12-12 18:54).
- `release_signature` stays owner-delegated ed25519, distinct from any
  owner production EV signing decision.
- E5-18 rollback re-execution, E5-19 uninstall/cleanup, E5-21 browser
  proof (issue #65) remain NOT_PROVEN.
