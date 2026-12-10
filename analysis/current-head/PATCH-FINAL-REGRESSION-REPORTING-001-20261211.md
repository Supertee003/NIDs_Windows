# PATCH-FINAL-REGRESSION-REPORTING-001

- **FLOW-ID:** REL-004 / verification evidence reporting
- **TARGET HEAD:** `78b61d3813ad1a92326d283d4cae03d7315594cc`
- **PATCH-ID:** `PATCH-FINAL-REGRESSION-REPORTING-001`
- **TARGET FILES:** `tools/final_regression.py`; `tests/release/test_final_regression_reporting.py`
- **TARGET SYMBOLS:** `run`; `main` failure-detail output; `render`
- **IN SCOPE:** Preserve the last non-empty diagnostic across stdout and stderr; print only details whose return code is non-zero; add unit coverage.
- **OUT OF SCOPE:** Changing pass/fail semantics, suppressing failing tests, host/service actions, installer generation, signing, or soak operations.
- **CONTRACT IMPACT:** Reporting only; a subsystem remains failed whenever any recorded run has `rc != 0`.
- **ABI IMPACT:** None.
- **AUTHORITY IMPACT:** None.
- **STATE IMPACT:** None intended. The focused tests use a workspace-local temporary directory.
- **TEST IMPACT:** Adds two reporting tests.
- **EVIDENCE IMPACT:** Improves diagnostic fidelity; does not promote any evidence level.

## Findings and correction

The prior output printed every detail for a failed subsystem, including successful shared Zig runs. That made a successful Zig note containing an `[ALERT]` line look like the failure cause. The actual declaration remained correctly based on `rc != 0`. The patch now prints only failed details and preserves stderr summaries instead of preferring stdout unconditionally.

## Verification

- `python -m pytest tests/release/test_final_regression_reporting.py tests/release/test_release_candidate_packaging.py -q --basetemp .tmp/final-regression-tests` — **9 passed**.
- `python -m py_compile tools/final_regression.py tests/release/test_final_regression_reporting.py` — **PASS**.
- `git diff --check -- tools/final_regression.py tests/release/test_final_regression_reporting.py` — **PASS**.
- `zig build test` — **PASS, exit 0** (recorded from the pre-patch source verification run; this reporting-only patch does not touch Zig).

## Actual remaining blockers observed in the regression run

- Runtime integration: `AegisNids` did not stop within 90 seconds; pipe remained owned by PID `3340`. This is a Windows lifecycle/host boundary blocker, not a reporting failure.
- WFP and security tests executed all test cases but pytest exited during Windows temp cleanup with `PermissionError: [WinError 5]` on `pytest-current`.
- Golden-path target returned `rc=5` because no tests ran.
- Release suite: `tests/release/test_fresh_deploy.py::test_plan_lists_five_ordered_steps` returned `rc=1` while emitting a plan JSON marked `aborted after preflight`.
- Installer path still refuses stale native helpers until the owner-controlled native build/stage step is performed.

These blockers remain open. No release, E5, E6, E7, signature, or soak claim is changed by this patch.

## Rollback

Revert the source commit containing this patch; no host rollback is required.

## Completion gate

**Repository reporting patch: PASS.** Overall release gate: **NOT SHIPPABLE / current-source E5–E8 not proven**.
