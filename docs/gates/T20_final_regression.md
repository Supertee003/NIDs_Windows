# AEGIS Final Regression (T20 AC1, Step 60)

- Generated: 2026-12-10T19:12:51.555509+00:00
- Full pytest suite: **FAIL**
- Subsystems: 8 pass / 8 fail / 16 total
- Known partial (unaudited): driver, installer, upgrade, rollback
- [ ] Gap: subsystem FAIL

| subsystem | result | runs | failures |
|---|---|---|---|
| unit | PASS | 4 | 0 |
| integration | FAIL | 4 | 1 |
| contracts | PASS | 2 | 0 |
| windows-host | PASS | 4 | 0 |
| driver | FAIL | 4 | 1 |
| fault | PASS | 5 | 0 |
| security | FAIL | 7 | 1 |
| performance | PASS | 4 | 0 |
| tls | PASS | 2 | 0 |
| federation | PASS | 3 | 0 |
| installer | FAIL | 5 | 2 |
| upgrade | FAIL | 2 | 1 |
| rollback | FAIL | 2 | 1 |
| replay | FAIL | 3 | 1 |
| ips | PASS | 4 | 0 |
| xdr | FAIL | 3 | 1 |

Failing detail - integration:
- pytest tests/runtime rc=1 1 failed, 323 passed, 27 subtests passed in 210.86s (0:03:30)
Failing detail - driver:
- pytest tests/wfp rc=1 .......................................................                  [100%]
Failing detail - security:
- pytest tests/security rc=1 .........................................................                [100%]
Failing detail - installer:
- pytest tests/release rc=1 ......................                                                   [100%]
- tool installer package rc=1 ERROR: refusing to generate an installer from stale native helpers; run: cmake --build build --config Release && python tools\stage_helpers.py --stage
Failing detail - upgrade:
- pytest tests/release rc=1 ......................                                                   [100%]
Failing detail - rollback:
- pytest tests/release rc=1 ......................                                                   [100%]
Failing detail - replay:
- pytest tests/security rc=1 .........................................................                [100%]
Failing detail - xdr:
- pytest tests/test_golden_path.py rc=5 no tests ran in 0.03s
