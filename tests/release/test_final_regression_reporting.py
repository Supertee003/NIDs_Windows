from __future__ import annotations

from types import SimpleNamespace

import tools.final_regression as final_regression


def test_run_uses_last_nonempty_line_across_stdout_and_stderr(monkeypatch):
    monkeypatch.setattr(
        final_regression.subprocess,
        "run",
        lambda *args, **kwargs: SimpleNamespace(
            returncode=1,
            stdout="........................................\n",
            stderr="FAILED tests/example.py - assertion\n",
        ),
    )

    rc, note = final_regression.run(["fake-command"])

    assert rc == 1
    assert note == "FAILED tests/example.py - assertion"


def test_render_lists_only_failed_details():
    report = {
        "generated": "now",
        "tally": {"full_suite": "FAIL", "pass": 0, "fail": 1},
        "known_partial_subsystems": [],
        "subsystems": {
            "integration": {
                "result": "FAIL",
                "runs": 2,
                "failures": 1,
                "details": [
                    {"type": "zig", "target": "src/example.zig", "rc": 0,
                     "note": "zig build test (shared): [ALERT] observed"},
                    {"type": "pytest", "target": "tests/example", "rc": 1,
                     "note": "FAILED tests/example.py"},
                ],
            }
        },
    }

    rendered = final_regression.render(report)

    assert "pytest tests/example rc=1 FAILED tests/example.py" in rendered
    assert "zig src/example.zig rc=0" not in rendered
