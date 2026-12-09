"""The phase gate record and the live docs must not disagree.

Twice in one day the same defect appeared: `PHASE-GATES-20261209.md` recorded
a phase as PASS (with the level it was proven at), while `AI_CONTEXT.md` and
`docs/runtime/COMPONENT_MATRIX.md` still told the reader the same phase was
OPEN and the later phases were gated. A reader who starts at the entry point
then plans against a state that the gate record already replaced, which is the
"contradictory source-of-truth documents" STOP-THE-LINE condition.

This test is deliberately narrow. It reads the gate summary rows, and for each
phase those rows state as PASS it refuses a live document that calls the same
phase OPEN. It does not grade whether the PASS is earned - that is the gate
record's job and the audit's.
"""
from __future__ import annotations

import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
GATE = REPO / "docs" / "gates" / "PHASE-GATES-20261209.md"

# Documents a reader is expected to act on. Historical snapshots inside
# docs/PROJECT-COMPLETION-PLAN.md are explicitly labelled historical, so that
# file is not in this set.
LIVE_DOCS = [
    REPO / "AI_CONTEXT.md",
    REPO / "AGENTS.md",
    REPO / "docs" / "OWNER-ACTIONS.md",
    REPO / "docs" / "AI-START-HERE.md",
    REPO / "docs" / "START-HERE.md",
    *sorted((REPO / "docs" / "runtime").glob("*.md")),
]

ROW = re.compile(r"^\|\s*(\d)\s*—[^|]*\|(.*?)\|", re.MULTILINE)


def passing_phases(text: str) -> set[str]:
    phases = set()
    for phase, cells in ROW.findall(text):
        if "PASS" in cells.upper():
            phases.add(phase)
    return phases


def test_no_live_document_calls_a_passing_phase_open() -> None:
    text = GATE.read_text(encoding="utf-8")
    phases = passing_phases(text)
    assert phases, "the gate record states no PASS row; the parser or the file changed"

    problems = []
    for doc in LIVE_DOCS:
        if not doc.is_file():
            continue
        body = doc.read_text(encoding="utf-8", errors="replace")
        for phase in sorted(phases):
            for pattern in (
                f"Phase {phase} remains OPEN",
                f"Phase {phase} is currently OPEN",
                f"Phase {phase} remains open",
            ):
                if pattern in body:
                    problems.append(f"{doc.relative_to(REPO)}: {pattern!r} but the gate says PASS")
    assert not problems, "\n".join(problems)
