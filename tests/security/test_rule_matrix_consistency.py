"""RULE-MATRIX-001: the 23-rule matrix must match the shipped catalog.

`docs/DETECTION_VALIDATION.md` is the only place that states, per rule, what
is proven and at which E-level. If a rule is added, removed or re-actioned in
`configs/Rules.json` without a matching row, the document silently becomes a
lie about coverage. This pins the two together (documentation consistency,
E2). It does NOT upgrade any per-rule E-level: a row that says E1 stays E1.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
RULES = REPO / "configs" / "Rules.json"
MATRIX = REPO / "docs" / "DETECTION_VALIDATION.md"

# | Rule | Layer | Sev | Config action | Fixture | Qualification | Proof | E-level |
ROW = re.compile(
    r"^\|\s*(R\d{4})[^|]*\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|\s*$",
    re.MULTILINE,
)


def _catalog() -> dict[str, dict]:
    data = json.loads(RULES.read_text(encoding="utf-8"))
    return {r["rule_id"]: r for r in data["nids_rules"]}


def _rows() -> list[tuple[str, ...]]:
    return [tuple(cell.strip() for cell in m.groups())
            for m in ROW.finditer(MATRIX.read_text(encoding="utf-8"))]


def test_matrix_has_exactly_one_row_per_catalog_rule() -> None:
    catalog = _catalog()
    rows = _rows()
    ids = [row[0] for row in rows]
    assert len(ids) == len(set(ids)), f"duplicate rule rows: {ids}"
    assert set(ids) == set(catalog), (
        "matrix/config drift; missing rows: "
        f"{sorted(set(catalog) - set(ids))}, extra rows: "
        f"{sorted(set(ids) - set(catalog))}"
    )
    assert len(ids) == 23, f"the catalog is a 23-rule set, matrix has {len(ids)}"


def test_matrix_layer_severity_and_action_match_the_catalog() -> None:
    catalog = _catalog()
    rows = _rows()
    assert len(rows) == 23, f"matrix parse found {len(rows)} rows, expected 23"
    problems = []
    for rule_id, layer, severity, action, _fixture, _qual, _proof, _level in rows:
        rule = catalog[rule_id]
        if layer != rule["layer"]:
            problems.append(f"{rule_id}: layer {layer!r} != {rule['layer']!r}")
        if severity != rule["severity"]:
            problems.append(f"{rule_id}: severity {severity!r} != {rule['severity']!r}")
        if action.lower() != rule["action"].lower():
            problems.append(f"{rule_id}: action {action!r} != {rule['action']!r}")
    assert not problems, "matrix no longer matches configs/Rules.json:\n  " + "\n  ".join(problems)


def test_every_row_states_a_proof_and_an_e_level() -> None:
    rows = _rows()
    assert len(rows) == 23, f"matrix parse found {len(rows)} rows, expected 23"
    problems = []
    for rule_id, _layer, _sev, _action, _fixture, _qual, proof, level in rows:
        if not proof:
            problems.append(f"{rule_id}: empty proof cell")
        if not re.fullmatch(r"E\d(\s*\+\s*E\d)*", level.replace("*", "").strip()):
            problems.append(f"{rule_id}: E-level cell {level!r} is not an E-ladder value")
    assert not problems, "rows without honest proof/level: " + "; ".join(problems)
