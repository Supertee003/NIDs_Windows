"""Pin the current map-backed COMPONENT_MATRIX against the machine maps.

The matrix used to be a hand-written table with its own fixture. It is now a
human-readable view of SYSTEM_MAP.json, so this test checks the view against
the maps and against the lifecycle census instead of an obsolete fixture.
Documentation drift stays a failure: a component that exists in a map but not
in the matrix (or the reverse) breaks the Phase 1 census agreement.
"""
from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
MATRIX_DOC = REPO_ROOT / "docs" / "runtime" / "COMPONENT_MATRIX.md"
LIFECYCLE_DOC = REPO_ROOT / "docs" / "runtime" / "COMPONENT-LIFECYCLE-CENSUS.md"
SYSTEM_MAP = REPO_ROOT / "SYSTEM_MAP.json"
FLOW_MAP = REPO_ROOT / "FLOW_MAP.json"


def _load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _census_rows(text: str) -> list[dict[str, str]]:
    """Parse the '## Current component census' table into row dicts."""
    section = text.split("## Current component census", 1)[1].split("\n## ", 1)[0]
    headers: list[str] = []
    rows: list[dict[str, str]] = []
    for line in section.splitlines():
        line = line.strip()
        if not line.startswith("|"):
            continue
        cells = [c.strip() for c in line.strip("|").split("|")]
        if not headers:
            headers = [c.lower() for c in cells]
            continue
        if all(re.fullmatch(r":?-{3,}:?", c) for c in cells):
            continue
        rows.append(dict(zip(headers, cells)))
    return rows


def _code_name(cell: str) -> str:
    match = re.search(r"`([^`]+)`", cell)
    return match.group(1) if match else cell.strip()


class TestMatrixDocExists(unittest.TestCase):
    def test_matrix_doc_present(self):
        self.assertTrue(MATRIX_DOC.exists(), f"missing {MATRIX_DOC}")


class TestMatrixDocStructure(unittest.TestCase):
    def setUp(self):
        if not MATRIX_DOC.exists():
            self.skipTest("matrix doc not present")
        self.text = MATRIX_DOC.read_text(encoding="utf-8")

    def test_has_current_census_section(self):
        self.assertIn("## Current component census", self.text)

    def test_has_declared_flow_edges_section(self):
        self.assertIn("## Declared flow edges", self.text)

    def test_has_retired_components_section(self):
        self.assertIn("## Not current runtime components", self.text)
        self.assertIn("RETIRED", self.text)

    def test_keeps_the_detection_only_boundary(self):
        self.assertIn("no component can authorize a host effect", self.text)
        self.assertIn("must not be used as a launch or release runbook", self.text)

    def test_carries_the_current_source_stamp(self):
        sha = _load(SYSTEM_MAP)["head_sha"]
        self.assertIn(f"`{sha}`", self.text)


class TestCensusMatchesMachineMaps(unittest.TestCase):
    def setUp(self):
        if not MATRIX_DOC.exists():
            self.skipTest("matrix doc not present")
        self.rows = _census_rows(MATRIX_DOC.read_text(encoding="utf-8"))
        self.system_ids = {c["id"] for c in _load(SYSTEM_MAP)["components"]}

    def test_every_map_component_has_a_census_row(self):
        doc_ids = {_code_name(r.get("component", "")) for r in self.rows}
        missing = sorted(self.system_ids - doc_ids)
        self.assertEqual(missing, [], f"components in SYSTEM_MAP but not the matrix: {missing}")

    def test_census_has_no_component_outside_the_map(self):
        doc_ids = {_code_name(r.get("component", "")) for r in self.rows}
        extra = sorted(doc_ids - self.system_ids)
        self.assertEqual(extra, [], f"components in the matrix but not SYSTEM_MAP: {extra}")

    def test_declared_flow_edges_are_real_flows(self):
        # The matrix lists the edges it depends on, not every flow in the map.
        # What must never drift is an invented flow id or a lost main edge.
        text = MATRIX_DOC.read_text(encoding="utf-8")
        section = text.split("## Declared flow edges", 1)[1].split("\n## ", 1)[0]
        listed = set(re.findall(r"`([A-Z][A-Z0-9-]+-\d{3})`", section))
        known = {f["id"] for f in _load(FLOW_MAP)["flows"]}
        self.assertTrue(listed, "the matrix lists no flow edges")
        self.assertEqual(sorted(listed - known), [], "flow ids in the matrix that FLOW_MAP does not declare")
        for required in ("DATA-001", "CONTROL-001"):
            self.assertIn(required, listed, f"main flow {required} missing from the matrix")

    def test_lifecycle_census_covers_the_same_components(self):
        self.assertTrue(LIFECYCLE_DOC.exists(), f"missing {LIFECYCLE_DOC}")
        text = LIFECYCLE_DOC.read_text(encoding="utf-8")
        for component_id in sorted(self.system_ids):
            self.assertIn(f"`{component_id}`", text,
                          f"{component_id} missing from the lifecycle census")


if __name__ == "__main__":
    unittest.main()
