from __future__ import annotations

import json

import tools.generate_truth_artifacts as generator


def test_tmp_is_excluded_from_truth_maps():
    assert ".tmp" in generator.SKIP_DIRS

    inventory = json.loads((generator.REPO_ROOT / "inventory.json").read_text(encoding="utf-8"))
    reference = json.loads((generator.REPO_ROOT / "reference_map.json").read_text(encoding="utf-8"))

    assert all(not entry["path"].startswith(".tmp/") for entry in inventory["files"])
    assert all(not path.startswith(".tmp/") for path in reference["files"])
