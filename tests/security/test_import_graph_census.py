"""S6/N-05 pin: the Zig import graph is classified, not folklore.

A fresh reader cannot tell which of the ~300 .zig files the production
runtime actually links: only the closure from src/main.zig ships, the
closure from src/all_tests.zig is test-only, and everything else is an
alternate entry (bench/fuzz/CLI mains), a proof, or a legacy implementation
that must stay unreachable. This test recomputes both closures from the
@include edges and pins the classification:

  * every file outside src/tests/ that is in NEITHER graph must be listed
    in LEGACY_NEITHER below (adding a new unreachable production-tree file
    fails until it is classified here with a reason);
  * the legacy dispatcher pair stays unreachable while the current
    action_dispatcher stays linked.

Path handling: edges are normalized to repo-relative POSIX strings on every
platform so the pin behaves identically on Windows and Linux runners.
"""
from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src"
IMPORT_RE = re.compile(r'@import\("([^"]+)"\)')

# Files outside src/tests/ that are in neither the production graph
# (src/main.zig closure) nor the test graph (src/all_tests.zig closure) at
# the 2026-12-17 census. Categories: alternate entry points (bench/fuzz/
# integration mains), harnesses, and legacy implementations superseded by
# the files their successors replaced (dispatcher pair -> action_dispatcher,
# reliability pair -> watchdog, federation aggregator -> federation_tcp).
LEGACY_NEITHER = {
    "src/capture/flow_types.zig",
    "src/capture/npcap_test_live.zig",
    "src/compile_only_imports.zig",
    "src/core/e2e_harness.zig",
    "src/core/integration_test.zig",
    "src/core/nids_main.zig",
    "src/core/perf_benchmark.zig",
    "src/core/performance_harness.zig",
    "src/federation/federation.zig",
    "src/federation/federation_bench.zig",
    "src/fuzz_entry.zig",
    "src/integration_test_main.zig",
    "src/out_of_unit_tests.zig",
    "src/perf_bench_main.zig",
    "src/policy/dispatcher.zig",
    "src/policy/dispatcher_phase_b.zig",
    "src/reliability/lifecycle.zig",
    "src/reliability/reliability.zig",
}


def _all_zig_files() -> list[str]:
    return sorted(
        p.relative_to(ROOT).as_posix() for p in SRC.rglob("*.zig")
    )


def _edges(files: list[str]) -> dict[str, set[str]]:
    edges: dict[str, set[str]] = {}
    for rel in files:
        text = (ROOT / rel).read_text(encoding="utf-8", errors="ignore")
        base = Path(rel).parent
        deps = set()
        for raw in IMPORT_RE.findall(text):
            joined = (base / raw)
            # Lexical normalization without touching the filesystem.
            parts: list[str] = []
            for part in joined.parts:
                if part == "..":
                    if parts:
                        parts.pop()
                elif part not in (".", ""):
                    parts.append(part)
            deps.add("/".join(parts))
        edges[rel] = deps
    return edges


def _closure(edges: dict[str, set[str]], entry: str) -> set[str]:
    seen: set[str] = set()
    stack = [entry]
    while stack:
        node = stack.pop()
        if node in seen or node not in edges:
            continue
        seen.add(node)
        stack.extend(edges[node])
    return seen


def _graphs() -> tuple[set[str], set[str], set[str]]:
    files = _all_zig_files()
    edges = _edges(files)
    prod = _closure(edges, "src/main.zig")
    tests = _closure(edges, "src/all_tests.zig")
    neither = set(files) - prod - tests
    return prod, tests, neither


def test_production_graph_is_sane_and_legacy_dispatchers_stay_out() -> None:
    prod, _tests, neither = _graphs()
    # Parser sanity: the production spine is dozens of files, not a handful
    # (which would mean the edge parser silently stopped working).
    assert len(prod) >= 90
    # The current dispatcher is linked; its legacy predecessors are not.
    assert "src/policy/action_dispatcher.zig" in prod
    assert "src/policy/dispatcher.zig" in neither
    assert "src/policy/dispatcher_phase_b.zig" in neither


def test_every_unreachable_production_tree_file_is_classified() -> None:
    _prod, _tests, neither = _graphs()
    outside_tests = {f for f in neither if not f.startswith("src/tests/")}
    assert outside_tests == LEGACY_NEITHER, (
        "unreachable files outside src/tests/ changed: "
        f"added={sorted(outside_tests - LEGACY_NEITHER)} "
        f"removed={sorted(LEGACY_NEITHER - outside_tests)} — classify new "
        "legacy/alternate-entry files in LEGACY_NEITHER with a reason, or "
        "wire them into a graph."
    )
