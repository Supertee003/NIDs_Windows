"""LIM-REASSEMBLY-001: the bounded-payload limitation is stated, not implied.

Two capture paths carry payload bytes, with different bounds and different
honesty properties:

  * Nose (Go) uses the wire v3 envelope: at most 1024 payload bytes per event,
    plus an explicit completeness byte (`PayloadUnavailable`, `PayloadComplete`,
    `PayloadTruncated`, `PayloadMetadataOnly`).
  * WFP copies at most 4096 bytes per record into the ring and has **no**
    completeness bit, so a clamped copy is not distinguishable from a
    complete 4096-byte payload at the header level.

Neither path reassembles TCP streams. `src/capture/stream_reassembly.zig`
exists but is imported only by its own test aggregator; it is not on the
production path. This test pins all of that so a doc, a constant or a wiring
change cannot silently turn a bounded copy into a claimed stream.
"""
from __future__ import annotations

import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
WFP_HEADER = REPO / "drivers" / "wfp_callout" / "aegis_wfp.h"
WFP_TELEMETRY = REPO / "src" / "capture" / "wfp_telemetry.zig"
NOSE_CANONICAL = REPO / "nose" / "canonical.go"
DOC = REPO / "docs" / "PAYLOAD_REASSEMBLY_LIMITATION.md"


def test_wfp_payload_bound_is_4096_bytes() -> None:
    text = WFP_HEADER.read_text(encoding="utf-8", errors="replace")
    match = re.search(r"#define\s+AEGIS_MAX_PAYLOAD_SIZE\s+(\d+)", text)
    assert match, "AEGIS_MAX_PAYLOAD_SIZE is not defined in aegis_wfp.h"
    assert int(match.group(1)) == 4096, (
        "the WFP payload bound moved; docs/PAYLOAD_REASSEMBLY_LIMITATION.md "
        "and every limitation claim must move in the same patch"
    )


def test_nose_payload_bound_is_1024_with_a_completeness_byte() -> None:
    text = NOSE_CANONICAL.read_text(encoding="utf-8", errors="replace")
    assert re.search(r"EventV3MaxPayload\s*=\s*1024", text), (
        "the Nose v3 payload bound moved; update the limitation doc"
    )
    for name in ("PayloadUnavailable", "PayloadComplete", "PayloadTruncated",
                 "PayloadMetadataOnly"):
        assert name in text, f"missing completeness vocabulary value {name}"


def test_wfp_path_does_not_reassemble_streams() -> None:
    text = WFP_TELEMETRY.read_text(encoding="utf-8", errors="replace")
    assert "stream reassembly" in text, (
        "wfp_telemetry.zig must keep stating that it performs no stream "
        "reassembly"
    )
    assert "stream_reassembly" not in text, (
        "wfp_telemetry.zig now imports stream_reassembly: the production WFP "
        "path changed. Wire it as a complete slice with memory/timeout/loss "
        "evidence and update the limitation record before dropping this pin."
    )


def test_reassembly_module_is_test_only() -> None:
    hits = []
    for path in (REPO / "src").rglob("*.zig"):
        if path.name == "stream_reassembly.zig":
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        if "stream_reassembly" in text:
            hits.append(str(path.relative_to(REPO)).replace("\\", "/"))
    # The only allowed references are the aggregator and its wrapper test.
    assert set(hits) <= {"src/all_tests.zig", "src/tests/capture/stream_reassembly.zig"}, (
        "stream_reassembly is referenced outside the test aggregator: "
        f"{sorted(hits)}"
    )


def test_limitation_doc_states_both_bounds_and_the_missing_bit() -> None:
    text = DOC.read_text(encoding="utf-8")
    for needle in ("4096", "1024", "stream_reassembly.zig", "completeness"):
        assert needle in text, f"limitation doc does not state {needle!r}"
