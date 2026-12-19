"""Compile and run the real minifilter ring storage C code in host mode.

RING-DYNAMIC-001 regression: the fixed 16 MiB ring dropped 5,961 records on
the 2026-12-19 host-resume storm (~41.5k write-intent records in one burst).
`drivers/minifilter/aegis_minifilter_comm.c` is compiled with the
AEGIS_RING_HOST_TEST guard (Filter Manager port setup omitted) against a
minimal <fltKernel.h> stand-in, using the exact production init/write/read/
stats/destroy functions. This is E2 host evidence; it does not load a driver
or claim Windows host qualification.
"""
from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
COMM = REPO / "drivers" / "minifilter" / "aegis_minifilter_comm.c"
HARNESS = REPO / "tests" / "release" / "minifilter_ring_host_test.c"
STUB = REPO / "tests" / "release" / "minifilter_ring_stub"
INCLUDE = REPO / "drivers" / "minifilter"


def test_minifilter_ring_dynamic_host_regression(tmp_path: Path) -> None:
    compiler = shutil.which("cc") or shutil.which("clang")
    if compiler:
        command = [compiler]
    else:
        zig = shutil.which("zig")
        if not zig:
            pytest.skip("requires cc, clang, or zig cc to compile the host ring harness")
        command = [zig, "cc"]

    executable = tmp_path / (
        "minifilter_ring_host_test.exe" if os.name == "nt" else "minifilter_ring_host_test"
    )
    subprocess.run(
        [
            *command,
            "-DAEGIS_RING_HOST_TEST",
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Wno-multichar",
            "-Werror",
            f"-I{STUB}",
            f"-I{INCLUDE}",
            str(COMM),
            str(HARNESS),
            "-o",
            str(executable),
        ],
        check=True,
        cwd=REPO,
        capture_output=True,
        text=True,
        timeout=180,
    )
    result = subprocess.run(
        [str(executable)],
        check=True,
        cwd=REPO,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert "PASS (5 cases)" in result.stdout
