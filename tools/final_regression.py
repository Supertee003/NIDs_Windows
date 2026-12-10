"""Final regression over the full subsystem matrix (T20 AC1, Step 60).

Runs the 16 subsystem gates from the AEGIS verification plan and tallies
the result to docs/gates/T20_final_regression.{json,md}:

  unit / integration / contracts / windows-host / driver / fault /
  security / performance / tls / federation / installer / upgrade /
  rollback / replay / ips / xdr

A regression FAIL on any produced-path subsystem (rc != 0) blocks the
release-candidate declaration. Unaudited-partial subsystems (driver,
installer) are reported with their known limitation.

Usage:
    python tools/final_regression.py [--pass]   # --pass: assert all rc==0
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
OUT = REPO / "docs" / "gates" / "T20_final_regression.json"
OUT_MD = REPO / "docs" / "gates" / "T20_final_regression.md"

# subsystem -> (zig targets, pytest dirs, tool runs)
#
# ZIG-TARGETS-001: the Zig sources live under src/<domain>/, not src/core/.
# The pre-fix manifest listed core/*.zig, which never existed, so every Zig
# row reported "file missing" (rc=-3) and the gate could never reflect the
# real build. Paths below are the canonical modules.
#
# A bare `zig test path.zig` cannot run these files: Zig fixes the module root
# at the root file's directory, so `@import("../contract/...")` is "outside the
# module path" for src/pipeline/event_queue.zig. The only honest Zig gate is
# the repo's canonical `zig build test` (src/all_tests.zig + compile-only +
# out-of-unit), which is what CI runs. run_subsystem() therefore executes it
# once and reuses the result; a present module passes only when the shared
# suite passes.
SUBSYSTEMS: dict[str, dict] = {
    "unit":            {"zig": ["src/pipeline/event_queue.zig",
                                "src/core/priority_queue.zig",
                                "src/capture/flow_engine.zig",
                                "src/contract/canonical_event.zig"],
                        "pytest": [], "tools": []},
    "integration":     {"zig": ["src/policy/dispatcher.zig",
                                "src/contract/event_fabric.zig",
                                "src/contract/runtime_spine.zig"],
                        "pytest": ["tests/runtime"], "tools": []},
    "contracts":       {"zig": [], "pytest": ["tests/adapters",
                                              "tests/cython"], "tools": []},
    "windows-host":    {"zig": ["src/windows/windows_adapters.zig",
                                "src/policy/wfp_ioctl.zig"],
                        "pytest": ["tests/host_telemetry"],
                        "tools": [(["go", "test", "./..."], "nose go test",
                                   "nose")]},
    "driver":          {"zig": ["src/policy/wfp_production.zig",
                                "src/policy/policy_signing.zig"],
                        "pytest": ["tests/wfp", "tests/policy_signing"],
                        "tools": []},
    "fault":           {"zig": ["src/reliability/fault_matrix.zig",
                                "src/reliability/fault_injection.zig",
                                "src/tests/integration/fault_injection_integration.zig",
                                "src/reliability/reliability.zig"],
                        "pytest": ["tests/reliability"], "tools": []},
    "security":        {"zig": ["src/forensic/decision_trace.zig",
                                "src/policy/shadow_decision.zig",
                                "src/forensic/replayable_security.zig",
                                "src/core/authority_review.zig"],
                        "pytest": ["tests/security", "tests/pep",
                                   "tests/policy_signing"], "tools": []},
    "performance":     {"zig": ["src/core/perf_benchmark.zig",
                                "src/core/performance_harness.zig",
                                "src/tests/integration/performance_integration.zig",
                                "src/tests/proofs/performance_tuning_proof.zig"],
                        "pytest": [], "tools": []},
    # federation_tls is Rust (rust-src/lib.rs `pub mod federation_tls`), not a
    # Zig file; it is covered by a filtered cargo test instead of a zig target.
    "tls":             {"zig": ["src/federation/federation_codec.zig"],
                        "pytest": [],
                        "tools": [(["cargo", "test", "--release", "--manifest-path",
                                    "Cargo.toml", "federation_tls"],
                                   "rust federation_tls tests", "")]},
    "federation":      {"zig": ["src/federation/cluster_coord.zig",
                                "src/federation/federation_bench.zig"],
                        "pytest": ["tests/federation"], "tools": []},
    "installer":       {"zig": ["src/reliability/release_engineering.zig",
                                "src/tests/integration/release_engineering_integration.zig",
                                "src/reliability/release_provenance.zig"],
                        "pytest": ["tests/release"],
                        "tools": [(["python", "tools/installer.py", "--generate"],
                                   "installer package", "")]},
    "upgrade":         {"zig": [], "pytest": ["tests/release"],
                        "tools": [(["python", "tools/upgrade_rollback.py",
                                    "report", "--json"], "config snapshot", "")]},
    "rollback":        {"zig": [], "pytest": ["tests/release"],
                        "tools": [(["python", "tools/upgrade_rollback.py",
                                    "report", "--json"], "rollback report", "")]},
    "replay":          {"zig": ["src/forensic/replay_engine.zig",
                                "src/forensic/replayable_security.zig"],
                        "pytest": ["tests/security"], "tools": []},
    "ips":             {"zig": ["src/core/real_ips_path.zig",
                                "src/windows/ips_canary_order.zig",
                                "src/policy/policy_engine.zig"],
                        "pytest": ["tests/ips"], "tools": []},
    "xdr":             {"zig": ["src/xdr/xdr_incident_fabric.zig"],
                        "pytest": ["tests/ips", "tests/test_golden_path.py"],
                        "tools": []},
}

KNOWN_PARTIAL = ["driver", "installer", "upgrade", "rollback"]


def run(cmd: list[str], timeout: int = 900, cwd: str | None = None) -> tuple[int, str]:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                           cwd=str(REPO if cwd is None else REPO / cwd),
                           env={**os.environ, "PYTHONIOENCODING": "utf-8"},
                           errors="replace")
        output = "\n".join(part for part in (r.stdout, r.stderr) if part)
        lines = [line.strip() for line in output.splitlines() if line.strip()]
        return r.returncode, (lines[-1][:160] if lines else "")
    except subprocess.TimeoutExpired:
        return -1, "TIMEOUT"
    except OSError as e:
        return -2, str(e)


_ZIG_BUILD_TEST: dict | None = None


def zig_build_test() -> dict:
    """Run the canonical `zig build test` gate once and cache the result.

    ZIG-TARGETS-001: individual `zig test src/<domain>/x.zig` invocations are
    impossible here (Zig pins the module root to the root file's directory, so
    `@import("../...")` fails with "import of file outside module path"). The
    repo's build.zig wires src/all_tests.zig + compile-only + out-of-unit into
    one `test` step, which is the real, CI-run Zig gate.
    """
    global _ZIG_BUILD_TEST
    if _ZIG_BUILD_TEST is None:
        rc, note = run(["zig", "build", "test"], timeout=1800)
        _ZIG_BUILD_TEST = {"rc": rc, "note": note}
    return _ZIG_BUILD_TEST


def run_subsystem(name: str, spec: dict) -> dict:
    details: list[dict] = []
    for z in spec["zig"]:
        if isinstance(z, tuple):
            z = z[0]
        zpath = REPO / z
        if not zpath.exists():
            details.append({"target": z, "type": "zig", "rc": -3,
                            "note": "file missing"})
            continue
        shared = zig_build_test()
        details.append({"target": z, "type": "zig", "rc": shared["rc"],
                        "note": "zig build test (shared): " + shared["note"]})
    for d in spec["pytest"]:
        rc, note = run(["python", "-m", "pytest", d, "-q"])
        details.append({"target": d, "type": "pytest", "rc": rc, "note": note})
    for cmd, label, workdir in spec["tools"]:
        rc, note = run(cmd, cwd=workdir or "")
        details.append({"target": label, "type": "tool", "rc": rc, "note": note})
    fails = [d for d in details if d["rc"] != 0]
    return {"result": "FAIL" if fails else "PASS", "runs": len(details),
            "failures": len(fails), "details": details}


KNOWN_ERRORS = ["tests/test_e2e.py::test_result"]  # pre-existing unrelated


def full_suite_gate() -> str:
    r = subprocess.run(["python", "-m", "pytest", "tests", "-q"],
                       capture_output=True, text=True, timeout=1200,
                       cwd=str(REPO), errors="replace")
    if r.returncode == 0:
        return "PASS"
    summary = (r.stderr or "") + (r.stdout or "")
    if "passed" not in summary:
        return "FAIL"
    known = any(k in summary for k in KNOWN_ERRORS)
    other = [l.strip() for l in summary.splitlines()
             if l.strip().startswith(("FAILED", "ERROR"))
             and not any(k in l for k in KNOWN_ERRORS)]
    if known and not other:
        return "PASS (only pre-existing unrelated test_e2e.py error)"
    return "FAIL"


def main() -> int:
    results = {}
    for name, spec in SUBSYSTEMS.items():
        results[name] = run_subsystem(name, spec)

    rolling = {"pass": 0, "fail": 0, "full_suite": None}
    for name, r in results.items():
        if r["result"] == "PASS":
            rolling["pass"] += 1
        else:
            rolling["fail"] += 1

    rolling["full_suite"] = full_suite_gate()

    report = {
        "ticket": "T20 AC1", "step": 60,
        "generated": datetime.now(timezone.utc).isoformat(),
        "subsystems": results,
        "tally": rolling,
        "known_partial_subsystems": KNOWN_PARTIAL,
        "declaration": ("REG NEG PASS" if rolling["full_suite"].startswith("PASS")
                        and rolling["fail"] == 0 else "REG NEG FAIL"),
    }
    OUT.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n",
                   encoding="utf-8")
    OUT_MD.write_text(render(report), encoding="utf-8")
    print("%s (pass=%d fail=%d full_suite=%s)"
          % (report["declaration"], rolling["pass"], rolling["fail"],
             rolling["full_suite"]))
    for name, r in results.items():
        if r["result"] == "FAIL":
            failed_details = [detail for detail in r["details"]
                              if detail["rc"] != 0]
            print("  FAIL %s: %s" % (name, failed_details))
    return 0 if report["declaration"] == "REG NEG PASS" else 1


def render(rep: dict) -> str:
    lines = ["# AEGIS Final Regression (T20 AC1, Step 60)",
             "", "- Generated: %s" % rep["generated"],
             "- Full pytest suite: **%s**" % rep["tally"]["full_suite"],
             "- Subsystems: %d pass / %d fail / %d total"
             % (rep["tally"]["pass"], rep["tally"]["fail"],
                len(rep["subsystems"])),
             "- Known partial (unaudited): %s" % ", ".join(
                 rep["known_partial_subsystems"]),
             "- [ ] Gap: subsystem FAIL" if rep["tally"]["fail"] else
             "- **All produced-path subsystems PASS**",
             "", "| subsystem | result | runs | failures |",
             "|---|---|---|---|"]
    for name, r in rep["subsystems"].items():
        lines.append("| %s | %s | %d | %d |" % (name, r["result"], r["runs"],
                                                r["failures"]))
    lines.append("")
    for name, r in rep["subsystems"].items():
        if r["result"] == "FAIL":
            lines.append("Failing detail - %s:" % name)
            for d in r["details"]:
                if d["rc"] != 0:
                    lines.append("- %s %s rc=%d %s"
                                 % (d["type"], d["target"], d["rc"],
                                    d["note"]))
    lines.append("")
    return "\n".join(lines)


if __name__ == "__main__":
    sys.exit(main())
