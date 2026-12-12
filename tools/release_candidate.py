"""Release Candidate assembler (T20 AC3, Step 62).

Assembles the T20-era release candidate tree under
release/T20-final/<commit>/, following the legacy T20 layout
(bin/ configs/ docs/ + SHA-256 checksums), extended with:

  - SBOM.json            : build_manifest artifact inventory (from
                           1203-line manifest)
  - SHA256SUMS           : digests of every shipped file
  - signatures.json      : immutable-digest + policy signature reference
  - reports/             : T20 final audit / regression / golden-path
                           evidence + T17 performance results
  - KNOWN_LIMITATIONS.md : driver + installer partials, pre-existing
                           failures
  - ROLLBACK.md          : upgrade/rollback workflow (RB-005)

Usage:
    python tools/release_candidate.py             # assemble RC tree
    python tools/release_candidate.py --verify    # re-verify existing tree
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
RELEASE_ROOT = REPO / "release" / "T20-final"

REQUIRED_REPORTS = [
    "docs/gates/T20_100pct_audit.json",
    "docs/gates/T20_final_regression.json",
    "docs/gates/T17_benchmark_results.md",
]

BINARIES = [
    "zig-out/bin/aegis_nids.exe",
    "zig-out/bin/aegis_pep.dll", "zig-out/bin/aegis_wfp_user.dll",
    "zig-out/bin/aegis_etw_helper.dll", "zig-out/bin/aegis_fim_helper.dll",
    "zig-out/bin/aegis_fuzz.exe",
    # PKG-NOSE-001: the Go sensor is a canonical detection component
    # (src/… -> nose/main.go). It used to be installed straight from the repo
    # (installer.py STATIC_FILES) and was therefore absent from the signed
    # candidate tree, so SHA256SUMS never attested the exact bytes that drive
    # network acquisition. Ship it in bin/ so signing covers it.
    "nose/aegis-nose.exe",
]
# S2-05: driver images come from the WDK build outputs, the same two paths
# tools/installer.py, scripts/package_release.ps1 and installer/aegis.nsi ship.
# They used to be read from drivers/wfp_callout/, which holds sources plus a
# pre-EVT-231 .sys that no build target refreshes, so a candidate package could
# carry a driver that matches no source commit.
DRIVERS = ["build/x64/wfp/aegis_wfp.sys",
           "build/x64/minifilter/aegis_minifilter.sys"]
CORE_KEYS = ["config/Rules.json", "configs/Rules.json", "installer/aegis.nsi", "build.zig"]
RUNTIME_FILES = [
    "dist/aegis_bridge.exe",
    "dist/nose_dashboard.exe",
    "dist/windows_sec_monitor.exe",
    "dist/aegis_ipc.dll",
    "zig-out/bin/aegis_nids.exe",
    "zig-out/bin/sec_monitor.dll",
    "zig-out/bin/aegis_pep.dll",
    "zig-out/bin/aegis_wfp_user.dll",
    "zig-out/bin/aegis_etw_helper.dll",
    "zig-out/bin/aegis_fim_helper.dll",
    "configs/policies.json",
    "configs/canary_tests.json",
    "requirements.txt",
    "tools/aegisctl.py",
    "tools/upgrade_rollback.py",
    "tools/aegisctl/config.py",
]
RUNTIME_DIRS = ["brain", "tools/aegisctl"]

# PACKAGING-CACHE-001: a release tree is an artifact, not a workspace. Test and
# tool caches under brain/ used to be copied in and then signed: the first
# f5cc38e candidate shipped brain/aegis_brain_cython/.pytest_cache/, whose
# contents change on every test run and therefore made the signed tree
# unreproducible. Copy only what a runtime needs.
COPY_IGNORE = (
    "__pycache__", "*.pyc", "*.pyo",
    ".pytest_cache", ".mypy_cache", ".ruff_cache", ".hypothesis",
    ".DS_Store", "Thumbs.db",
)

# The fuzz executable is a test/support artifact; every other declared binary
# and both driver images are required in a release candidate.
REQUIRED_BINARY_INPUTS = tuple(
    rel for rel in BINARIES if Path(rel).name != "aegis_fuzz.exe"
)
REQUIRED_INPUT_FILES = tuple(dict.fromkeys(
    CORE_KEYS + RUNTIME_FILES + list(REQUIRED_BINARY_INPUTS) + DRIVERS
    + ["build_manifest.json"]
))
REQUIRED_INPUT_DIRS = tuple(RUNTIME_DIRS)


def git(*args: str) -> str:
    r = __import__("subprocess").run(["git", *args], capture_output=True,
                                     text=True, cwd=str(REPO))
    if r.returncode != 0:
        detail = (r.stderr or r.stdout).strip()
        raise RuntimeError("git %s failed: %s" % (" ".join(args), detail))
    return r.stdout.strip()


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def require_clean_checkout() -> None:
    status = git("status", "--porcelain", "--untracked-files=all")
    if status:
        raise RuntimeError(
            "release candidate assembly requires a clean checkout; "
            "working tree changes are present"
        )


def preflight_inputs() -> None:
    missing_files = [rel for rel in REQUIRED_INPUT_FILES
                     if not (REPO / rel).is_file()]
    missing_dirs = [rel for rel in REQUIRED_INPUT_DIRS
                    if not (REPO / rel).is_dir()]
    if missing_files or missing_dirs:
        missing = [*missing_files, *(rel + "/" for rel in missing_dirs)]
        raise FileNotFoundError(
            "release candidate required inputs missing: " + ", ".join(missing)
        )


def copy_tree(dst: Path, src: Path, sub: str) -> None:
    pieces = list(src.rglob("*")) if src.is_dir() else [src]
    for p in pieces:
        if p.is_dir():
            continue
        rel = p.relative_to(src)
        (dst.joinpath(sub, rel.parent)).mkdir(parents=True, exist_ok=True)
        shutil.copy2(p, dst.joinpath(sub, rel))
        if p.suffix == ".nsi":
            (dst.joinpath(sub, rel.parent)).mkdir(parents=True, exist_ok=True)


def assemble(commit: str) -> Path:
    out = RELEASE_ROOT / commit
    if out.exists():
        raise FileExistsError(
            "refusing to overwrite existing release candidate tree: %s" % out
        )
    require_clean_checkout()
    preflight_inputs()
    (out / "config").mkdir(parents=True, exist_ok=True)
    (out / "scripts").mkdir(exist_ok=True)
    (out / "bin").mkdir(exist_ok=True)
    (out / "drivers").mkdir(exist_ok=True)
    (out / "docs").mkdir(exist_ok=True)
    (out / "reports").mkdir(exist_ok=True)
    for rel in CORE_KEYS:
        if (REPO / rel).exists():
            dst = out / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(REPO / rel, dst)
    for s in (REPO / "scripts").glob("*"):
        if s.is_file():
            shutil.copy2(s, out / "scripts" / s.name)
    for rel in RUNTIME_FILES:
        src = REPO / rel
        if src.exists():
            dst = out / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)
    for rel in RUNTIME_DIRS:
        src = REPO / rel
        if src.is_dir():
            shutil.copytree(src, out / rel, dirs_exist_ok=True,
                            ignore=shutil.ignore_patterns(*COPY_IGNORE))
    for rel in BINARIES:
        p = REPO / rel
        if p.exists():
            shutil.copy2(p, out / "bin" / p.name)
    for rel in DRIVERS:
        p = REPO / rel
        if p.exists():
            (out / "drivers").mkdir(exist_ok=True)
            shutil.copy2(p, out / "drivers" / p.name)

    bm = json.loads((REPO / "build_manifest.json").read_text(encoding="utf-8"))
    sbom = {"commit": commit, "generated": datetime.now(timezone.utc).isoformat(),
            "source_commit": bm.get("source_commit"),
            "artifacts": len(bm.get("artifacts", [])),
            "artifact_paths": [a["path"] for a in bm.get("artifacts", [])]}
    (out / "SBOM.json").write_text(json.dumps(sbom, indent=2), encoding="utf-8")

    files = sorted(p for p in out.rglob("*") if p.is_file() and
                   p.name not in ("SHA256SUMS",))
    sums = []
    for f in files:
        rel = f.relative_to(out).as_posix()
        sums.append("%s  %s" % (sha256(f), rel))
    # newline="\n": a SHA256SUMS written with CRLF cannot be checked by
    # `sha256sum -c` on any POSIX tool (it reads the CR as part of the name),
    # so a fresh checkout could not verify the shipped bytes even though the
    # digests were right. The digest covers the bytes, not the line ending.
    with open(out / "SHA256SUMS", "w", encoding="ascii", newline="\n") as fh:
        fh.write("\n".join(sums) + "\n")

    sig = {"policy": "configs/Rules.json (ed25519 via src/policy/policy_signing.zig)",
           "immutable": "build_manifest digests match committed records",
           "commit": commit,
           "shipped_files": len(sums)}
    (out / "signatures.json").write_text(
        json.dumps(sig, indent=2) + "\n", encoding="utf-8")

    rep_out = out / "reports"
    report_map = {
        "docs/gates/T20_100pct_audit.json": "T20_100pct_audit.json",
        "docs/gates/T20_final_regression.json": "T20_final_regression.json",
        "docs/gates/T17_benchmark_results.md": "T17_benchmark_results.md",
        "docs/gates/T20_golden_path_evidence/%s/evidence.json"
        % commit: "T20_golden_path_evidence.json",
    }
    for rel, name in report_map.items():
        p = REPO / rel
        if p.exists():
            shutil.copy2(p, rep_out / name)

    (out / "KNOWN_LIMITATIONS.md").write_text(known_limitations(),
                                              encoding="utf-8")
    (out / "ROLLBACK.md").write_text(rollback_doc(), encoding="utf-8")
    return out


def known_limitations() -> str:
    return """# AEGIS T20 Release Candidate - Known Limitations

- Kernel drivers are test-signed and lab-gated: the WFP callout is
  observe-only and its block IOCTL hard-fails as unsupported; the product
  is detection-only and has no host-effect path. Block/quarantine requests
  are reported by the Rust PEP as ESCALATE reason 8, never as a filter or
  a host effect.
- The Rust PEP (rust-src/lib.rs -> aegis_pep.dll) is a detection-only policy
  evaluator; shield/ is SUPPORT-only (payload screening).
- The installer is generated by tools/installer.py (writes
  installer.generated.nsi; --package builds aegis-installer-*.exe with
  NSIS makensis, fail-closed when absent). The tracked installer/aegis.nsi
  is a superseded reference kept for history (see its in-file notice).
- Process command line is not available from either host process lane:
  Microsoft-Windows-Kernel-Process/ProcessStart (v0..v4) defines no
  CommandLine field, and the minifilter process record carries only the image
  path. R2003 (PowerShell download cradle) therefore cannot match a host
  process row; a real command-line source is a separate feature
  (PROCESS-CMDLINE-001).
- Pre-existing unrelated pytest ERROR tests/test_e2e.py::test_result.
- bandit / pip-audit are not installed locally; python security posture is
  covered by the security-scan CI job + tests/security suites.
- Release candidate assembled from the working tree at the pinned commit;
  binaries must be rebuilt from source for a production cut.
"""


def rollback_doc() -> str:
    return """# AEGIS T20 Release Candidate - Upgrade / Rollback

- Snapshot:   python tools/upgrade_rollback.py snapshot
- Inspect:    python tools/upgrade_rollback.py report --json
- Revert:     python tools/upgrade_rollback.py rollback --snapshot <id>
- Runbook:    docs/runbooks/RB-005-config-rollback.md
- Paired registry + config rollback coordinated through the control-plane
  IPC (src/control/handler_registry.zig over src/platform/win32_pipe.zig)
  with audit trail in logs/control_audit.ndjson.
"""


def verify_sums(tree: Path) -> tuple[bool, list[str]]:
    """Per-file digest check of a release tree's SHA256SUMS (DEEP-AUDIT #52).

    The release board previously verified only the detached signature over
    the SHA256SUMS bytes — a listed artifact could be tampered after signing
    without failing the board. Every listed file must exist and still match
    its recorded digest.
    """
    errors = []
    sums = (tree / "SHA256SUMS").read_text(encoding="ascii").splitlines()
    for line in sums:
        # Both digest spellings exist in this repo's release trees: lowercase
        # `sha256sum` style and the uppercase PowerShell packager style, each
        # with an optional binary-mode `*` before the path. Digests are hex:
        # compare case-insensitively, never by spelling.
        match = re.fullmatch(r"([0-9A-Fa-f]{64})[ \t]\*?(.+)", line.strip())
        if not match:
            errors.append("malformed SHA256SUMS line: %s" % line[:80])
            continue
        digest, rel = match.group(1).lower(), match.group(2).strip()
        f = tree / rel
        if not f.exists():
            errors.append("missing file %s" % rel)
        elif sha256(f) != digest:
            errors.append("digest mismatch %s" % rel)
    return (not errors), errors


def verify(tree: Path) -> tuple[bool, list[str]]:
    errors = []
    sums_ok, sums_errors = verify_sums(tree)
    errors.extend(sums_errors)
    for req in ["SBOM.json", "signatures.json", "KNOWN_LIMITATIONS.md",
                "ROLLBACK.md", "reports"]:
        if not (tree / req).exists():
            errors.append("missing %s" % req)
    if not (tree / "bin").exists():
        errors.append("missing bin/")
    for rel in REQUIRED_BINARY_INPUTS:
        packaged = tree / "bin" / Path(rel).name
        if not packaged.is_file():
            errors.append("missing binary bin/%s" % Path(rel).name)
    for rel in DRIVERS:
        packaged = tree / "drivers" / Path(rel).name
        if not packaged.is_file():
            errors.append("missing driver drivers/%s" % Path(rel).name)
    for rel in RUNTIME_FILES:
        if not (tree / rel).exists():
            errors.append("missing runtime file %s" % rel)
    if not (tree / "brain" / "windows_brain.py").exists():
        errors.append("missing runtime file brain/windows_brain.py")
    if not (tree / "tools" / "aegisctl.py").exists():
        errors.append("missing runtime file tools/aegisctl.py")
    if not (tree / "tools" / "aegisctl").is_dir():
        errors.append("missing runtime package tools/aegisctl/")
    for rel in ("config/Rules.json", "configs/Rules.json", "configs/canary_tests.json"):
        if not (tree / rel).exists():
            errors.append("missing config file %s" % rel)
    return (not errors), errors


def choose_verify_tree(explicit: str | Path | None) -> tuple[Path | None, str]:
    """Pin the tree that --verify checks.

    RC-VERIFY-PIN-001: `sorted(glob)[-1]` silently verified whichever candidate
    happened to sort last (an obsolete `bece8f1` at this head), so a bare
    `--verify` could report FAIL on a healthy candidate or PASS on a stale one.
    An explicit `--dir` is authority; otherwise only an unambiguous single
    candidate is accepted. Ambiguity is a refusal, never a guess.
    """
    if explicit is not None:
        return Path(explicit), ""
    candidates = sorted(
        p for p in RELEASE_ROOT.glob("*/") if p.is_dir()
    ) if RELEASE_ROOT.exists() else []
    if len(candidates) == 1:
        return candidates[0], ""
    names = ", ".join(p.name for p in candidates) or "none"
    return None, (
        "ambiguous release candidates (%s): pass --dir release/T20-final/<candidate> "
        "to pin the tree you intend to verify" % names
    )


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="T20 release candidate")
    ap.add_argument("--verify", action="store_true",
                    help="re-verify an existing candidate tree")
    ap.add_argument("--dir", type=Path, default=None,
                    help="candidate tree to verify (required when >1 candidate exists)")
    args = ap.parse_args(argv)
    commit = git("rev-parse", "--short", "HEAD")

    if args.verify:
        tree, error = choose_verify_tree(args.dir)
        if tree is None:
            print("RC VERIFY REFUSED: " + error, file=sys.stderr)
            return 2
        ok, errors = verify(tree)
        print("%s: %s %s" % ("RC VERIFY PASS" if ok else "RC VERIFY FAIL",
                             tree, "" if ok else errors))
        return 0 if ok else 1

    tree = assemble(commit)
    ok, errors = verify(tree)
    print("%s: %s (%d files, %s)"
          % ("RC PASS" if ok else "RC FAIL", tree,
             len(list(tree.rglob("*"))), sha256(tree / "SBOM.json")[:16]))
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 0 if ok else 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
