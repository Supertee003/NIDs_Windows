#!/usr/bin/env python3
"""Write requirements.lock from the interpreter that is running this repo.

`requirements.txt` says what the product supports (`>=` ranges). This tool says
which exact versions produced the current release candidate, so two builds a
month apart resolve the same bytes. It only records versions that are actually
installed here; anything listed in requirements.txt but absent is written as a
comment, never invented.

Usage:
    python tools/lock_requirements.py            # rewrite requirements.lock
    python tools/lock_requirements.py --check    # exit 1 when the lock is stale
"""
from __future__ import annotations

import argparse
import platform
import re
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
REQUIREMENTS = REPO / "requirements.txt"
LOCK = REPO / "requirements.lock"
HEADER = (
    "# AEGIS NIDS runtime lock - exact versions observed on the release host.\n"
    "# requirements.txt states the supported range; this file states the bytes\n"
    "# that produced the current release candidate, so two builds a month apart\n"
    "# resolve to the same versions.\n"
    "# Regenerate with: python tools/lock_requirements.py\n"
    f"# python: {platform.python_version()}  platform: {platform.platform()}\n\n"
)


def wanted() -> list[str]:
    names: list[str] = []
    for line in REQUIREMENTS.read_text(encoding="utf-8").splitlines():
        line = line.split("#")[0].strip()
        match = re.match(r"^([A-Za-z0-9_.\-]+)", line)
        if match:
            names.append(match.group(1))
    return names


def installed() -> dict[str, tuple[str, str]]:
    out = subprocess.run([sys.executable, "-m", "pip", "freeze"],
                         capture_output=True, text=True, check=False).stdout
    table: dict[str, tuple[str, str]] = {}
    for line in out.splitlines():
        if "==" not in line or "@" in line:
            continue
        name, version = line.split("==", 1)
        table[name.strip().lower()] = (name.strip(), version.strip())
    return table


def render() -> str:
    table = installed()
    pinned: list[str] = []
    absent: list[str] = []
    seen: set[str] = set()
    for name in wanted():
        key = name.lower()
        if key in seen:
            continue
        seen.add(key)
        if key in table:
            real, version = table[key]
            pinned.append(f"{real}=={version}")
        else:
            absent.append(name)
    text = HEADER + "\n".join(pinned) + "\n"
    if absent:
        text += ("\n# listed in requirements.txt but not installed on this host\n"
                 + "".join(f"# - {name}\n" for name in absent))
    return text


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", action="store_true",
                    help="exit 1 when requirements.lock does not match this interpreter")
    args = ap.parse_args(argv)
    text = render()
    if args.check:
        current = LOCK.read_text(encoding="utf-8") if LOCK.is_file() else ""
        if current != text:
            print("FAIL: requirements.lock does not match this interpreter; rerun without --check")
            return 1
        print("OK: requirements.lock matches this interpreter")
        return 0
    LOCK.write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {LOCK.relative_to(REPO)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
