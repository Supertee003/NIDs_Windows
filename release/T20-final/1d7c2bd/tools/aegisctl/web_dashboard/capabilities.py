"""Operator capability registry — the dashboard's map of the real system.

The console is a *projection*: every action an operator can take already
exists as an `aegisctl` command (docs/OPERATOR_COMMAND_MAP.md). This module
is the single machine-readable copy of that surface, so the dashboard cannot
invent a button the product does not have, and a command added to the CLI is
one row away from appearing in the UI.

Two roles, matching the control plane's impersonated-token gate
(`src/control/authorization.zig`): an elevated operator session is
`privileged`; anything else can only `read`.

`tests/tools/test_web_dashboard.py` pins every `cli` line to a real
subcommand, so drift fails the suite instead of the demo.
"""
from __future__ import annotations

import getpass
import os
import sys
from typing import Any, Iterable

#: Registry rows. `cli` is the exact command an operator would type; `panel`
#: names the console surface that shows the same data ("" = no panel).
CAPABILITIES: tuple[dict[str, Any], ...] = (
    # --- observe (read role) -------------------------------------------------
    {
        "id": "status",
        "group": "observe",
        "label": "Runtime status",
        "detail": "Subsystem rows with pids, plus the health document behind them.",
        "cli": "aegisctl status --json",
        "role": "read",
        "panel": "Overview",
    },
    {
        "id": "snapshot",
        "group": "observe",
        "label": "Operator snapshot",
        "detail": "One authoritative JSON document; the console polls the same builder.",
        "cli": "aegisctl snapshot",
        "role": "read",
        "panel": "Overview",
    },
    {
        "id": "metrics",
        "group": "observe",
        "label": "Runtime metrics",
        "detail": "Event, detection and error counters for the process lifetime.",
        "cli": "aegisctl metrics --json",
        "role": "read",
        "panel": "Overview",
    },
    {
        "id": "queue",
        "group": "observe",
        "label": "Pipeline queue by source",
        "detail": "Per-source ingress counters, depth and drops.",
        "cli": "aegisctl queue --json",
        "role": "read",
        "panel": "Kernel",
    },
    {
        "id": "events",
        "group": "observe",
        "label": "Raw event evidence",
        "detail": "Firehose over the canonical event log: count, stats, tail.",
        "cli": "aegisctl events tail --json",
        "role": "read",
        "panel": "Detection",
    },
    {
        "id": "incidents",
        "group": "observe",
        "label": "Incident counters",
        "detail": "Threat tracker totals and the open-incident detail.",
        "cli": "aegisctl incidents list --json",
        "role": "read",
        "panel": "Detection",
    },
    {
        "id": "xdr",
        "group": "observe",
        "label": "XDR correlation evidence",
        "detail": "Advisory host+network joins; read-only, never a host action.",
        "cli": "aegisctl xdr list --json",
        "role": "read",
        "panel": "Correlation",
    },
    {
        "id": "incidents-show",
        "group": "observe",
        "label": "Open one incident by id",
        "detail": "Scans the full tracker table, not the top-64 list.",
        "cli": "aegisctl incidents show --id <id> --json",
        "role": "read",
        "panel": "Detection",
    },
    {
        "id": "forensics-replay",
        "group": "maintain",
        "label": "Replay the forensic chain",
        "detail": "Integrity-only: re-verifies CRC + hash chain; never re-runs detection.",
        "cli": "aegisctl forensics replay --json",
        "role": "privileged",
        "panel": "Forensics",
    },
    {
        "id": "forensics",
        "group": "observe",
        "label": "Forensic ring integrity",
        "detail": "Hash-chain verification over retained records.",
        "cli": "aegisctl forensics verify --json",
        "role": "read",
        "panel": "System",
    },
    {
        "id": "rules-list",
        "group": "observe",
        "label": "Detection rules",
        "detail": "The ruleset the daemon loaded, next to the on-disk catalog.",
        "cli": "aegisctl rules list",
        "role": "read",
        "panel": "Rules",
    },
    {
        "id": "policy-list",
        "group": "observe",
        "label": "Evidence-verdict policies",
        "detail": "Signed policy lifecycle state; verdict labels only.",
        "cli": "aegisctl policy list",
        "role": "read",
        "panel": "Policy & Host-Effect Status",
    },
    {
        "id": "sensor-list",
        "group": "observe",
        "label": "Packet sensor adapters",
        "detail": "Npcap adapters plus which one the sensor actually bound.",
        "cli": "aegisctl sensor list --json",
        "role": "read",
        "panel": "Sensor",
    },
    {
        "id": "components",
        "group": "observe",
        "label": "Five components",
        "detail": "Core, Brain, Nose, Mouth, Bridge as concepts with pids.",
        "cli": "aegisctl components --json",
        "role": "read",
        "panel": "System",
    },
    {
        "id": "authority",
        "group": "observe",
        "label": "Authority invariant",
        "detail": "HELD or VIOLATED: the one-authority rule, checked.",
        "cli": "aegisctl authority --json",
        "role": "read",
        "panel": "",
    },
    {
        "id": "diagnose",
        "group": "observe",
        "label": "Structured diagnosis",
        "detail": "Deeper snapshot for when something looks wrong.",
        "cli": "aegisctl diagnose --json",
        "role": "read",
        "panel": "",
    },
    {
        "id": "fp-marks",
        "group": "observe",
        "label": "False-positive marks",
        "detail": "Advisory local feedback; never a suppression signal.",
        "cli": "aegisctl fp count",
        "role": "read",
        "panel": "Overview",
    },
    # --- administer (privileged role) ---------------------------------------
    {
        "id": "rules-add",
        "group": "administer",
        "label": "Add a detection rule",
        "detail": "Validated write of configs/Rules.json, then a live reload.",
        "cli": "aegisctl rules add --id <id> --rule-json '<json>'",
        "role": "privileged",
        "panel": "Rules",
    },
    {
        "id": "rules-update",
        "group": "administer",
        "label": "Edit a detection rule",
        "detail": "Merges the fields you change; ids are immutable.",
        "cli": "aegisctl rules update --id <id> --rule-json '<json>'",
        "role": "privileged",
        "panel": "Rules",
    },
    {
        "id": "rules-delete",
        "group": "administer",
        "label": "Delete a detection rule",
        "detail": "Removes the rule from the catalog on disk.",
        "cli": "aegisctl rules delete --id <id>",
        "role": "privileged",
        "panel": "Rules",
    },
    {
        "id": "rules-reload",
        "group": "administer",
        "label": "Reload rules into the daemon",
        "detail": "Atomic live-set swap; the daemon reports the new generation.",
        "cli": "aegisctl rules reload",
        "role": "privileged",
        "panel": "Rules",
    },
    {
        "id": "rules-validate",
        "group": "administer",
        "label": "Validate the ruleset",
        "detail": "Contract checks before any reload.",
        "cli": "aegisctl rules validate",
        "role": "read",
        "panel": "Rules",
    },
    {
        "id": "sensor-bind",
        "group": "administer",
        "label": "Rebind packet acquisition",
        "detail": "Moves capture to another adapter; no host effect.",
        "cli": "aegisctl sensor bind <adapter>",
        "role": "privileged",
        "panel": "Sensor",
    },
    {
        "id": "policy-reload",
        "group": "administer",
        "label": "Reload policy set",
        "detail": "Re-reads configs/policies.json into the live verdict set.",
        "cli": "aegisctl policy reload",
        "role": "privileged",
        "panel": "Policy & Host-Effect Status",
    },
    {
        "id": "policy-toggle",
        "group": "administer",
        "label": "Enable/disable verdicts",
        "detail": "Policy evidence labels only — detection is never gated.",
        "cli": "aegisctl policy enable | disable",
        "role": "privileged",
        "panel": "Policy & Host-Effect Status",
    },
    {
        "id": "policy-sign",
        "group": "administer",
        "label": "Sign the policy envelope",
        "detail": "Writes configs/policies.sig.json; the key stays outside the repository.",
        "cli": "aegisctl policy sign --doc configs/policies.json",
        "role": "privileged",
        "panel": "Forensics",
    },
    {
        "id": "policy-keygen",
        "group": "administer",
        "label": "Create the signing key + anchors",
        "detail": "One-time per host; public anchors go to configs/policy_trust.json.",
        "cli": "aegisctl policy keygen --key-id 1 --trust configs/policy_trust.json",
        "role": "privileged",
        "panel": "Forensics",
    },
    {
        "id": "enforcement",
        "group": "administer",
        "label": "Block / quarantine candidates",
        "detail": "Detection-only product: host effects are refused by design.",
        "cli": "aegisctl block list",
        "role": "privileged",
        "panel": "Policy & Host-Effect Status",
    },
    {
        "id": "mark-fp",
        "group": "administer",
        "label": "Mark a false positive",
        "detail": "Appends an advisory local mark; policy, rules and PEP untouched.",
        "cli": "aegisctl mark-fp <event_id> --runtime-id <32-hex> --reason '<text>'",
        "role": "read",
        "panel": "",
    },
    {
        "id": "runtime",
        "group": "administer",
        "label": "Start / stop the runtime",
        "detail": "Asks the daemon over the pipe; the opener owns OS processes.",
        "cli": "aegisctl start | stop",
        "role": "privileged",
        "panel": "",
    },
    # --- maintain (shell / gates, deliberately not a web action) ------------
    {
        "id": "readiness",
        "group": "maintain",
        "label": "Production readiness gate",
        "detail": "Verdict over the readiness checks.",
        "cli": "aegisctl readiness --json",
        "role": "read",
        "panel": "",
    },
    {
        "id": "truth",
        "group": "maintain",
        "label": "Truth artifacts verify",
        "detail": "Machine maps carry the build source commit and are current.",
        "cli": "python tools/truth.py verify",
        "role": "read",
        "panel": "",
    },
    {
        "id": "release",
        "group": "maintain",
        "label": "Release gate verify",
        "detail": "Signature, evidence index and release manifest checks.",
        "cli": "python tools/release_engineering.py --verify",
        "role": "read",
        "panel": "",
    },
    {
        "id": "service",
        "group": "maintain",
        "label": "Service control",
        "detail": "sc.exe only — bare `sc` is the Set-Content alias in PowerShell.",
        "cli": "sc.exe query AegisNids",
        "role": "privileged",
        "panel": "",
    },
)

GROUP_LABELS = {
    "observe": "Observe",
    "administer": "Administer",
    "maintain": "Maintain (shell)",
}


def is_elevated() -> bool:
    """True when this process runs with an elevated token.

    The control plane decides roles from the impersonated client token, so
    the console's own token is the honest predictor of what it may do.
    """
    if os.name != "nt":
        geteuid = getattr(os, "geteuid", None)
        return bool(geteuid and geteuid() == 0)
    try:
        import ctypes

        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:  # noqa: BLE001 - unknown privilege must read as least
        return False


def session() -> dict[str, Any]:
    """Describe the operator session that is looking at the console."""
    elevated = is_elevated()
    try:
        account = getpass.getuser()
    except Exception:  # noqa: BLE001
        account = "unknown"
    return {
        "elevated": elevated,
        "role": "privileged" if elevated else "read",
        "role_label": "ADMINISTRATOR" if elevated else "USER",
        "account": account,
        "python": sys.executable,
        "note": (
            "Elevated session: privileged control commands are allowed, "
            "and every one is still audited by the daemon."
            if elevated
            else "Standard session: the console is read-only here. Actions "
            "marked privileged need an elevated launch; the CLI path is "
            "shown for each."
        ),
    }


def items() -> list[dict[str, Any]]:
    """Registry rows in display order (group order is declared above)."""
    return [dict(row) for row in CAPABILITIES]


def by_group() -> Iterable[tuple[str, list[dict[str, Any]]]]:
    """Rows grouped for rendering, preserving declaration order."""
    grouped: dict[str, list[dict[str, Any]]] = {}
    for row in CAPABILITIES:
        grouped.setdefault(row["group"], []).append(dict(row))
    for name, rows in grouped.items():
        yield GROUP_LABELS.get(name, name.title()), rows
