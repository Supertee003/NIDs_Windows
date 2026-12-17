"""Post-install host preflight: the E5 gate for INSTALLER-BOOT-MODEL-001.

`RC-FINAL` §3 item 5 and `INSTALLER-BOOT-MODEL-001` end at the same wall: the
installers now ship demand-start services, an `AegisBootSequence` task and
`AEGIS_LOSS_BUDGET`, but nobody has run a fresh install, rebooted, and checked
what actually came up. That check is mechanical, so it should not depend on a
person remembering eight commands — and it must not be a checklist someone can
tick from memory.

This tool reads the host and answers one question: did this machine come up the
way the installer claims it will?

  * `AegisNids` is DEMAND_START (AUTO_START reproduces the 2026-11-11 boot
    failure: SCM starts the daemon before the demand-start drivers, the ring
    fills with no reader, and the daemon is degraded from its first second),
  * the service carries `AEGIS_LOSS_BUDGET` with the expected value,
  * `AegisBootSequence` exists, is enabled, runs as SYSTEM, last exited 0, and
    points at the loader *inside the install directory* (a lab host hand-fixed
    with an `admin-evidence` script is not an installed host),
  * `AegisWfp` and `AegisMinifilter` are RUNNING,
  * the daemon reports RUNNING, not degraded, with the same loss budget, and
  * `minifilter_ring_dropped` is 0 — the ring is drained by a reader that was
    running before the minifilter started,
  * secret provisioning is reported as WARNINGS (RB-025): the forensic-chain
    key file format and the *presence* (never the values) of
    `AEGIS_BRAIN_SECRET` / `AEGIS_RULES_HMAC_KEY`. Unset secrets degrade
    tamper-evidence/authentication silently today; warnings surface that
    without changing the fail-closed verdict.

Every check is fail-closed: an unreadable value is a failure, never a pass.

Usage:
    python tools/host_preflight.py --loss-budget 3500
    python tools/host_preflight.py --loss-budget 3500 --json admin-evidence/preflight.json

Exit codes:
    0  every check passed
    3  at least one check failed (the report names it)
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys

DEFAULT_INSTALL_DIR = r"C:\Program Files\AEGIS NIDS"
TASK_NAME = "AegisBootSequence"
SERVICE = "AegisNids"
EXPECTED_DRIVERS = ("AegisWfp", "AegisMinifilter")
LOADER_NAME = "boot-sequence.ps1"

# PREFLIGHT-BINDING-001: a PASS used to prove only that *some* loader ran. The
# 2026-11-20 window showed why that is not enough: the main-tree installer was
# run from the wrong directory and silently deployed the old runtime plus
# unsigned drivers. These pins bind the verdict to the exact signed bytes.
# Bound to the QLOSS-ETW-PACE-001 build source (`1814fa4`, merged as `a175c5c`):
# the daemon that carries the ETW pause, the two driver images that installer
# packaged from the owner-signed candidate `release/T20-final/531b2b1`, and that
# installer itself (`python tools/installer.py --package`). Every value was read
# off the host AFTER the install, so a host running anything else fails closed.
#
# PREFLIGHT-PIN-SOURCE-001 (2026-12-14, found prepping clean_host_e5): these
# pins described the PREVIOUS deploy's bytes — a fresh preflight after the next
# deploy failed honestly with `image_hash_runtime` because the pin was a stale
# literal. The install bytes are whatever the newest deploy artifact recorded;
# the expectation is read from it (`--expect-from-deploy`), falling back to
# these literals only when no deploy record is given.
INSTALLED_IMAGE_PINS = {
    "runtime": (
        r"C:\Program Files\AEGIS NIDS\runtime\aegis_nids.exe",
        "53A04449659D8E4BC9F3DFF4CDFB6AE473EEC21E4BF34E54C7D5ED87E0DB3267",
    ),
    "wfp": (
        r"C:\Windows\System32\drivers\aegis_wfp.sys",
        "DE6BC40B6BB36D1966B11BA325409DD62B089242CDFC3D92C0C9BEAEBA14B788",
    ),
    "minifilter": (
        r"C:\Windows\System32\drivers\aegis_minifilter.sys",
        "9DE36CBA581A146F211BEFDC01314639FEBF6DF75960F47AD7B4A795AD889A64",
    ),
}
INSTALLER_NAME = "aegis_setup.exe"
INSTALLER_SHA256 = "F5EA211CE2416126F82BCBFF825D2D62803BC1D4F33DEC48B7E87ECB3E8E730C"


def expected_pins_from_deploy(deploy_json: pathlib.Path) -> dict[str, str]:
    """Build {runtime|wfp|minifilter|installer: sha256} from a deploy record.

    The deploy artifact is the authority on what was installed (its
    `installed_hashes` were measured after the copy). The WFP/minifilter
    kernel images are not part of every bundle deploy — the driver swap is
    recorded in the deploy transcript, so an image missing from the record
    keeps its literal pin above (fail-closed to the last recorded install).
    """
    doc = json.loads(deploy_json.read_text(encoding="utf-8-sig"))
    installed = doc.get("installed_hashes") or doc.get("stage_hashes") or {}
    def h(name: str) -> str | None:
        v = installed.get(name)
        if isinstance(v, dict):
            return v.get("sha256")
        return v
    pins: dict[str, str] = {}
    if h("aegis_nids.exe"):
        pins["runtime"] = h("aegis_nids.exe")
    if h("aegis_wfp.sys"):
        pins["wfp"] = h("aegis_wfp.sys")
    if h("aegis_minifilter.sys") or h("sec_monitor.sys"):
        pins["minifilter"] = h("aegis_minifilter.sys") or h("sec_monitor.sys")
    if h("aegis_setup.exe"):
        pins["installer"] = h("aegis_setup.exe")
    return pins
BINDING_CHECK_IDS = (
    "image_hash_runtime", "image_hash_wfp", "image_hash_minifilter", "installer_hash",
)


# ── collectors ─────────────────────────────────────────────────────────────

def _run(argv: list[str], timeout: int = 30) -> str:
    try:
        proc = subprocess.run(
            argv, capture_output=True, text=True, timeout=timeout, check=False
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return f"ERROR {type(exc).__name__}: {exc}"
    return proc.stdout + proc.stderr


def service_config() -> dict:
    """`sc qc` for AegisNids: start type and binary path."""
    out = _run(["sc.exe", "qc", SERVICE])
    start = re.search(r"START_TYPE\s*:\s*\d+\s+(\w+)", out)
    binary = re.search(r"BINARY_PATH_NAME\s*:\s*(.+)", out)
    start_name = re.search(r"SERVICE_START_NAME\s*:\s*(\S+)", out)
    return {
        "start_type": start.group(1).strip() if start else None,
        "binary": binary.group(1).strip() if binary else None,
        "start_name": start_name.group(1).strip() if start_name else None,
        "raw_error": None if start else out.strip()[:400],
    }


def service_environment() -> dict:
    """The service Environment REG_MULTI_SZ, as the SCM will pass it."""
    out = _run(
        [
            "reg",
            "query",
            rf"HKLM\SYSTEM\CurrentControlSet\Services\{SERVICE}",
            "/v",
            "Environment",
        ]
    )
    match = re.search(r"Environment\s+REG_MULTI_SZ\s+(.+)", out)
    raw = match.group(1).strip() if match else None
    budget = None
    if raw:
        for token in raw.split():
            if token.upper().startswith("AEGIS_LOSS_BUDGET="):
                value = token.split("=", 1)[1].strip()
                budget = int(value) if value.lstrip("-").isdigit() else None
    return {"raw": raw, "loss_budget": budget, "raw_error": None if match else out.strip()[:400]}


def boot_task() -> dict:
    out = _run(["schtasks", "/query", "/tn", TASK_NAME, "/fo", "LIST", "/v"], timeout=60)
    if "cannot find" in out.lower() or "ERROR" in out:
        return {
            "exists": False,
            "state": None,
            "run_as": None,
            "last_result": None,
            "task_to_run": None,
            "raw_error": out.strip()[:400],
        }

    def field(name: str) -> str | None:
        found = re.search(rf"^{re.escape(name)}\s*:\s*(.*)$", out, re.MULTILINE)
        return found.group(1).strip() if found else None

    last = field("Last Result")
    last_result = int(last) if last and last.lstrip("-").isdigit() else None
    return {
        "exists": True,
        "state": field("Scheduled Task State"),
        "run_as": field("Run As User"),
        "last_result": last_result,
        "task_to_run": field("Task To Run"),
        "raw_error": None,
    }


def states(names: tuple[str, ...]) -> dict[str, str]:
    found: dict[str, str] = {}
    for name in names:
        out = _run(["sc.exe", "query", name])
        state = "UNKNOWN"
        for line in out.splitlines():
            if "STATE" in line:
                for token in line.split():
                    if token.isdigit():
                        state = {
                            1: "STOPPED",
                            2: "START_PENDING",
                            3: "STOP_PENDING",
                            4: "RUNNING",
                        }.get(int(token), "UNKNOWN")
                        break
        found[name] = state
    return found


def daemon_health() -> dict:
    try:
        sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
        from aegisctl.client import AegisClient  # noqa: PLC0415

        out = AegisClient().send("health")
        body = out.get("data") or out
        if isinstance(body, str):
            body = json.loads(body)
        return body if isinstance(body, dict) else {}
    except Exception as exc:  # noqa: BLE001 - an unreachable daemon is a result
        return {"error": f"{type(exc).__name__}: {exc}"}


def daemon_status() -> dict:
    try:
        sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
        from aegisctl.client import AegisClient  # noqa: PLC0415

        out = AegisClient().send("status")
        body = out.get("data") or out
        if isinstance(body, str):
            body = json.loads(body)
        return body if isinstance(body, dict) else {}
    except Exception as exc:  # noqa: BLE001
        return {"error": f"{type(exc).__name__}: {exc}"}


def image_hashes(repo_root: pathlib.Path | None = None) -> dict:
    """Hash the exact installer and deployed images. Unreadable -> None, which
    fails closed in evaluate(); no value is ever inferred from a path alone.
    """
    root = repo_root or pathlib.Path(__file__).resolve().parents[1]
    found: dict[str, str | None] = {}
    for name, (path, _want) in INSTALLED_IMAGE_PINS.items():
        try:
            f = pathlib.Path(path)
            found[name] = hashlib.sha256(f.read_bytes()).hexdigest() if f.is_file() else None
        except OSError:
            found[name] = None
    try:
        f = root / "dist" / INSTALLER_NAME
        found["installer"] = hashlib.sha256(f.read_bytes()).hexdigest() if f.is_file() else None
    except OSError:
        found["installer"] = None
    return found


SECRET_ENV_NAMES = ("AEGIS_BRAIN_SECRET", "AEGIS_RULES_HMAC_KEY")


def _registry_env_presence(hive_path: str, names: tuple[str, ...]) -> dict[str, bool]:
    """Presence-only view of a registry Environment key. Values are never
    returned, logged, or written into the report."""
    out = _run(["reg", "query", hive_path])
    return {
        name: bool(re.search(rf"^{re.escape(name)}\s+REG\w+", out, re.MULTILINE))
        for name in names
    }


def _presence_map(source: dict, names: tuple[str, ...]) -> dict[str, bool]:
    """name -> set?, from a name->value-or-bool mapping. Values are dropped."""
    return {name: bool(source.get(name)) for name in names}


def secret_facts(
    install_dir: str,
    *,
    environ: dict | None = None,
    machine_env: dict | None = None,
    user_env: dict | None = None,
) -> dict:
    """Secret-provisioning facts WITHOUT any secret value (RB-025, N-03/F-01).

    Returns booleans only: whether the forensic chain key file exists and has
    the daemon's expected 64-hex format, and whether each env secret is set
    in the process environment, the machine environment, or the user
    environment. The key file content is read only to validate its format;
    neither the key nor any env value can appear in the returned dict."""
    key_path = pathlib.Path(install_dir) / "configs" / "forensic_chain.key"
    key_present = False
    key_valid = False
    try:
        if key_path.is_file():
            key_present = True
            trimmed = key_path.read_text(encoding="ascii", errors="ignore").strip()
            key_valid = len(trimmed) == 64 and all(c in "0123456789abcdefABCDEF" for c in trimmed)
    except OSError:
        key_present, key_valid = False, False
    if environ is None:
        environ = dict(os.environ)
    if machine_env is None:
        machine_env = _registry_env_presence(
            r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager", SECRET_ENV_NAMES
        )
    if user_env is None:
        user_env = _registry_env_presence(r"HKCU\Environment", SECRET_ENV_NAMES)
    proc = _presence_map(environ, SECRET_ENV_NAMES)
    mach = _presence_map(machine_env, SECRET_ENV_NAMES)
    usr = _presence_map(user_env, SECRET_ENV_NAMES)
    return {
        "forensic_chain_key": {"present": key_present, "valid_format": key_valid},
        "env": {
            name: {
                "process": proc[name],
                "machine": mach[name],
                "user": usr[name],
            }
            for name in SECRET_ENV_NAMES
        },
    }


def verdict_for(checks: list[dict]) -> tuple[str, list[dict], list[dict]]:
    """(verdict, failed, warnings): warn-level checks never fail the verdict."""
    failed = [c for c in checks if not c["ok"] and c.get("level") != "warn"]
    warnings = [c for c in checks if not c["ok"] and c.get("level") == "warn"]
    return ("PASS" if not failed else "FAIL"), failed, warnings


# ── verdict ────────────────────────────────────────────────────────────────

def evaluate(
    facts: dict,
    *,
    loss_budget: int,
    install_dir: str = DEFAULT_INSTALL_DIR,
    min_uptime_min: float = 0.0,
    images: dict | None = None,
    expect_pins: dict[str, str] | None = None,
) -> list[dict]:
    """Return one record per check: {id, ok, detail}. Pure, so it is testable."""
    checks: list[dict] = []

    def add(check_id: str, ok: bool, detail: str, level: str = "fail") -> None:
        record: dict = {"id": check_id, "ok": bool(ok), "detail": detail}
        if level != "fail":
            record["level"] = level
        checks.append(record)

    service = facts.get("service") or {}
    start_type = service.get("start_type")
    add(
        "service_start_type",
        start_type == "DEMAND_START",
        f"{SERVICE} START_TYPE is {start_type or 'unreadable'}"
        + ("" if start_type == "DEMAND_START" else
           " — AUTO_START starts the daemon before its drivers (2026-11-11 boot failure)"),
    )

    env = facts.get("env") or {}
    env_budget = env.get("loss_budget")
    add(
        "service_loss_budget",
        env_budget == loss_budget,
        f"AEGIS_LOSS_BUDGET is {env_budget if env_budget is not None else 'unreadable'}"
        f" (expected {loss_budget})",
    )

    task = facts.get("task") or {}
    add(
        "boot_task_present",
        bool(task.get("exists")) and task.get("state") == "Enabled",
        f"{TASK_NAME} exists={task.get('exists')} state={task.get('state')}",
    )
    add(
        "boot_task_system",
        task.get("run_as") == "SYSTEM",
        f"{TASK_NAME} runs as {task.get('run_as') or 'unreadable'}",
    )
    add(
        "boot_task_last_result",
        task.get("last_result") == 0,
        f"{TASK_NAME} last result {task.get('last_result')}"
        + ("" if task.get("last_result") == 0 else " (non-zero: the loader failed)"),
    )

    command = (task.get("task_to_run") or "").replace('"', "")
    loader_ok = bool(command) and LOADER_NAME in command and install_dir.lower() in command.lower()
    add(
        "boot_task_loader_installed",
        loader_ok,
        f"loader is {command or 'unreadable'}"
        + ("" if loader_ok else f" — expected {LOADER_NAME} under {install_dir}"),
    )

    services = facts.get("services") or {}
    for name in EXPECTED_DRIVERS:
        add(
            f"driver_{name}",
            services.get(name) == "RUNNING",
            f"{name} is {services.get(name, 'MISSING')}",
        )

    health = facts.get("health") or {}
    if "error" in health:
        add("daemon_health", False, f"daemon health unavailable: {health['error']}")
    else:
        state = str(health.get("state", "")).upper()
        degraded = health.get("degraded") is True or state == "DEGRADED"
        add("daemon_health", state == "RUNNING" and not degraded, f"state={state} degraded={degraded}")
        integrity = health.get("data_integrity") or {}
        add(
            "daemon_loss_budget",
            integrity.get("loss_budget") == loss_budget,
            f"health loss_budget is {integrity.get('loss_budget')} (expected {loss_budget})",
        )
        ring = integrity.get("minifilter_ring_dropped")
        add(
            "minifilter_ring_clean",
            ring == 0,
            f"minifilter_ring_dropped is {ring if ring is not None else 'unreadable'}",
        )

        # SENSOR-BIND-001: a sensor bound to the Npcap loopback adapter still
        # reports RUNNING and still produces frames, but it sees no off-host
        # traffic — network detection, policy evaluation and XDR joins cannot
        # fire from it. This was the live state on 2026-12-07 while every
        # other check passed, so the gate has to name the binding.
        plane = health.get("data_plane") or {}
        loopback = plane.get("nose_interface_loopback")
        add(
            "nose_sensor_not_loopback",
            loopback is False,
            f"nose_interface_loopback is {loopback if loopback is not None else 'unreadable'}"
            + ("" if loopback is False else " — the sensor sees no off-host traffic"),
        )
        add(
            "nose_sensor_connected",
            plane.get("nose_connected") is True,
            f"nose_connected is {plane.get('nose_connected')}",
        )
        subsystems = health.get("subsystems") or {}
        if isinstance(subsystems, list):
            # Raw control-pipe responses carry a list of per-subsystem dicts;
            # the CLI normalizes to a name-keyed map. Accept both shapes.
            subsystems = {
                str(s.get("name")): s
                for s in subsystems
                if isinstance(s, dict) and s.get("name")
            }
        go_pid = ((subsystems.get("go") or {}) if isinstance(subsystems, dict) else {}).get("pid")
        add(
            "nose_sensor_pid",
            isinstance(go_pid, int) and go_pid > 0,
            f"go subsystem pid is {go_pid if go_pid is not None else 'unreadable'}",
        )
        # S7/N-06: rules fail closed at startup (0 rules = refuse to start)
        # but a missing policies.json only warns and runs with an empty
        # policy set. Surface that asymmetry as a warning when the daemon
        # reports the count; older daemons without the field are skipped.
        policies_loaded = health.get("policies_loaded")
        if isinstance(policies_loaded, int):
            add(
                "policies_loaded_nonzero",
                policies_loaded > 0,
                f"policies_loaded is {policies_loaded}"
                + (
                    ""
                    if policies_loaded > 0
                    else " — empty policy set (check configs/policies.json; daemon logs a startup warning)"
                ),
                level="warn",
            )

    # PREFLIGHT-BINDING-001: service state alone cannot distinguish the correct
    # signed payload from an old installer's unsigned images. Bind the verdict
    # to the exact bytes; an unreadable/missing value fails closed.
    hashes = images if isinstance(images, dict) else {}
    if not hashes and isinstance(facts.get("images"), dict):
        hashes = facts["images"]
    pins = expect_pins or {}
    for name, (path, want) in INSTALLED_IMAGE_PINS.items():
        # --expect-from-deploy overrides the literal pin per image (the deploy
        # record is the authority on what was installed); missing entries keep
        # the recorded-install literal, fail-closed.
        expected = str(pins.get(name) or want).lower()
        got = str(hashes.get(name) or "").lower() or None
        add(
            f"image_hash_{name}",
            got == expected,
            f"{path} sha256 is {got or 'unreadable'} (expected {expected})",
        )
    expected_installer = str(pins.get("installer") or INSTALLER_SHA256).lower()
    got_installer = str(hashes.get("installer") or "").lower() or None
    add(
        "installer_hash",
        got_installer == expected_installer,
        f"{INSTALLER_NAME} sha256 is {got_installer or 'unreadable'} "
        f"(expected {expected_installer})",
    )

    # RB-025/N-03: secret provisioning is WARNING-level by design. Unset
    # secrets degrade tamper-evidence (forensic chain falls back to unkeyed)
    # and brain-wire authentication (legacy-accept) silently; the preflight
    # must name that without turning the E5 verdict into a secrets gate —
    # final_audit binds PASS + the four image bindings, none of which change.
    secrets = facts.get("secrets")
    if isinstance(secrets, dict):
        chain_key = secrets.get("forensic_chain_key") or {}
        add(
            "secret_forensic_chain_key",
            bool(chain_key.get("present") and chain_key.get("valid_format")),
            f"forensic_chain.key present={chain_key.get('present')} "
            f"valid_format={chain_key.get('valid_format')} "
            "— legacy unkeyed chain until provisioned (RB-025)",
            level="warn",
        )
        env_presence = secrets.get("env") or {}
        for name, check_id, why in (
            (
                "AEGIS_BRAIN_SECRET",
                "secret_brain_hmac",
                "brain UDP offers stay in legacy-accept mode while unset",
            ),
            (
                "AEGIS_RULES_HMAC_KEY",
                "secret_rules_hmac",
                "rules HMAC tamper check stays off while unset",
            ),
        ):
            pres = env_presence.get(name) or {}
            is_set = bool(pres.get("process") or pres.get("machine") or pres.get("user"))
            add(
                check_id,
                is_set,
                f"{name} set(process={pres.get('process')}, machine={pres.get('machine')}, "
                f"user={pres.get('user')}) — {why} (RB-025; values never reported)",
                level="warn",
            )

    status = facts.get("status") or {}
    uptime_ms = status.get("uptime_ms")
    if not isinstance(uptime_ms, (int, float)):
        add("daemon_uptime", False, "daemon uptime unavailable")
    else:
        uptime_min = uptime_ms / 60_000
        add(
            "daemon_uptime",
            uptime_min >= min_uptime_min,
            f"daemon uptime {uptime_min:.1f} min (minimum {min_uptime_min:.1f})",
        )

    return checks


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--loss-budget", type=int, default=3500)
    parser.add_argument("--install-dir", default=DEFAULT_INSTALL_DIR)
    parser.add_argument(
        "--min-uptime-min",
        type=float,
        default=0.0,
        help="require the daemon to have been up at least this long (boot-order proof)",
    )
    parser.add_argument("--json", type=pathlib.Path, default=None)
    parser.add_argument(
        "--expect-from-deploy",
        type=pathlib.Path,
        default=None,
        help="read image/installer hash expectations from a deploy record "
             "(installed_hashes) instead of the built-in literal pins",
    )
    parser.add_argument(
        "--expect-pin",
        action="append",
        default=[],
        metavar="NAME=SHA256",
        help="operator-asserted expectation for one image (runtime|wfp|"
             "minifilter|installer), e.g. a kernel driver whose swap the deploy "
             "transcript recorded but whose hash the deploy.json lacks. Each pin "
             "is echoed into the artifact with its source so the binding stays "
             "auditable.",
    )
    parser.add_argument(
        "--expect-pin-basis",
        default="operator-asserted",
        help="where the --expect-pin values came from (recorded verbatim in "
             "the artifact, e.g. 'deploy transcript 2026-12-13 driver swap')",
    )
    args = parser.parse_args(argv)

    images = image_hashes()
    facts = {
        "service": service_config(),
        "env": service_environment(),
        "task": boot_task(),
        "services": states(EXPECTED_DRIVERS + (SERVICE,)),
        "health": daemon_health(),
        "status": daemon_status(),
        "images": images,
        "secrets": secret_facts(args.install_dir),
    }
    expect_pins: dict[str, str] = {}
    if args.expect_from_deploy:
        expect_pins.update(expected_pins_from_deploy(args.expect_from_deploy))
    for spec in args.expect_pin:
        name, _, sha = spec.partition("=")
        name = name.strip().lower()
        sha = sha.strip()
        if name not in INSTALLED_IMAGE_PINS and name != "installer":
            raise SystemExit(f"unknown pin name: {name}")
        if len(sha) != 64:
            raise SystemExit(f"pin for {name} is not a SHA-256: {spec}")
        expect_pins[name] = sha
    checks = evaluate(
        facts,
        loss_budget=args.loss_budget,
        install_dir=args.install_dir,
        min_uptime_min=args.min_uptime_min,
        images=images,
        expect_pins=expect_pins or None,
    )
    verdict, failed, warnings = verdict_for(checks)
    # PREFLIGHT-BINDING-EMIT-001: final_audit's clean_host_e5 binds a PASS
    # preflight to the deployed bytes via these three fields. They were
    # required by the audit but never emitted by this tool (the 2026-12-11
    # artifact predates the binding logic) — emit them now, derived from the
    # same checks, so a PASS is structurally machine-bound.
    report = {
        "verdict": verdict,
        "warnings": [{"id": c["id"], "detail": c["detail"]} for c in warnings],
        "checked_at_facts": facts,
        "loss_budget": args.loss_budget,
        "install_dir": args.install_dir,
        "expect_from_deploy": str(args.expect_from_deploy) if args.expect_from_deploy else None,
        "expect_pin_overrides": {
            k: {"sha256": v, "basis": args.expect_pin_basis}
            for k, v in expect_pins.items()
        },
        "binding_checks": {
            cid: next((c["ok"] for c in checks if c["id"] == cid), False)
            for cid in BINDING_CHECK_IDS
        },
        "runtime_sha256": (facts.get("images") or {}).get("runtime"),
        "loader": ((facts.get("task") or {}).get("task_to_run") or ""),
        "checks": checks,
        "failed": [c["id"] for c in failed],
    }
    text = json.dumps(report, indent=2)
    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(text + "\n", encoding="utf-8", newline="\n")
    print(text)
    return 0 if not failed else 3


if __name__ == "__main__":
    sys.exit(main())
