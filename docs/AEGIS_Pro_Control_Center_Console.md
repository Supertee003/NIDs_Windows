# AEGIS Command Control Center

**Current source:** `tools/aegisctl/console.py`, build source `8396bf01c312378a717000d891c989d40b4594ef`. This page describes the implemented `aegisctl console` menu. Product authority is detection-only: no console screen or component can authorize a production host effect. Mouth is an optional DEFCON/health presenter, not the Rust PEP or a WFP enforcement panel.

## Open the menu

From the repository root:

```powershell
.\scripts\aegis.ps1 console
```

The menu has these actions:

| Key | Action | Behavior |
|---|---|---|
| `1` | Start | Opens the supervised runtime and optional displays; admin role and elevation are required |
| `2` | Stop displays/session | Closes displays and the opener session; the Windows daemon service continues running |
| `3` | Restart display session | Closes then reopens the display session; it is not a daemon service restart |
| `4` | Status | Reads opener status and component registry |
| `5` | Watchdog | Queries AegisKeeper status |
| `6` | Mouth | Shows version or delegates optional display open/close to the opener |
| `7` | Rules | Displays the detection catalog read-only |
| `8` | Logs | Shows the latest events |
| `9` | Health | Shows runtime status, Bridge status and detection-only PEP/provider status |
| `A` | Graph | Opens the evidence-labeled threat graph |
| `B` | Quick gates | Runs truth verification and release artifact verification; not the full suite |
| `C` | Daemon | Shows daemon status and verifies forensic records |
| `0` | Exit | Closes the menu; it does not stop the runtime |

The console does not provide `--mode snapshot`, `--mode components`, or `--mode mouth-nose`. For direct read-only queries use the canonical CLI:

```powershell
python tools\aegisctl.py snapshot
python tools\aegisctl.py components
python tools\aegisctl.py forensic verify
```

## Operator and admin roles

Read-only views are available to either role. Start/stop/restart menu actions require the admin role and an elevated Windows shell:

```powershell
.\scripts\aegis.ps1 console --role admin
```

Rules in this menu are read-only. Validate a proposed rules file using `python tools\aegisctl.py rules validate`; this console does not reload rules. Runtime commands continue through the active v2 control protocol and its authorization checks.

Menu action `2` closes displays and the opener session only. Use the project’s canonical lifecycle procedure when a daemon service stop is actually required; do not infer service state from the console closing.

## Mouth and health interpretation

Menu action `6` is a small launcher/version menu for the optional Mouth display. Mouth obtains DEFCON from the core `system.health` read and may show a clearly labeled log-derived fallback when the core cannot be queried. The separate `MOUTH-HEALTH-001` pipe reports Mouth counters and whether its core probe is `RUNNING` or `UNREACHABLE`.

This menu action does not inspect the Nose-to-core packet path. Use `aegisctl snapshot`, `aegisctl components`, and event/forensic commands for those views. A process status, policy label, `enforce status`, or provider-ready field is not proof of a host effect.

## Source references

- [`OPERATOR-SURFACE-MATRIX.md`](OPERATOR-SURFACE-MATRIX.md) — view-to-command/API-to-runtime mapping.
- [`SCOPE.md`](SCOPE.md) — supported detection-only authority.
- [`AUTHORITY_MAP.json`](../AUTHORITY_MAP.json) and [`FLOW_MAP.json`](../FLOW_MAP.json) — machine-readable ownership and flows.
- [`PROJECT-COMPLETION-PLAN.md`](PROJECT-COMPLETION-PLAN.md) — remaining work and qualification gates.
