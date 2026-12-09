# Capability × evidence level — 2026-12-09

Phase 6 asks for one row per declared capability with the level actually
reached. This table is that artifact. Nothing is rounded up: a capability that
has unit proof and no host proof says E2, even when a build of it is installed.

Levels: E1 static · E2 unit · E3 component · E4 system integration · E5 Windows
host · E6 production simulation · E7 release verification.

| Capability | Level reached | What shows it | Not proven |
|---|---|---|---|
| Minifilter host telemetry (file + process rows) | **E5** | Installed `aegis_minifilter.sys` (`C1CFA83D…`, 16 MiB ring) RUNNING; `aegisctl queue --json` reports `minifilter: {state: ok, reads: 24891, ring_written: 30504, rows: 30533, dropped: 0}` on 2026-12-09T16:30 | 24 h endurance (armed); unload/reload cycle |
| Network acquisition (Go Nose → pipe → queue) | **E5** | Service RUNNING with `nose_connected: true`, `nose_last_interface_id: 2037579089`, `nose_interface_loopback: false`, `nose_frames_read` advancing | Positive detection with a known-bad packet on this bundle |
| Detection rules and correlation | **E4** | `tests/integration`, `tests/e2e`, `tests/ips` suites; live pipeline fixtures | No on-host alert of a chosen rule in this window |
| Forensics (ring, hash chain, replay) | **E3** | `tests/forensics` 31, `tests/runtime/test_evidence_log_contract.py` | Cross-process read of a rotated file on this host |
| Control protocol and `aegisctl` | **E5** | Live `health`, `queue`, `status` calls against the installed service | Failure-path proof under a real broken pipe on this bundle |
| Web console | **E2** | `tests/tools/test_web_dashboard.py` incl. CSRF refusals | No browser session; #65 open for that proof only |
| Brain advisory wire | **E2** | CONTRACT-11 v2, `shared/vectors/brain_sensor_v2.json`, both sides tested | No cross-process pipe return measured on this host |
| Rust PEP (detection-only) | **E2** | `tests/pep`, ABI layout tests | Loaded-and-evaluating proof on this bundle |
| WFP telemetry / WFP driver | **E2** | Compiles (`aegis_wfp.sys` `027CA7AB…`); `tests/wfp` | Driver is **not installed** on this host; `capabilities.wfp: true` in health refers to the user-mode provider, not a loaded kernel driver |
| ETW helper | **E2** | Compiles; CONTRACT-12 documented layout | No live ETW session proof for this bundle |
| Federation | **E2** | `tests/federation`, `tests/contracts/test_federation_wire_v1.py` | No two-host run |
| Installer and service lifecycle | **E5 (install only)** | `deploy-bundle-20261209-161411/deploy.json`, `redeploy-20261209-161401/redeploy.json`, manifest regenerated from installed bytes | Upgrade, rollback, uninstall, clean-host install |
| Release package | **E7 (unsigned host-side check)** | `release/T20-final/1d7c2bd`: 264/264 files match `SHA256SUMS`; ed25519 signature verifies; gate PASS | Clean-checkout re-verification on a second machine |

## Two gaps this table exposes

1. **`health` does not carry the kernel telemetry provider state.** The
   minifilter block above exists only in `aegisctl queue --json`. A health-only
   reader therefore cannot see whether host telemetry is connected, stale or
   dropped; the same information arrives one command later, in another
   projection.
2. **`capabilities.wfp: true`** is printed by a service whose kernel WFP driver
   is not installed on this host. The field is true for the user-mode provider.
   A reader will take it as "WFP telemetry is active". The projection needs a
   separate name, or the kernel row it claims.
