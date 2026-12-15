# INSTALLATION_GUIDE.md — Phase 7 deliverable

**Head:** `9c7ff59` · Audience: operators installing on a Windows host

## Prerequisites
- Windows 10/11 x64 (or Server equivalent), admin rights for service/driver install
- Npcap installed (packet acquisition)
- Python 3.11+ (brain + control plane), Go 1.22+ and Zig 0.13.0 and Rust 1.88+ only if building from source

## Install from the release bundle
1. Verify checksums: `sha256sum -c SHA256SUMS` (all 7 artifacts)
2. Verify signature: `signatures.json` against the release key
3. Run as Administrator: deploy script (see admin-evidence/e5-soak-20261214/e5-deploy-20261215.ps1 as the canonical example) — it:
   - runs preflight (driver pin, service state, disk, perms)
   - stops the old service, installs `aegis_nids.exe` + `aegis_pep.dll` + `aegis-nose.exe` + 3 native DLLs + minifilter driver
   - restarts and runs post-boot preflight
4. Verify: `python tools/aegisctl.py health` → runtime_state RUNNING, degraded false, integrity CONTINUOUS

## Build from source
```
zig build                      # aegis_nids.exe (Tier-1)
cargo build --release          # aegis_pep.dll (Tier-3)
cmake -B build && cmake --build build   # 3 native adapter DLLs
cd nose && go build -o aegis-nose.exe .
python brain/windows_brain.py  # Tier-2 (started by the runtime)
```

## Verify the install
```
python tools/aegisctl.py status        # subsystem states
python tools/aegisctl.py forensics     # hash chain continuous
python tools/aegisctl.py xdr list      # advisory incidents
python -m pytest tests/ -q             # optional: full local suite
```

## Uninstall
Run `admin-evidence/e5-soak-20261214/e5-uninstall-rollback.ps1` (elevated):
deletes service + minifilter registration, verifies no orphan process; **logs
are preserved** under D:\AEGIS\logs for forensic continuity.
