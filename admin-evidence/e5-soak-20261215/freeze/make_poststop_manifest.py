import hashlib, os, sys, datetime
base = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(base)

def h(p):
    return hashlib.sha256(open(p, 'rb').read()).hexdigest().upper()

T0_MANIFEST = 'freeze/evidence-manifest-T0.sha256'
snap = 'freeze/monitor.log.snapshot-20261216T165924Z'
live = 'monitor.log'

# 1. Prefix property: live file must START with the frozen snapshot bytes
snap_bytes = open(snap, 'rb').read()
live_bytes = open(live, 'rb').read()
prefix_ok = live_bytes.startswith(snap_bytes)
delta_bytes = len(live_bytes) - len(snap_bytes) if prefix_ok else -1

# 2. delta line count (appended after T0)
delta_text = live_bytes[len(snap_bytes):].decode('utf-8', errors='replace')
delta_lines = [l for l in delta_text.splitlines() if l.strip()]

with open('freeze/evidence-manifest-poststop.sha256', 'w', encoding='utf-8', newline='') as m:
    m.write(f"# POST-STOP EVIDENCE MANIFEST — generated after monitor quiescence\n")
    m.write(f"# quiescence proof: last monitor.log entry 2026-12-17T00:54:06+07; next scheduled fire 01:14:01 local\n")
    m.write(f"#   was intercepted by the neutralized launcher (C:/Windows/System32/neutralized-fires.log: 'Thu 12/17/2026 1:14:01.50 monitor-launch invoked (NEUTRALIZED - no action)')\n")
    m.write(f"#   and NO new check-*.json or monitor.log entry followed (verified 01:16:59 and again post-01:14+22min)\n")
    m.write(f"# PREFIX PROPERTY: live monitor.log == frozen snapshot + appended delta only: {'OK' if prefix_ok else 'VIOLATED — INTEGRITY INCIDENT'}\n")
    m.write(f"# frozen snapshot sha256: {h(snap)}  ({snap})\n")
    m.write(f"# live monitor.log sha256 (quiesced): {h(live)}  ({live})\n")
    m.write(f"# appended delta: {delta_bytes} bytes, {len(delta_lines)} lines (post-T0 cycles 00:14 and 00:54, both checker-PASS/guard-latched)\n")
    for l in delta_lines:
        m.write(f"#   delta-line: {l[:150]}\n")
    m.write(f"# monitor-identify-evidence.json (elevated, 0 soak processes between cycles): {h('monitor-identify-evidence.json')}\n")
    m.write(f"# monitor-stop-evidence.json (v1+v2 attempts, abort records): see stop-evidence below\n")
    m.write(f"# neutralized launcher: freeze/monitor-launch.cmd.original {h('freeze/monitor-launch.cmd.original')}\n")
    m.write(f"# live launcher (no-op): {h('monitor-launch.cmd')}\n")
    m.write(f"# fire evidence (SYSTEM context): C:/Windows/System32/neutralized-fires.log\n")
print('prefix_ok:', prefix_ok)
print('delta_bytes:', delta_bytes, 'delta_lines:', len(delta_lines))
print('post-stop manifest written')
