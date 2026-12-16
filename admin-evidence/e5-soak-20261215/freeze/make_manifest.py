import hashlib, os, sys, datetime
T0 = sys.argv[1]
base = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # evidence dir (freeze/ parent)
os.chdir(base)
snap = f'freeze/monitor.log.snapshot-{T0}'

def h(p):
    return hashlib.sha256(open(p, 'rb').read()).hexdigest().upper()

rows = []
for root, dirs, files in os.walk('.'):
    if 'freeze' in dirs:
        dirs.remove('freeze')
    if '__pycache__' in dirs:
        dirs.remove('__pycache__')
    for f in sorted(files):
        p = os.path.normpath(os.path.join(root, f)).replace(os.sep, '/')
        rows.append((p, os.path.getsize(p),
                     datetime.datetime.fromtimestamp(os.path.getmtime(p)).isoformat(),
                     h(p)))

with open('freeze/evidence-manifest-T0.sha256', 'w', encoding='utf-8', newline='') as m:
    m.write(f"# EVIDENCE FREEZE MANIFEST T0={T0} (UTC)\n")
    m.write("# monitor.log was LIVE at T0 (monitor process still running).\n")
    m.write("# The frozen artifact is the SNAPSHOT COPY recorded below, NOT the live file.\n")
    m.write("# Logging-stop is NOT claimed at T0. Post-stop delta is captured separately.\n")
    for p, s, mt, d in sorted(rows):
        m.write(f"{d}  {s}  {mt}  {p}\n")
    m.write(f"# SNAPSHOT COPY: {h(snap)}  {snap}\n")
    m.write(f"# LIVE monitor.log at T0 (point-in-time, expected to grow): {h('monitor.log')}  monitor.log\n")
print('manifest written; entries:', len(rows))
