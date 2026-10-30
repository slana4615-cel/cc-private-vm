#!/usr/bin/env python3
"""Measures how long the VM keeps network access after the host proxy turns off, its state becomes unconfirmable,
or the selected line changes. Never touches the existing Clash: each case is simulated through the host-only file
state/fault-inject, which the entry reads on every state check. Needs the VM and the launcher running.
Writes state/killswitch-<time>.json (0600) and exits 1 if any cut takes longer than LIMIT seconds."""
import hashlib
import json
import re
import statistics
import subprocess
import sys
import time
from pathlib import Path

root=Path(__file__).resolve().parents[1]
vm=json.loads((root/'state/vm.json').read_text())
GUEST,HOST=vm['guest'],vm['host']
FAULT=root/'state/fault-inject'
LOG=root/'state/network.log'
LIMIT=1.0
RUNS=int(sys.argv[sys.argv.index('--runs')+1]) if '--runs' in sys.argv else 10
TUNNELS=3
SSH=['/usr/bin/ssh','-F','/dev/null','-i',str(root/'private.nosync/vm-admin'),'-o','UserKnownHostsFile='+str(root/'private.nosync/known_hosts'),
     '-o','GlobalKnownHostsFile=/dev/null','-o','StrictHostKeyChecking=yes','-o','IdentitiesOnly=yes','-o','IdentityAgent=none','-o','BatchMode=yes',
     '-o','ConnectTimeout=5','-o','ClearAllForwardings=yes','-o','LogLevel=ERROR','root@'+GUEST]
# Long-lived guest connections through the guest TUN, as an application would open them; held until the entry cuts them.
HOLD="""import select, socket, time
held = [socket.create_connection(('1.1.1.1', 443), timeout=10) for _ in range(%d)]
print('held', flush=True)
end = time.time() + 30
while held and time.time() < end:
    for s in select.select(held, [], [], 1)[0]:
        try: data = s.recv(1)
        except OSError: data = b''
        if not data: held.remove(s); s.close()"""%TUNNELS   # exits as soon as the entry cuts the connections
PROBE="import errno, socket, ssl\ntry:\n    raw = socket.create_connection(('1.1.1.1', 443), timeout=5)\n    with ssl.create_default_context().wrap_socket(raw, server_hostname='one.one.one.one') as conn:\n        print('https-connected')\nexcept (ConnectionRefusedError, ConnectionResetError, BrokenPipeError, EOFError, ssl.SSLEOFError, ssl.SSLZeroReturnError):\n    print('refused')\nexcept (TimeoutError, socket.timeout):\n    print('timeout-inconclusive')\nexcept ssl.SSLError:\n    print('tls-error-inconclusive')\nexcept OSError as error:\n    print('refused' if error.errno in (errno.ECONNREFUSED, errno.ECONNRESET, errno.EACCES, errno.EPERM, errno.EPIPE) else 'error-inconclusive')"

def run(command,**options):return subprocess.run(command,capture_output=True,text=True,**options)
# Guest connections come from inside the desktop session's namespaces, as the user claude.
SESSION=("pid=$(pgrep -u claude -x xfce4-session | head -1); test -n \"$pid\" || exit 3; "
         "nsenter --target \"$pid\" --mount --net -- setpriv --reuid=1000 --regid=1000 --init-groups --reset-env -- ")
def as_claude(code,**options):
    return subprocess.Popen(SSH+['bash','-s'],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True,**options),SESSION+"/usr/bin/python3 -I - <<'PY'\n"+code+"\nPY\n"
def established():
    return sum(1 for l in run(['/usr/sbin/netstat','-an','-p','tcp']).stdout.splitlines() if l.split()[3:4]==[HOST+'.17997'] and l.split()[4].startswith(GUEST+'.') and 'ESTABLISHED' in l)
def events(offset):
    with LOG.open() as f:
        f.seek(offset)
        return [(float(m.group(1)),m.group(2)) for m in (re.search(r' epoch=([\d.]+) (\S+)',l) for l in f) if m]
def wait(check,seconds,step=.05):
    end=time.monotonic()+seconds
    while time.monotonic()<end:
        if check():return True
        time.sleep(step)
    return check()
def last_event():
    found=events(max(0,LOG.stat().st_size-20000))
    return found[-1][1] if found else None

if FAULT.exists():raise SystemExit('state/fault-inject already exists; remove it first')
if not wait(lambda:last_event()=='OPEN',60,.5):raise SystemExit('The entry is not open; start the VM with Start.command first')
results={};probes={}
try:
    for mode in ('unavailable','hang','off','switch'):
        cuts=[];seen=[]
        for _ in range(RUNS):
            if not wait(lambda:last_event()=='OPEN',60,.2):raise SystemExit('Entry did not reopen after %s'%mode)
            before=established()
            holder,script=as_claude(HOLD);holder.stdin.write(script);holder.stdin.close()
            if holder.stdout.readline().strip()!='held' or not wait(lambda:established()>=before+TUNNELS,10):
                holder.kill();raise SystemExit('Could not open guest connections')
            offset=LOG.stat().st_size
            started=time.time();FAULT.write_text(mode)
            wait(lambda:any(event=='CLOSED' and stamp>=started for stamp,event in events(offset)),5,.01)
            zero=wait(lambda:established()==0,5,.01);gone_at=time.time()
            closed=[stamp for stamp,event in events(offset) if event=='CLOSED' and stamp>=started]
            cuts.append(round(closed[0]-started,3) if closed else None);seen.append(round(gone_at-started,3) if zero else None)
            if mode not in probes:
                prober,script=as_claude(PROBE)
                try:probes[mode]=prober.communicate(script,timeout=30)[0].strip()
                except subprocess.TimeoutExpired:
                    prober.kill();prober.communicate();raise RuntimeError('guest refusal probe timed out')
                if prober.returncode:raise RuntimeError('guest refusal probe failed (SSH exit %d)'%prober.returncode)
            FAULT.unlink();holder.kill();holder.wait()
        results[mode]={'entryCutSeconds':cuts,'connectionsGoneSeconds':seen,
                       'maxCut':max(c for c in cuts if c is not None) if all(c is not None for c in cuts) else None,
                       'meanCut':round(statistics.mean(cuts),3) if all(c is not None for c in cuts) else None,'newConnectionWhileCut':probes.get(mode)}
finally:
    FAULT.unlink(missing_ok=True)
failures=[mode for mode,r in results.items() if r['maxCut'] is None or r['maxCut']>LIMIT or None in r['connectionsGoneSeconds'] or max(r['connectionsGoneSeconds'])>LIMIT+.5 or r['newConnectionWhileCut']!='refused']
hashes={str(p.relative_to(root)):hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted([*root.glob('scripts/*'),root/'Start.command',root/'Stop.command']) if p.is_file()}
out=root/('state/killswitch-%s.json'%time.strftime('%Y%m%d-%H%M%S'))
out.write_text(json.dumps({'time':time.strftime('%Y-%m-%dT%H:%M:%S%z'),'scripts':hashes,'runsPerCase':RUNS,'guestConnectionsPerRun':TUNNELS,
                           'limitSeconds':LIMIT,'results':results,'failures':failures},indent=2));out.chmod(0o600)
for mode,r in results.items():
    print('%-12s max cut %.3f s, mean %.3f s, connections gone by %.3f s, new connection while cut: %s'%(mode,r['maxCut'] or -1,r['meanCut'] or -1,max(s for s in r['connectionsGoneSeconds'] if s is not None),r['newConnectionWhileCut']))
print('Record:',out.relative_to(root))
if failures:raise SystemExit('FAIL: '+', '.join(failures))
