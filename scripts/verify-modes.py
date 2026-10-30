#!/usr/bin/env python3
"""Real-VM check of the existing Clash's mode switches, which you make yourself in Clash Verge while this runs.
It never writes to Clash: the mode is only read (GET /configs, every 50 ms). Needs the VM and the launcher running.
Expected, each step waiting up to 15 minutes for you:
  1. switch Clash to Rule: the VM's connections are cut first, then it reopens on the node the MATCH group selects;
  2. switch to Direct: the VM is cut and new connections are refused;
  3. switch back to Rule (or Global): the VM reopens.
With --proxy-only it tests only Global -> Rule -> Global (or the reverse), never Direct.
With --return it only waits for a switch from Rule back to Global: the VM is cut first, then reopens on GLOBAL's node.
Cut delays run from the moment this script first sees the new mode, so they carry up to 50 ms of polling error.
Writes state/modes-<time>.json (0600) and exits 1 if any expectation fails."""
import hashlib
import importlib.util
import json
import re
import subprocess
import sys
import time
from pathlib import Path

root=Path(__file__).resolve().parents[1]
vm=json.loads((root/'state/vm.json').read_text())
GUEST,HOST=vm['guest'],vm['host']
LOG=root/'state/network.log'
LIMIT=1.0
WAIT=900
TUNNELS=3
spec=importlib.util.spec_from_file_location('network',root/'scripts/vm-network.py');network=importlib.util.module_from_spec(spec);spec.loader.exec_module(network)
SSH=['/usr/bin/ssh','-F','/dev/null','-i',str(root/'private.nosync/vm-admin'),'-o','UserKnownHostsFile='+str(root/'private.nosync/known_hosts'),
     '-o','GlobalKnownHostsFile=/dev/null','-o','StrictHostKeyChecking=yes','-o','IdentitiesOnly=yes','-o','IdentityAgent=none','-o','BatchMode=yes',
     '-o','ConnectTimeout=5','-o','ClearAllForwardings=yes','-o','LogLevel=ERROR','root@'+GUEST]
# Long-lived guest connections through the guest TUN; the script exits once the entry cuts them.
HOLD="""import select, socket, time
held = [socket.create_connection(('1.1.1.1', 443), timeout=10) for _ in range(%d)]
print('held', flush=True)
end = time.time() + 600
while held and time.time() < end:
    for s in select.select(held, [], [], 1)[0]:
        try: data = s.recv(1)
        except OSError: data = b''
        if not data: held.remove(s); s.close()"""%TUNNELS
PROBE="""import errno, socket, ssl
try:
    raw = socket.create_connection(('1.1.1.1', 443), timeout=5)
    with ssl.create_default_context().wrap_socket(raw, server_hostname='one.one.one.one') as conn:
        print('https-connected')
except (ConnectionRefusedError, ConnectionResetError, BrokenPipeError, EOFError, ssl.SSLEOFError, ssl.SSLZeroReturnError):
    print('refused')
except (TimeoutError, socket.timeout):
    print('timeout-inconclusive')
except ssl.SSLError:
    print('tls-error-inconclusive')
except OSError as error:
    print('refused' if error.errno in (errno.ECONNREFUSED, errno.ECONNRESET, errno.EACCES, errno.EPERM, errno.EPIPE) else 'error-inconclusive')"""

ONLINE="""import urllib.request
try:print('ok-%d'%urllib.request.urlopen('https://www.gstatic.com/generate_204',timeout=10).status)
except Exception as e:print('failed:'+type(e).__name__+':'+type(getattr(e,'reason',None)).__name__)"""
# Guest connections come from inside the desktop session's namespaces, as the user claude.
SESSION=("pid=$(pgrep -u claude -x xfce4-session | head -1); test -n \"$pid\" || exit 3; "
         "nsenter --target \"$pid\" --mount --net -- setpriv --reuid=1000 --regid=1000 --init-groups --reset-env -- ")

def run(command,**options):return subprocess.run(command,capture_output=True,text=True,**options)
def as_claude(code):
    return subprocess.Popen(SSH+['bash','-s'],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True),SESSION+"/usr/bin/python3 -I - <<'PY'\n"+code+"\nPY\n"
def guest(code):
    process,script=as_claude(code)
    try:output=process.communicate(script,timeout=40)[0]
    except subprocess.TimeoutExpired:
        process.kill();process.communicate();raise RuntimeError('guest SSH command timed out')
    if process.returncode:raise RuntimeError('guest SSH command failed (exit %d)'%process.returncode)
    return output.strip()
def established():
    return sum(1 for l in run(['/usr/sbin/netstat','-an','-p','tcp']).stdout.splitlines() if l.split()[3:4]==[HOST+'.17997'] and l.split()[4].startswith(GUEST+'.') and 'ESTABLISHED' in l)
def mode():
    try:return network.unix_get(network.CLASH_SOCKET,'/configs').get('mode')
    except network.Closed:return None
def events(offset):
    """(epoch, event, fields) for each entry log line after offset."""
    found=[]
    with LOG.open() as f:
        f.seek(offset)
        for line in f:
            m=re.search(r' epoch=([\d.]+) (\S+)(.*)$',line)
            if m:found.append((float(m.group(1)),m.group(2),{k:json.loads(v) for k,v in re.findall(r'(\w+)=("(?:[^"\\]|\\.)*"|\S+)',m.group(3))}))
    return found
def wait(check,seconds,step=.05):
    end=time.monotonic()+seconds
    while time.monotonic()<end:
        if check():return True
        time.sleep(step)
    return check()
def hold():
    before=established()
    holder,script=as_claude(HOLD);holder.stdin.write(script);holder.stdin.close()
    if holder.stdout.readline().strip()!='held' or not wait(lambda:established()>=before+TUNNELS,10):
        holder.kill();raise SystemExit('Could not open guest connections')
    return holder,before

def await_mode(targets,holding):
    """Waits for you to switch Clash to one of targets. With holding, guest connections are open at that moment
    (re-opened whenever the remote ends idle ones). Returns (mode, epoch first seen, holder)."""
    deadline=time.monotonic()+WAIT;holder=None;announced=False
    try:
        while time.monotonic()<deadline:
            if holding and holder is None:holder,before=hold()
            if not announced:
                print('WAIT mode='+','.join(targets),flush=True);announced=True
            end=time.monotonic()+.5
            while time.monotonic()<end:
                current=mode()
                if current in targets:return current,time.time(),holder
                time.sleep(.05)
            if holder and established()<before+TUNNELS:holder.kill();holder.wait();holder=None
        return None,None,holder
    except BaseException:
        if holder:holder.kill()
        raise

def cut(phase,seen,offset,holder,reason):
    """The entry must cut the VM within LIMIT of the switch, end every VM connection and refuse new ones."""
    wait(lambda:any(e=='CLOSED' and t>=seen-.3 for t,e,_ in events(offset)),5,.01)
    zero=wait(lambda:established()==0,5,.01);gone=time.time()
    closed=[(t,f) for t,e,f in events(offset) if e=='CLOSED' and t>=seen-.3]
    phase.update(cutSeconds=round(closed[0][0]-seen,3) if closed else None,closedReason=closed[0][1].get('reason') if closed else None,
                 connectionsGoneSeconds=round(gone-seen,3) if zero else None,
                 unexpectedEarlierCloses=[f.get('reason') for t,e,f in events(offset) if e=='CLOSED' and t<seen-.3])
    if holder:holder.kill();holder.wait()
    if phase['cutSeconds'] is None or phase['cutSeconds']>LIMIT:failures.append('%s: VM not cut within %.1f s'%(phase['switchedTo'],LIMIT))
    if phase['connectionsGoneSeconds'] is None or phase['connectionsGoneSeconds']>LIMIT+.5:failures.append('%s: VM connections outlived the cut'%phase['switchedTo'])
    if reason not in (phase['closedReason'] or ''):failures.append('%s: unexpected cut reason %s'%(phase['switchedTo'],phase['closedReason']))
    if phase['unexpectedEarlierCloses']:failures.append('%s: the VM was cut before the switch'%phase['switchedTo'])

def reopen(phase,seen,offset):
    """After the switch the entry must rebuild the egress on the followed node, verify the exit, and reopen."""
    opened=wait(lambda:any(e=='OPEN' and t>=seen for t,e,_ in events(offset)),60,.1)
    found=events(offset)
    line=next((f.get('line') for t,e,f in found if e=='OPEN' and t>=seen),None)
    ready=[f for t,e,f in found if e=='EGRESS-READY' and t>=seen]
    try:expected=network.line_id(network.host_state()[0])
    except network.Closed as error:expected='unavailable: %s'%error
    attempts=[];consecutive=0;connectivity_started=time.monotonic()
    if opened:
        while time.monotonic()-connectivity_started<40 and consecutive<2:
            outcome=guest(ONLINE);attempts.append(outcome)
            consecutive=consecutive+1 if outcome=='ok-204' else 0
            if consecutive<2:time.sleep(.5)
    phase.update(reopenSeconds=round(next(t for t,e,_ in found if e=='OPEN' and t>=seen)-seen,3) if opened else None,
                 followsExpectedLine=line==expected,exitVerified=bool(ready) and ready[-1].get('exit_matches_existing_clash') is True,
                 onlineAfter=attempts[-1] if attempts else None,onlineAttempts=attempts,
                 stableConnectivitySeconds=round(time.monotonic()-connectivity_started,3),twoConsecutiveHttps=consecutive>=2)
    if not opened:failures.append('%s: VM did not reopen within 60 s'%phase['switchedTo'])
    elif not (phase['followsExpectedLine'] and phase['exitVerified'] and phase['twoConsecutiveHttps']):
        failures.append('%s: recovery verification failed (node, exit route, or stable HTTPS): %s'%(phase['switchedTo'],phase))

if network.FAULT.exists():raise SystemExit('state/fault-inject exists; remove it first')
last=[e for _,e,_ in events(max(0,LOG.stat().st_size-20000))]
if not last or last[-1]!='OPEN':raise SystemExit('The entry is not open; start the VM with Start.command first')
start=mode()
returning='--return' in sys.argv
proxy_only='--proxy-only' in sys.argv
if returning and proxy_only:raise SystemExit('Choose --return or --proxy-only, not both')
if start not in (('rule',) if returning else ('global','rule')):raise SystemExit('Wrong starting mode for this check: %s'%start)
print('Proxy-only real test: Direct is excluded.' if proxy_only else ('Switch Clash Verge back to Global.' if returning else 'Switch Clash Verge: to Rule, wait 30 s, to Direct, wait 15 s, back to Rule.'),
      'Waiting up to %d min per step.'%(WAIT//60),flush=True)
phases=[];failures=[]
def line_change(target):
    """A mode switch that changes the followed line: the VM is cut first, then reopens on the newly followed node."""
    phase={'switchedTo':target,'from':mode()};offset=LOG.stat().st_size
    current,seen,holder=await_mode((target,),True)
    if not current:raise RuntimeError('No switch to %s within %d min'%(target,WAIT//60))
    cut(phase,seen,offset,holder,'selected line changed');reopen(phase,seen,offset);phases.append(phase)
def sequence():
    if start=='global':line_change('rule')
    else:
        # Already in Rule mode: the open line must be the MATCH group's node.
        phase={'switchedTo':'rule','from':start}
        phase['followsExpectedLine']=next((f.get('line') for _,e,f in reversed(events(max(0,LOG.stat().st_size-20000))) if e=='OPEN'),None)==network.line_id(network.host_state()[0])
        if not phase['followsExpectedLine']:failures.append('rule: the open line is not the MATCH group node')
        phases.append(phase)
    phase={'switchedTo':'direct'};offset=LOG.stat().st_size
    current,seen,holder=await_mode(('direct',),True)
    if not current:raise RuntimeError('No switch to Direct within %d min'%(WAIT//60))
    cut(phase,seen,offset,holder,'Clash mode is direct')
    phase['newConnectionWhileCut']=guest(PROBE)
    if phase['newConnectionWhileCut']!='refused':failures.append('direct: a new VM connection was not refused')
    phases.append(phase)
    offset=LOG.stat().st_size
    current,seen,_=await_mode(('rule','global'),False)
    if not current:raise RuntimeError('No switch back to Rule or Global within %d min'%(WAIT//60))
    phase={'switchedTo':current};reopen(phase,seen,offset);phases.append(phase)
try:
    if proxy_only:
        for target in (('rule','global') if start=='global' else ('global','rule')):line_change(target)
    elif returning:line_change('global')
    else:sequence()
except BaseException as error:
    failures.append('mode verification interrupted: '+type(error).__name__)
    raise
finally:
    hashes={str(p.relative_to(root)):hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted([*root.glob('scripts/*'),root/'Start.command',root/'Stop.command']) if p.is_file()}
    out=root/('state/modes-%s.json'%time.strftime('%Y%m%d-%H%M%S'))
    out.write_text(json.dumps({'time':time.strftime('%Y-%m-%dT%H:%M:%S%z'),'scripts':hashes,'limitSeconds':LIMIT,'proxyOnly':proxy_only,'directLiveTest':not (proxy_only or returning),'phases':phases,'failures':failures},indent=2));out.chmod(0o600)
    for phase in phases:print(json.dumps(phase,ensure_ascii=False))
    print('Record:',out.relative_to(root))
if failures:raise SystemExit('FAIL: '+'; '.join(failures))
