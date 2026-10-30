#!/usr/bin/env python3
"""Disruptive lifecycle verification: starts and stops this project's launcher, reboots the guest, then stops the VM.
Requires --confirm-disruptive and a running VM with nothing open in the guest session.
Never forces power-off, never uses killall, and only signals PIDs whose command line belongs to this project.
Writes state/lifecycle-<time>.json (0600) and exits 1 if any expectation fails."""
import hashlib
import json
import os
import re
import signal
import subprocess
import sys
import time
from pathlib import Path

root=Path(__file__).resolve().parents[1]
vm=json.loads((root/'state/vm.json').read_text())
GUEST,HOST,ID=vm['guest'],vm['host'],vm['uuid'].upper()
CLI='/Applications/UTM.app/Contents/MacOS/utmctl'
SSH=['/usr/bin/ssh','-F','/dev/null','-i',str(root/'private.nosync/vm-admin'),'-o','UserKnownHostsFile='+str(root/'private.nosync/known_hosts'),
     '-o','GlobalKnownHostsFile=/dev/null','-o','StrictHostKeyChecking=yes','-o','IdentitiesOnly=yes','-o','IdentityAgent=none','-o','BatchMode=yes',
     '-o','ConnectTimeout=5','-o','ClearAllForwardings=yes','-o','LogLevel=ERROR','root@'+GUEST]
# Desktop session components that hold no user work; anything else open in the guest stops the test.
DESKTOP=('systemd','(sd-pam)','xfce4-session','xfwm4','xfsettingsd','xfdesktop','xfconfd','xfce4-panel','panel-','ssh-agent','gpg-agent',
         'dbus-daemon','Thunar','at-spi','pulseaudio','pipewire','wireplumber','gvfs','xfce4-notifyd','tumblerd','polkit')
ONLINE="""import urllib.request
try:print('ok-%d'%urllib.request.urlopen('https://www.gstatic.com/generate_204',timeout=10).status)
except Exception as e:print('failed:'+type(e).__name__)"""
results=[]

def run(command,**options):return subprocess.run(command,capture_output=True,text=True,**options)
def ssh(command,timeout=60):
    try:return run(SSH+['bash','-s'],input=command,timeout=timeout).stdout.strip()
    except subprocess.TimeoutExpired:return ''
# Checked from inside the desktop session's namespaces, as the user claude.
SESSION=("pid=$(pgrep -u claude -x xfce4-session | head -1); test -n \"$pid\" || { echo no-session; exit 3; }; "
         "nsenter --target \"$pid\" --mount --net -- setpriv --reuid=1000 --regid=1000 --init-groups --reset-env -- ")
def online():return ssh(SESSION+"/usr/bin/python3 -I - <<'PY'\n"+ONLINE+"\nPY\n") or 'ssh-failed'
def bridge_up():return 'inet %s '%HOST in run(['/sbin/ifconfig','-a']).stdout
def vm_state():return run([CLI,'status',ID]).stdout.strip()
def project():
    """This project's launcher, entry, egress guard and egress core."""
    found=[]
    for line in run(['/bin/ps','-axo','pid=,pgid=,command=']).stdout.splitlines():
        m=re.search(r'scripts/(start|vm-network|egress-guard)\.py|(cc-vm-egress) ',line)
        if m:found.append((int(line.split()[0]),int(line.split()[1]),m.group(1) or m.group(2)))
    return found
def listening():return any(l.split()[3]==HOST+'.17997' for l in run(['/usr/sbin/netstat','-an','-p','tcp']).stdout.splitlines() if 'LISTEN' in l)
def gone():return not project() and not listening()
def launcher_file():return (root/'state/launcher.json').exists()
def wait(check,seconds):
    end=time.monotonic()+seconds
    while time.monotonic()<end:
        if check():return True
        time.sleep(.5)
    return check()
def launch():
    """Starts Start.command in its own session, so its process group holds only the launcher and its helper."""
    child=os.fork()
    if child==0:
        if os.fork():os._exit(0)
        os.setsid();os.chdir(root)
        null=os.open(os.devnull,os.O_RDWR)
        for number in (0,1,2):os.dup2(null,number)
        os.execv('/bin/zsh',['/bin/zsh',str(root/'Start.command')])
    os.waitpid(child,0)
    if not wait(lambda:listening() and any(script=='cc-vm-egress' for _,_,script in project()),60):raise SystemExit('Launcher did not become ready; stopping the test')
    # The VM opens only after the dedicated egress is verified on the selected node.
    if not wait(lambda:online()=='ok-204',60):raise SystemExit('VM did not come online through the dedicated egress; stopping the test')
    return next(pid for pid,_,script in project() if script=='start')
def record(name,ok,**detail):
    results.append({'name':name,'ok':bool(ok),**detail});print('PASS' if ok else 'FAIL',name,detail,flush=True)
def rebooted():
    try:return float(ssh("cut -d' ' -f1 /proc/uptime",timeout=10) or 'inf')<180
    except ValueError:return False

def main():
    pid=launch();before=online()
    group=project()[0][1]
    members={int(l.split()[0]) for l in run(['/bin/ps','-axo','pid=,pgid=']).stdout.splitlines() if int(l.split()[1])==group}
    if members!={p for p,_,_ in project()}:raise SystemExit('Launcher process group holds other processes; not signalling it')
    os.killpg(group,signal.SIGHUP)
    clean=wait(gone,10);after=online()
    record('terminal close: SIGHUP to the launcher process group',before=='ok-204' and clean and not launcher_file() and after.startswith('failed'),
           before=before,after=after,leftovers=project(),launcherFile=launcher_file())
    pid=launch();before=online()
    os.kill(pid,signal.SIGTERM)
    clean=wait(gone,10);after=online()
    record('SIGTERM to start.py only',before=='ok-204' and clean and not launcher_file() and after.startswith('failed'),
           before=before,after=after,leftovers=project(),launcherFile=launcher_file())
    pid=launch();before=online()
    os.kill(pid,signal.SIGKILL)
    clean=wait(gone,10);after=online()
    # launcher.json stays behind after SIGKILL; the next launch overwrites it.
    record('SIGKILL to start.py: helper exits by itself',before=='ok-204' and clean and after.startswith('failed'),
           before=before,after=after,leftovers=project(),staleLauncherFile=launcher_file())
    launch();before=online()
    ssh('systemctl reboot',timeout=15);time.sleep(5)
    back=wait(rebooted,240)
    values=ssh("for u in nftables systemd-networkd; do systemctl show -p ActiveEnterTimestampMonotonic --value $u; done; nft list chain inet cc_vm output | grep -c 'policy drop'").split() if back else []
    order=len(values)==3 and int(values[0])<int(values[1]) and values[2]=='1'
    # The desktop session (and its namespace) comes back through autologin; wait for it before checking.
    survived=bool(project()) and listening();after='ok-204' if back and wait(lambda:online()=='ok-204',120) else online()
    record('guest reboot with the launcher running',before=='ok-204' and back and order and survived and after=='ok-204',
           before=before,after=after,firewallBeforeNetwork=order,entrySurvived=survived)
    if not project():launch()
    # Shutdown timeout: root in the guest holds the power-key inhibitor, so the guest ignores the stop request.
    holder=ssh("nohup systemd-inhibit --what=handle-power-key --mode=block --who=cc-verify --why='shutdown timeout test' sleep 180 >/dev/null 2>&1 & echo $!")
    started=time.monotonic();stop=run(['/bin/zsh',str(root/'Stop.command')],timeout=150);elapsed=time.monotonic()-started
    still_running='started' in vm_state();clean=wait(gone,15);after=online()
    record('Stop.command when the guest ignores the request: network cut, no forced power-off',
           holder.isdigit() and stop.returncode==1 and 55<=elapsed<=90 and still_running and clean and after.startswith('failed'),
           returnCode=stop.returncode,seconds=round(elapsed,1),vmStillRunning=still_running,leftovers=project(),after=after)
    if holder.isdigit():ssh('kill %s'%holder)
    time.sleep(2)
    stop=run(['/bin/zsh',str(root/'Stop.command')],timeout=90)
    stopped=wait(lambda:'stopped' in vm_state(),30);clean=wait(gone,15)
    record('Stop.command',stop.returncode==0 and stopped and clean and not launcher_file(),
           returnCode=stop.returncode,vm=vm_state(),leftovers=project(),launcherFile=launcher_file())

if '--confirm-disruptive' not in sys.argv:raise SystemExit('This test restarts the network channel, reboots and then stops the VM. Re-run with --confirm-disruptive.')
if not bridge_up():raise SystemExit('Start the VM in UTM first; this test does not start it.')
if project() or listening():raise SystemExit('Stop the running launcher first.')
busy=sorted({name for name in ssh('ps -u claude -o comm=').split() if not name.startswith(DESKTOP)})
if busy:raise SystemExit('Applications are open in the guest (%s); save and close them first.'%', '.join(busy))
try:main()
finally:
    # Leave nothing of this project running if a step failed; signal verified project PIDs only, launcher first.
    for pid,_,script in sorted(project(),key=lambda p:p[2]!='start'):
        try:os.kill(pid,signal.SIGTERM)
        except ProcessLookupError:pass
    hashes={str(p.relative_to(root)):hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted([*root.glob('scripts/*'),root/'Start.command',root/'Stop.command']) if p.is_file()}
    out=root/('state/lifecycle-%s.json'%time.strftime('%Y%m%d-%H%M%S'))
    out.write_text(json.dumps({'time':time.strftime('%Y-%m-%dT%H:%M:%S%z'),'scripts':hashes,'results':results,'leftovers':project(),'vm':vm_state()},indent=2))
    out.chmod(0o600)
    print('Record:',out.relative_to(root))
if not results or not all(r['ok'] for r in results):raise SystemExit(1)
