#!/usr/bin/env python3
"""Runs only while this VM is active. No host autostart or Clash edits."""
from pathlib import Path
import json
import fcntl
import os
import signal
import subprocess
import sys
import time

root=Path(__file__).resolve().parents[1]
cli='/Applications/UTM.app/Contents/MacOS/utmctl'
vm=json.loads((root/'state/vm.json').read_text())
vm['uuid']=vm['uuid'].upper()
lock=(root/'state/launcher.lock').open('a')
try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
except BlockingIOError:
    print('This VM already has an active network launcher.')
    raise SystemExit(0)
# Closing the terminal (SIGHUP) or a plain kill (SIGTERM) must still run the cleanup below.
def stop(number,frame):raise SystemExit(128+number)
for number in (signal.SIGTERM,signal.SIGHUP):signal.signal(number,stop)
check=subprocess.run([sys.executable,str(root/'scripts/vm-network.py'),'--check'])
if check.returncode:raise SystemExit('Keep the existing Clash in global or rule mode, with a proxy node selected, before starting the VM')
log=(root/'state/network.log').open('a')
proxy=None
try:
    # The helper also exits by itself if this launcher disappears without cleanup (SIGKILL, crash).
    proxy=subprocess.Popen([sys.executable,str(root/'scripts/vm-network.py'),'--parent',str(os.getpid())],stdout=log,stderr=log)
    (root/'state/launcher.json').write_text(json.dumps({'pid':os.getpid(),'proxyPid':proxy.pid,'vm':vm['uuid']}))
    deadline=time.monotonic()+(600 if '--wait' in sys.argv else 0)
    while True:
        state=subprocess.run([cli,'status',vm['uuid']],capture_output=True,text=True)
        if state.returncode==0 and state.stdout.strip().lower().endswith(('started','running')):break
        if state.returncode!=0:
            if time.monotonic()>=deadline:
                print('Open the prepared .utm file in UTM once, then use this launcher.')
                raise SystemExit(1)
            time.sleep(3)
            continue
        result=subprocess.run([cli,'start',vm['uuid']],capture_output=True,text=True)
        if result.returncode==0:break
        print('UTM could not start the registered VM. Check its local error message.')
        raise SystemExit(1)
    print('CC Private started. Close this terminal to stop its network connection.',flush=True)
    while True:
        time.sleep(3)
        state=subprocess.run([cli,'status',vm['uuid']],capture_output=True,text=True)
        if state.returncode or 'stopped' in state.stdout.lower():break
except KeyboardInterrupt:
    pass
finally:
    for number in (signal.SIGTERM,signal.SIGHUP):signal.signal(number,signal.SIG_IGN)
    if proxy:
        proxy.terminate()
        try:proxy.wait(timeout=5)
        except subprocess.TimeoutExpired:proxy.kill()
    log.close()
    (root/'state/launcher.json').unlink(missing_ok=True)
