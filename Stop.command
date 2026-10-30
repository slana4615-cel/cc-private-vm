#!/bin/zsh
cd "${0:A:h}"
CC_CLI=/Applications/UTM.app/Contents/MacOS/utmctl
CC_VM_ID=$(/usr/bin/python3 -c 'import json; print(json.load(open("state/vm.json"))["uuid"].upper())')
$CC_CLI stop "$CC_VM_ID" --request
for i in {1..60}; do
  [[ "$($CC_CLI status "$CC_VM_ID" 2>/dev/null)" == *stopped* ]] && exit 0
  sleep 1
done
# The guest ignored the request. Cut its network channel anyway; never force power-off here.
/usr/bin/python3 - <<'PY'
import json, os, signal, subprocess
try: info = json.load(open('state/launcher.json'))
except FileNotFoundError: raise SystemExit
for pid, script in ((info['pid'], 'scripts/start.py'), (info['proxyPid'], 'scripts/vm-network.py')):
    # Only signal the PID if it still belongs to this project (PIDs can be reused).
    command = subprocess.run(['/bin/ps', '-p', str(pid), '-o', 'command='], capture_output=True, text=True).stdout
    if script in command: os.kill(pid, signal.SIGTERM)
PY
echo "CC Private did not shut down within 60 seconds. Its network channel is now closed;"
echo "shut it down inside the VM, or force-stop it in UTM yourself if you choose."
exit 1
