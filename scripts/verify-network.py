#!/usr/bin/env python3
"""Superseded by verify-all.py; kept only to reproduce state/network-verification.json.
Its boundary checks run as root and cannot tell a firewall drop from a refused port."""
from pathlib import Path
import hashlib
import http.client
import importlib.util
import json
import subprocess
import ssl

root=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('vm_network',root/'scripts/vm-network.py')
network=importlib.util.module_from_spec(spec);spec.loader.exec_module(network)
network.require_proxy()
ssh=['/usr/bin/ssh','-i',str(root/'private.nosync/vm-admin'),'-o','UserKnownHostsFile='+str(root/'private.nosync/known_hosts'),'-o','IdentitiesOnly=yes','-o','ConnectTimeout=5','root@192.168.160.10']
connection=http.client.HTTPSConnection('127.0.0.1',network.CLASH_PORT,timeout=20,context=ssl.create_default_context())
connection.set_tunnel('api.ipify.org',443)
connection.request('GET','/')
response=connection.getresponse()
if response.status!=200:raise SystemExit('Existing proxy exit check failed')
expected=response.read(100).decode().strip();connection.close()
remote="python3 -c 'import urllib.request; print(urllib.request.urlopen(\"https://api.ipify.org\",timeout=20).read().decode())'"
actual=subprocess.run(ssh+[remote],capture_output=True,text=True,timeout=30)
if actual.returncode:raise SystemExit('Guest HTTPS check failed')
report={'guestExitMatchesExistingProxy':actual.stdout.strip()==expected}
code='''import socket,json
results={}
for name,address,port,bound in [('physical-internet','1.1.1.1',443,True),('host-other-port','192.168.160.1',7897,False)]:
 s=socket.socket();s.settimeout(3)
 if bound:s.setsockopt(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,b'ens3\\0')
 try:s.connect((address,port));results[name]=False
 except OSError:results[name]=True
 finally:s.close()
print(json.dumps(results))
'''
test=subprocess.run(ssh+["python3 - <<'PY'\n"+code+'\nPY'],capture_output=True,text=True,timeout=15)
if test.returncode:raise SystemExit('Guest boundary check failed')
report.update(json.loads(test.stdout))
before=json.loads((root/'private.nosync/clash-baseline.json').read_text())
report['clashFilesChecked']=len(before)
report['clashFilesUnchanged']=all(Path(p).is_file() and hashlib.sha256(Path(p).read_bytes()).hexdigest()==digest for p,digest in before.items())
result=root/'state/network-verification.json'
result.write_text(json.dumps(report,indent=2));result.chmod(0o600)
print(json.dumps(report))
if not all([report['guestExitMatchesExistingProxy'],report['physical-internet'],report['host-other-port'],report['clashFilesUnchanged']]):raise SystemExit(1)
