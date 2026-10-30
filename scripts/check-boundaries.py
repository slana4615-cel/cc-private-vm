import importlib.util
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path
path=Path(__file__).with_name('vm-network.py')
spec=importlib.util.spec_from_file_location('network',path)
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
Closed=module.Closed
for address in ['127.0.0.1','10.0.0.1','192.168.5.1','192.168.160.1','169.254.169.254','100.64.0.1','198.18.0.1','224.0.0.1','::1','2606:4700::1111']:
    assert not module.public_address(address),address
assert module.public_address('1.1.1.1')
assert not module.approved_selection('rule',{})
assert not module.approved_selection('global',{'GLOBAL':{'now':'DIRECT'},'DIRECT':{'type':'Direct'}})
assert not module.approved_selection('global',{'GLOBAL':{'now':'GLOBAL'}})
assert not module.approved_selection('global',{'GLOBAL':{'now':'pool'},'pool':{'type':'LoadBalance','all':['DIRECT','line']}})
assert not module.approved_selection('global',{'GLOBAL':{'now':'sel'},'sel':{'type':'Selector','now':'COMPATIBLE'},'COMPATIBLE':{'type':'Compatible'}})
assert module.approved_selection('global',{'GLOBAL':{'now':'line'},'line':{'type':'Vless'}})
# Read-only toward Clash and the egress: every request must be a GET.
assert set(re.findall(r"\.request\('([A-Z]+)'",path.read_text()))=={'GET'}

# Host proxy state: only Global + a proxy node + TUN or system proxy counts as on; fault injection only tightens.
fault=Path(tempfile.mkdtemp(prefix='cc-test-'))/'fault-inject';module.FAULT=fault
original=(module.unix_get,module.system_proxy_on)
def clash(mode='global',node='node-a',node_type='Vless',tun=True,system=False):
    proxies={'GLOBAL':{'type':'Selector','now':'sel'},'sel':{'type':'Selector','now':node},node:{'type':node_type},'DIRECT':{'type':'Direct'}}
    module.unix_get=lambda socket_path,resource,timeout=None:{'mode':mode,'tun':{'enable':tun}} if resource=='/configs' else {'proxies':proxies}
    module.system_proxy_on=lambda:system
def outcome():
    try:return module.host_state()
    except Closed as error:return str(error)
clash();assert outcome()==(('GLOBAL','sel','node-a'),'Vless')
clash(mode='rule');assert outcome()=='Clash mode is rule'
clash(node='DIRECT',node_type='Direct');assert outcome()=='GLOBAL does not select a proxy node'
clash(node='COMPATIBLE',node_type='Compatible');assert outcome()=='GLOBAL does not select a proxy node'
clash(tun=False);assert outcome()=='host proxy is switched off'
clash(tun=False,system=True);assert outcome()[0][-1]=='node-a'
clash()
for mode,expected in (('off','test fault: host proxy off'),('unavailable','test fault: host proxy state unconfirmed')):
    fault.write_text(mode);assert outcome()==expected
fault.write_text('switch');assert outcome()[0][-1]=='test-switch'
fault.write_text('hang');started=time.monotonic();assert outcome()=='test fault: host proxy state unconfirmed' and time.monotonic()-started>=2*module.REQUEST_TIMEOUT
fault.unlink()
def unreachable(*args,**kwargs):raise Closed('controller unavailable (ConnectionRefusedError)')
module.unix_get=unreachable;assert outcome()=='controller unavailable (ConnectionRefusedError)'
module.unix_get,module.system_proxy_on=original

# The current profile comes from the 'current:' line of profiles.yaml; nothing after that line is read.
folder=fault.parent;(folder/'profiles').mkdir();(folder/'profiles'/'Abc123.yaml').write_text('proxies: []\n')
original_dir=module.CLASH_DIR;module.CLASH_DIR=folder
def profile(text):
    (folder/'profiles.yaml').write_bytes(text)
    try:return module.current_profile().name
    except Closed as error:return str(error)
assert profile(b'# Profiles Config for Clash Verge\n\ncurrent: Abc123\nitems:\n- url: https://example.invalid/secret\n')=='Abc123.yaml'
assert profile(b"current: 'Abc123'\n")=='Abc123.yaml'
assert profile(b'items:\n- uid: Abc123\ncurrent: Abc123\n')=='current Clash profile not found'
assert profile(b'current: ../Abc123\n')=='current Clash profile not found'
assert profile(b'current: Missing1\n')=='current Clash profile not found'
assert profile(b'\n'*25+b'current: Abc123\n')=='current Clash profile not found'
# Reading stops at the end of the current: line, even though more of the file follows.
(folder/'profiles.yaml').write_bytes(b'current: Abc123\nitems:\n- url: https://example.invalid/secret\n')
reads=[]
real_open=open
class Counting:
    def __init__(self,raw):self.raw=raw
    def read(self,n):data=self.raw.read(n);reads.append(len(data));return data
    def __enter__(self):return self
    def __exit__(self,*exc):self.raw.close()
module.open=lambda path,mode,buffering:Counting(real_open(path,mode,buffering=buffering))
assert module.current_profile().name=='Abc123.yaml' and sum(reads)==len(b'current: Abc123\n')
del module.open
module.CLASH_DIR=original_dir

# Egress: exactly the selected node, never COMPATIBLE (DIRECT), and the generated settings hold no DIRECT route.
ready={'VM-LINE':{'type':'Selector','all':['node-a'],'now':'node-a'}}
loaded={'proxies':[{'name':'node-a','type':'Vless'}]}
assert module.egress_ready({'mode':'rule'},ready,loaded,'node-a','Vless')
assert not module.egress_ready({'mode':'global'},ready,loaded,'node-a','Vless')
assert not module.egress_ready({'mode':'rule'},{'VM-LINE':{'type':'Selector','all':['COMPATIBLE'],'now':'COMPATIBLE'}},{'proxies':[]},'node-a','Vless')
assert not module.egress_ready({'mode':'rule'},{'VM-LINE':{'type':'Selector','all':['node-a','node-b'],'now':'node-a'}},loaded,'node-a','Vless')
assert not module.egress_ready({'mode':'rule'},ready,{'proxies':[{'name':'node-a','type':'Vless'},{'name':'node-a','type':'Vless'}]},'node-a','Vless')
assert not module.egress_ready({'mode':'rule'},ready,{'proxies':[{'name':'node-a','type':'Direct'}]},'node-a','Direct')
assert not module.egress_ready({'mode':'rule'},ready,loaded,'node-a','Trojan')
settings=module.egress_config('🇭🇰 HK (01) | x.y+z',40001,'en0',Path('/tmp/profiles/Abc123.yaml'))
assert settings['rules']==['MATCH,VM-LINE'] and settings['mode']=='rule' and 'DIRECT' not in json.dumps(settings)
assert settings['proxy-providers']['current']['path']=='/tmp/profiles/Abc123.yaml' and settings['bind-address']=='127.0.0.1' and settings['tun']=={'enable':False}
for name in ('🇭🇰 HK (01) | x.y+z','a.b','[x]^$'):
    pattern=module.egress_config(name,1,'en0',Path('/tmp/x.yaml'))['proxy-providers']['current']['filter']
    assert re.fullmatch(pattern,name) and not re.fullmatch(pattern,name+'2') and not re.fullmatch(pattern,'x'+name)

# Strict matching on the egress: one connection for this socket and target, dialed by the selected node.
mine={'metadata':{'network':'tcp','sourceIP':'127.0.0.1','sourcePort':'50001','destinationIP':'1.0.0.1','destinationPort':'443'},'chains':['node-a','VM-LINE']}
decoy=dict(mine,metadata=dict(mine['metadata'],sourceIP='198.18.0.1'))
assert module.own_connections([decoy,mine],50001,'1.0.0.1')==[mine] and module.own_connections([mine],50001,'1.0.0.2')==[]
egress={'socket':'unused','leaf':'node-a'}
def verdict(connections):
    module.unix_get=lambda socket_path,resource,timeout=None:{'connections':connections}
    try:module.require_routed_connection(egress,50001,'1.0.0.1');return 'routed'
    except Closed as error:return str(error)
module.VERIFY_SECONDS=.3;module.log=lambda *args,**kwargs:None
assert verdict([decoy,mine])=='routed'
assert verdict([dict(mine,chains=['COMPATIBLE','VM-LINE'])])=='connection did not use the selected node'
assert verdict([mine,mine])=='connection route is ambiguous'
assert verdict([decoy])=='connection route could not be verified'
module.unix_get=original[0]

# New guest connections are rate limited.
module._bucket[:]=[40.0,time.monotonic()]
assert all(module.admit() for _ in range(40)) and not module.admit()

# The entry exits by itself once its launcher is gone, even after SIGKILL (no Clash contact: host_state is replaced).
CHILD='''
import asyncio,importlib.util,sys
spec=importlib.util.spec_from_file_location('network',sys.argv[1]);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
def closed():raise m.Closed('test')
m.HOST='127.0.0.1';m.PORT=0;m.host_state=closed
asyncio.run(m.serve(int(sys.argv[2])))
'''
LAUNCHER='''
import os,subprocess,sys,time
child=subprocess.Popen([sys.executable,'-I','-c',sys.argv[1],sys.argv[2],str(os.getpid())],stdout=subprocess.DEVNULL)
print(child.pid,flush=True);time.sleep(60)
'''
def gone(pid,seconds=5):
    deadline=time.monotonic()+seconds
    while time.monotonic()<deadline:
        try:os.kill(pid,0)
        except ProcessLookupError:return True
        time.sleep(.2)
    return False
launcher=subprocess.Popen([sys.executable,'-I','-c',LAUNCHER,CHILD,str(path)],stdout=subprocess.PIPE,text=True)
child=int(launcher.stdout.readline());time.sleep(1.5)
os.kill(launcher.pid,signal.SIGKILL);launcher.wait()
assert gone(child),'VM channel outlived its launcher'

# The egress guard stops its core when the entry dies, even by SIGKILL.
ENTRY='''
import os,subprocess,sys,time
guard=subprocess.Popen([sys.executable,'-I',sys.argv[1],str(os.getpid()),'/bin/sleep','60'])
time.sleep(1);core=subprocess.run(['/usr/bin/pgrep','-P',str(guard.pid)],capture_output=True,text=True).stdout.split()
print(guard.pid,core[0],flush=True);time.sleep(60)
'''
entry=subprocess.Popen([sys.executable,'-I','-c',ENTRY,str(path.with_name('egress-guard.py'))],stdout=subprocess.PIPE,text=True)
guard,core=map(int,entry.stdout.readline().split())
os.kill(entry.pid,signal.SIGKILL);entry.wait()
assert gone(guard) and gone(core),'egress core outlived the entry'
print('Address, host-state, egress, strict-route, rate-limit and process-lifetime boundaries passed')
