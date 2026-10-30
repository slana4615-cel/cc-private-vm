#!/usr/bin/env python3
"""Offline end-to-end tests of the entry against a fake existing Clash and a fake egress.
Touches neither the real Clash nor the VM; runs the real relay, monitor and watchdog code and times each disconnect."""
import asyncio
import http.server
import importlib.util
import json
import shutil
import socketserver
import ssl
import tempfile
import threading
import time
from pathlib import Path

spec=importlib.util.spec_from_file_location('network',Path(__file__).with_name('vm-network.py'))
net=importlib.util.module_from_spec(spec);spec.loader.exec_module(net)
folder=Path(tempfile.mkdtemp(prefix='cc-test-'))
clash={'mode':'global','tun':True,'node':'node-a','match':'sel','delay':0.0}
side={'chain':None,'connections':[],'connects':0,'leaked':0,'port':None}
events=[];started=[]

def handler(answer):
    class Handler(http.server.BaseHTTPRequestHandler):
        def address_string(self):return 'fake'
        def log_message(self,*args):pass
        def do_GET(self):
            status,body=answer(self.path)
            data=json.dumps(body).encode()
            try:self.send_response(status);self.send_header('Content-Length',str(len(data)));self.end_headers();self.wfile.write(data)
            except OSError:pass
    return Handler
def clash_answer(path):
    time.sleep(clash['delay'])
    if path=='/configs':return 200,{'mode':clash['mode'],'tun':{'enable':clash['tun']}}
    if path=='/proxies':return 200,{'proxies':{'GLOBAL':{'type':'Selector','now':'sel'},'sel':{'type':'Selector','now':clash['node']},
                                               'node-a':{'type':'Vless'},'node-b':{'type':'Vless'},'DIRECT':{'type':'Direct'}}}
    if path=='/rules':return 200,{'rules':[{'type':'DomainSuffix','payload':'cn','proxy':'DIRECT'}]+([{'type':'Match','payload':'','proxy':clash['match']}] if clash['match'] else [])}
    return 404,{}
def egress_answer(path):
    leaf=(net.state['egress'] or {}).get('leaf','none')
    if path=='/configs':return 200,{'mode':'rule'}
    if path=='/proxies':return 200,{'proxies':{'VM-LINE':{'type':'Selector','all':[leaf],'now':leaf}}}
    if path=='/providers/proxies/current':return 200,{'name':'current','proxies':[{'name':leaf,'type':'Vless'}]}
    if path=='/connections':return 200,{'connections':side['connections']}
    return 404,{}
class UnixHTTP(socketserver.ThreadingMixIn,socketserver.UnixStreamServer):daemon_threads=True

async def fake_egress_port(reader,writer):
    """Mimics the egress core: answers CONNECT at once, records the route it would use, then echoes like the remote server."""
    head=await reader.readuntil(b'\r\n\r\n')
    ip=head.split(b' ')[1].decode().rsplit(':',1)[0]
    leaf=(net.state['egress'] or {}).get('leaf','none')
    chain=side['chain'] or [leaf,'VM-LINE']
    side['connects']+=1
    side['connections'].append({'metadata':{'network':'tcp','sourceIP':'127.0.0.1','sourcePort':str(writer.get_extra_info('peername')[1]),
                                            'destinationIP':ip,'destinationPort':'443'},'chains':chain})
    writer.write(b'HTTP/1.1 200 Connection established\r\n\r\n');await writer.drain()
    try:
        while data:=await reader.read(65536):
            # Anything arriving on a route other than the selected node would have left without it.
            if chain[0]!=leaf:side['leaked']+=len(data)
            writer.write(data);await writer.drain()
    except ConnectionError:pass
    finally:writer.close()

class FakeGuard:
    def poll(self):return None
    def terminate(self):pass
async def fake_start(fingerprint,leaf_type):
    net.state['egress']={'guard':FakeGuard(),'port':side['port'],'socket':str(folder/'egress.sock'),'leaf':fingerprint[-1],'interface':'en0','checked':time.monotonic()}
    started.append(fingerprint[-1]);return True
async def fake_stop():net.state['egress']=None

class TLSStarted(Exception):pass
class RecordingContext:
    def wrap_socket(self,sock,server_hostname):raise TLSStarted(server_hostname)
def doh_tunnel():
    egress=net.state['egress']
    c=net.VerifiedTunnel(egress['port'],lambda port:net.require_routed_connection(egress,port,net.DOH),timeout=5,context=ssl.create_default_context())
    c._context=RecordingContext();c.set_tunnel(net.DOH,443)
    try:c.connect();return 'connected without TLS'
    except TLSStarted as tls:return 'TLS started for '+str(tls)
    except net.Closed as error:return str(error)
    finally:c.close()

async def wait_open(seconds=10):
    deadline=time.monotonic()+seconds
    while time.monotonic()<deadline:
        if net.state['open']:return True
        await asyncio.sleep(.05)
    return False
async def tunnel(port,target='1.0.0.1:443',payload=b'hello'):
    # The payload is pipelined right behind CONNECT, as a hostile guest could do.
    reader,writer=await asyncio.open_connection('127.0.0.1',port)
    writer.write(f'CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n'.encode()+payload);await writer.drain()
    # A refusal is a 502, or the connection closed without any response (the whole VM network was just closed).
    try:status=(await asyncio.wait_for(reader.readuntil(b'\r\n\r\n'),10)).split(b' ')[1]
    except asyncio.IncompleteReadError:status=b'closed'
    echoed=await asyncio.wait_for(reader.readexactly(len(payload)),5) if status==b'200' else b''
    return status,echoed,reader,writer

async def main():
    results=[]
    egress_port=await asyncio.start_server(fake_egress_port,'127.0.0.1',0);side['port']=egress_port.sockets[0].getsockname()[1]
    relay=await asyncio.start_server(net.relay,'127.0.0.1',0);port=relay.sockets[0].getsockname()[1]
    net.state['loop']=asyncio.get_running_loop()
    tasks=[asyncio.create_task(net.monitor()),asyncio.create_task(net.watchdog())]
    async def plain(name,target,expect,dials):
        before=side['connects'];side['leaked']=0
        status,echoed,_,writer=await tunnel(port,target);writer.close();await asyncio.sleep(.2)
        ok=(status==expect or expect==b'502' and status==b'closed') and side['leaked']==0 and side['connects']-before==dials and echoed==(b'hello' if expect==b'200' else b'')
        results.append((ok,name,'status=%s dialed=%d leaked=%d'%(status.decode(),side['connects']-before,side['leaked'])))
    results.append((await wait_open(5) and started==['node-a'],'opens only on a stable Global proxy selection','egress started for %s'%started))
    await plain('selected node releases guest data','1.0.0.1:443',b'200',1)
    side['chain']=['COMPATIBLE','VM-LINE']
    await plain('a route other than the selected node never releases data','1.0.0.1:443',b'502',1)
    closed=not net.state['open'];side['chain']=None
    results.append((closed and await wait_open() and any(e[1]=='ROUTE-MISMATCH' for e in events),'route mismatch closes the VM, then the egress is rebuilt','closed=%s'%closed))
    async def disconnect(name,trigger,restore,refuse,limit=1.0):
        status,echoed,reader,writer=await tunnel(port)
        t0=time.monotonic();trigger()
        try:eof=await asyncio.wait_for(reader.read(1),5)==b''
        except asyncio.TimeoutError:eof=False
        elapsed=time.monotonic()-t0;writer.close()
        refused=True
        if refuse:
            before=side['connects']
            again,_,_,w=await tunnel(port);w.close()
            refused=again in (b'502',b'closed') and side['connects']==before
        restore()
        reopened=await wait_open(15)
        ok=status==b'200' and eof and elapsed<limit and refused and reopened
        results.append((ok,'disconnect: '+name,'cut after %.3f s, new connection refused=%s, reopened=%s'%(elapsed,refused,reopened)))
    for scenario in (
        ('Clash switched to DIRECT mode',lambda:clash.update(mode='direct'),lambda:clash.update(mode='global'),True),
        ('host TUN switched off',lambda:clash.update(tun=False),lambda:clash.update(tun=True),True),
        ('Clash controller stops answering',lambda:clash.update(delay=2.0),lambda:clash.update(delay=0.0),True),
        ('fault file: state unconfirmed',lambda:net.FAULT.write_text('unavailable'),lambda:net.FAULT.unlink(),True),
        ('fault file: state check hangs (watchdog path)',lambda:net.FAULT.write_text('hang'),lambda:net.FAULT.unlink(),True),
        ('selected line switched (disconnect first)',lambda:clash.update(node='node-b'),lambda:None,False)):
        await disconnect(*scenario)
    results.append((started[-1]=='node-b' and net.state['fingerprint'][-1]=='node-b','egress follows the newly selected line','egress now on %s'%started[-1]))
    # Rule mode: the host's own rules may split its traffic; the VM follows the group the MATCH rule points to.
    for scenario in (
        ('host switched to Rule mode (followed line changes)',lambda:clash.update(mode='rule'),lambda:None,False),
        ('Rule mode: MATCH group set to DIRECT',lambda:clash.update(node='DIRECT'),lambda:clash.update(node='node-b'),True),
        ('Rule mode: Clash switched to DIRECT mode',lambda:clash.update(mode='direct'),lambda:clash.update(mode='rule'),True),
        ('Rule mode: host TUN switched off',lambda:clash.update(tun=False),lambda:clash.update(tun=True),True),
        ('Rule mode: MATCH rule removed (rule list re-read)',lambda:clash.update(match=None),lambda:clash.update(match='sel'),True,net.RULES_EVERY+1.0),
        ('Rule mode: selected line switched',lambda:clash.update(node='node-a'),lambda:None,False)):
        await disconnect(*scenario)
    results.append((net.state['fingerprint']==('rule','sel','node-a') and started[-1]=='node-a','Rule mode follows the node the MATCH group selects',
                    'following %s'%'/'.join(net.state['fingerprint'] or ())))
    await disconnect('Rule MATCH changed to GLOBAL',lambda:clash.update(match='GLOBAL'),lambda:None,False,net.RULES_EVERY+1.0)
    await disconnect('Rule to Global with identical selected chain',lambda:clash.update(mode='global'),lambda:None,False)
    await disconnect('Global to Rule with identical selected chain',lambda:clash.update(mode='rule'),lambda:None,False)
    await plain('private target refused before dialing','10.0.0.1:443',b'502',0)
    await plain('non-443 refused before dialing','1.0.0.1:80',b'502',0)
    net._bucket[:]=[0.0,time.monotonic()]
    await plain('rate limit refuses before dialing','1.0.0.1:443',b'502',0)
    net._bucket[:]=[40.0,time.monotonic()]
    net.GUEST='127.0.0.2'
    await plain('unknown peer refused before dialing','1.0.0.1:443',b'502',0)
    net.GUEST='127.0.0.1'
    side['leaked']=0
    verdict=await asyncio.to_thread(doh_tunnel)
    results.append((verdict=='TLS started for 1.1.1.1' and side['leaked']==0,'DoH starts TLS only after the egress shows the selected node',verdict))
    side['chain']=['COMPATIBLE','VM-LINE']
    verdict=await asyncio.to_thread(doh_tunnel)
    results.append((verdict=='connection did not use the selected node' and side['leaked']==0,'DoH off the selected node sends no query bytes','%s leaked=%d'%(verdict,side['leaked'])))
    side['chain']=None
    for task in tasks:task.cancel()
    egress_port.close();relay.close()
    return results

servers=[]
for name,answer in (('clash.sock',clash_answer),('egress.sock',egress_answer)):
    server=UnixHTTP(str(folder/name),handler(answer));threading.Thread(target=server.serve_forever,daemon=True).start();servers.append(server)
net.CLASH_SOCKET=str(folder/'clash.sock');net.FAULT=folder/'fault-inject';net.GUEST='127.0.0.1';net.VERIFY_SECONDS=1
net.start_egress=fake_start;net.stop_egress=fake_stop;net.physical_interface=lambda:'en0';net.system_proxy_on=lambda:False
net.log=lambda event,**fields:events.append((time.time(),event,fields))
try:results=asyncio.run(main())
finally:
    for server in servers:server.shutdown();server.server_close()
    shutil.rmtree(folder,ignore_errors=True)
for ok,name,detail in results:print('PASS' if ok else 'FAIL',name,'('+detail+')')
if not all(ok for ok,_,_ in results):raise SystemExit(1)
print('All offline entry checks passed')
