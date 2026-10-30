#!/usr/bin/env python3
"""VM-only HTTPS entry. VM traffic leaves only through a dedicated egress core that has no DIRECT route.
The existing Clash is only read (GET over its local socket) to follow its selected node and its on/off state; it is never written."""
import asyncio
import datetime
import hashlib
import http.client
import ipaddress
import json
from pathlib import Path
import os
import re
import socket
import ssl
import subprocess
import sys
import time
import urllib.parse

HOST='192.168.160.1'
GUEST='192.168.160.10'
PORT=17997
ROOT=Path(__file__).resolve().parents[1]
CLASH_SOCKET=f'/var/run/clash-verge-service/users/{os.getuid()}/verge-mihomo.sock'
CLASH_DIR=Path.home()/'Library/Application Support/io.github.clash-verge-rev.clash-verge-rev'
CORE=Path('/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo')
EGRESS=ROOT/'state/egress'
FAULT=ROOT/'state/fault-inject'
GROUP='VM-LINE'
DOH='1.1.1.1'
EXIT_CHECK='1.1.1.1'    # Cloudflare trace at a fixed address: reports the exit address without any DNS
CHECK_EVERY=.2      # how often the host proxy state is read
STALE_AFTER=.6      # no successful confirmation for this long means the state is unconfirmed
WATCH_EVERY=.05
STABLE_CHECKS=2     # a new selection must be confirmed this many times in a row before the VM reopens
REQUEST_TIMEOUT=.5
RULES_EVERY=2       # the rule list changes only when Clash reloads its configuration; it is re-read at most this often
VERIFY_SECONDS=3
RETRY_AFTER=5
_dns_cache={}
_active=set()
_bucket=[40.0,time.monotonic()]
state={'open':False,'fingerprint':None,'leaf_type':None,'last_ok':0.0,'egress':None,'reason':'starting','loop':None}
PROXY_TYPES={'vless','vmess','trojan','shadowsocks','shadowsocksr','hysteria','hysteria2','tuic','socks5','http','wireguard','snell','anytls','ssh'}

class Closed(Exception):
    """The VM network is closed for the given reason."""

def log(event,**fields):
    now=time.time()
    print(datetime.datetime.fromtimestamp(now).isoformat(timespec='milliseconds'),'epoch=%.3f'%now,event,
          *('%s=%s'%(key,json.dumps(value,ensure_ascii=False)) for key,value in fields.items()),flush=True)

def line_id(fingerprint):
    # Logs name the selected line only by a short hash.
    return hashlib.sha256('\0'.join(fingerprint).encode()).hexdigest()[:8]

def public_address(value):
    try:
        ip=ipaddress.ip_address(value)
        return ip.version==4 and ip.is_global and not (ip.is_multicast or ip.is_reserved)
    except ValueError:
        return False

def selection_chain(proxies,top='GLOBAL'):
    """Names from the followed group (or node) down to the selected node, or None if the selection loops."""
    names=[top];seen={top}
    while proxies.get(names[-1],{}).get('now'):
        name=proxies[names[-1]]['now']
        if name in seen:return None
        names.append(name);seen.add(name)
    return names

def approved_selection(chain,proxies):
    return bool(chain) and str(proxies.get(chain[-1],{}).get('type','')).lower() in PROXY_TYPES

class UnixHTTP(http.client.HTTPConnection):
    def __init__(self,socket_path,timeout):
        super().__init__('localhost',timeout=timeout);self.socket_path=socket_path
    def connect(self):
        self.sock=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.socket_path)

def unix_get(socket_path,resource,timeout=REQUEST_TIMEOUT):
    c=UnixHTTP(socket_path,timeout)
    try:
        c.request('GET',resource)
        response=c.getresponse()
        if response.status!=200:raise Closed('controller answered HTTP %d'%response.status)
        return json.loads(response.read(4*1024*1024))
    except (OSError,ValueError,http.client.HTTPException) as error:raise Closed('controller unavailable (%s)'%type(error).__name__) from None
    finally:c.close()

# A new process must read the proxy settings immediately, even when its monotonic clock is below one second.
_system_proxy=[float('-inf'),False]
def system_proxy_on():
    """Whether macOS uses an HTTP, HTTPS, SOCKS or auto-config proxy (read with scutil, cached for a second)."""
    if time.monotonic()-_system_proxy[0]>1:
        try:out=subprocess.run(['/usr/sbin/scutil','--proxy'],capture_output=True,text=True,timeout=1).stdout
        except (OSError,subprocess.TimeoutExpired):out=''
        _system_proxy[:]=[time.monotonic(),bool(re.search(r'(HTTPEnable|HTTPSEnable|SOCKSEnable|ProxyAutoConfigEnable) : 1',out))]
    return _system_proxy[1]

_match=[float('-inf'),None]
def match_target():
    """Where the first MATCH rule, the existing Clash's catch-all in rule mode, sends traffic (a group or a node).
    The rule list is re-read at most every RULES_EVERY seconds."""
    if time.monotonic()-_match[0]>=RULES_EVERY:
        rules=unix_get(CLASH_SOCKET,'/rules').get('rules') or []
        _match[:]=[time.monotonic(),next((r.get('proxy') for r in rules if str(r.get('type','')).lower()=='match'),None)]
    return _match[1]

def host_state():
    """(followed group ... node) and the node type while the host proxy is on; raises Closed otherwise.
    The fingerprint starts with the host mode. Global follows GLOBAL. Rule follows the first MATCH rule, so host rules may split
    its traffic (some of it DIRECT) while the VM stays on that one node.
    state/fault-inject (host-only, written by the verification scripts) can only make this stricter."""
    try:fault=FAULT.read_text().strip()
    except OSError:fault=''
    if fault=='hang':time.sleep(2*REQUEST_TIMEOUT)
    if fault in ('unavailable','hang'):raise Closed('test fault: host proxy state unconfirmed')
    if fault=='off':raise Closed('test fault: host proxy off')
    config=unix_get(CLASH_SOCKET,'/configs');proxies=unix_get(CLASH_SOCKET,'/proxies').get('proxies',{})
    mode=config.get('mode')
    if mode=='global':top='GLOBAL'
    elif mode=='rule':
        top=match_target()
        if not top:raise Closed('rule mode has no MATCH rule')
    else:raise Closed('Clash mode is %s'%mode)
    chain=selection_chain(proxies,top)
    if not approved_selection(chain,proxies):raise Closed('GLOBAL does not select a proxy node' if mode=='global' else 'the MATCH rule does not lead to a proxy node')
    if not ((config.get('tun') or {}).get('enable') is True or system_proxy_on()):raise Closed('host proxy is switched off')
    leaf_type=str(proxies[chain[-1]].get('type'))
    if fault=='switch':chain=chain+['test-switch']
    # Include the mode even when Rule MATCH points at GLOBAL: every mode change cuts old streams first.
    return (mode,*chain),leaf_type

def current_profile():
    """The profile file Clash Verge currently uses. profiles.yaml is read unbuffered, byte by byte, only up to its
    'current:' line; the subscription entries that follow it are never read. (In service mode clash-verge.yaml is
    not kept up to date, so it is not used.)"""
    try:
        with open(CLASH_DIR/'profiles.yaml','rb',buffering=0) as raw:
            for _ in range(20):
                line=bytearray()
                while (byte:=raw.read(1)) and byte!=b'\n' and len(line)<512:line+=byte
                text=line.decode('utf-8','replace')
                if text.startswith('current:'):
                    uid=text.split(':',1)[1].strip().strip('\'"')
                    path=CLASH_DIR/'profiles'/(uid+'.yaml')
                    if re.fullmatch(r'[A-Za-z0-9_-]+',uid) and path.is_file():return path
                    break
                if text.startswith('items:') or not byte:break
    except OSError:pass
    raise Closed('current Clash profile not found')

def exit_address(port,verify):
    """Public exit address seen through a local HTTP proxy port (only compared, never logged). It counts only once
    verify(local port) has accepted the route that proxy chose for this check."""
    c=VerifiedTunnel(port,verify,timeout=10,context=ssl.create_default_context())
    c.set_tunnel(EXIT_CHECK,443)
    try:
        c.request('GET','/cdn-cgi/trace');response=c.getresponse()
        if response.status!=200:raise Closed('exit check answered HTTP %d'%response.status)
        found=re.search(r'^ip=(\S+)$',response.read(4096).decode('ascii','replace'),re.M)
        if not found:raise Closed('exit check returned no address')
        return found.group(1)
    except (OSError,http.client.HTTPException) as error:raise Closed('exit check failed (%s)'%type(error).__name__) from None
    finally:c.close()

def physical_interface():
    """Interface of the host's default route; the egress binds to it so the existing TUN is bypassed."""
    out=subprocess.run(['/sbin/route','-n','get','default'],capture_output=True,text=True,timeout=2).stdout
    m=re.search(r'interface: (\S+)',out)
    return m.group(1) if m and not m.group(1).startswith('utun') else None

def egress_config(leaf,port,interface,source):
    """Egress core settings: one MATCH rule into a group holding only the selected node, and no DIRECT route.
    The core reads that node in place from the current profile file; this code never opens the file."""
    return {'mixed-port':port,'bind-address':'127.0.0.1','allow-lan':False,'mode':'rule','ipv6':False,'log-level':'silent',
            'external-controller':'','external-controller-unix':str(EGRESS/'control.sock'),'find-process-mode':'off',
            'geo-auto-update':False,'interface-name':interface,'profile':{'store-selected':False,'store-fake-ip':False},
            'tun':{'enable':False},
            # Only used if the node's server is a host name; guest targets are always IP addresses.
            'dns':{'enable':True,'ipv6':False,'enhanced-mode':'normal','respect-rules':False,
                   'default-nameserver':['223.5.5.5','119.29.29.29'],
                   'nameserver':['https://223.5.5.5/dns-query','https://1.12.12.12/dns-query'],
                   'proxy-server-nameserver':['https://223.5.5.5/dns-query','https://1.12.12.12/dns-query']},
            'proxy-providers':{'current':{'type':'file','path':str(source),'filter':'^'+re.escape(leaf)+'$','health-check':{'enable':False}}},
            'proxy-groups':[{'name':GROUP,'type':'select','use':['current']}],
            'rules':['MATCH,'+GROUP]}

def egress_ready(config,proxies,provider,leaf,leaf_type):
    """Only a group holding exactly the selected node counts; mihomo fills an empty group with COMPATIBLE, which is DIRECT."""
    group=proxies.get(GROUP,{});loaded=provider.get('proxies') or []
    return (config.get('mode')=='rule' and str(group.get('type','')).lower()=='selector' and group.get('all')==[leaf] and group.get('now')==leaf
            and len(loaded)==1 and loaded[0].get('name')==leaf and str(loaded[0].get('type','')).lower()==leaf_type.lower() and leaf_type.lower() in PROXY_TYPES)

def egress_view(socket_path):
    # Nodes from a file provider are listed under /providers, not under /proxies.
    return unix_get(socket_path,'/configs'),unix_get(socket_path,'/proxies').get('proxies',{}),unix_get(socket_path,'/providers/proxies/current')

def free_port():
    with socket.socket() as s:
        s.bind(('127.0.0.1',0));return s.getsockname()[1]

async def start_egress(fingerprint,leaf_type):
    await stop_egress()
    leaf=fingerprint[-1]
    try:source=await asyncio.to_thread(current_profile)
    except Closed as error:
        log('EGRESS-FAILED',line=line_id(fingerprint),reason=str(error));return False
    interface=await asyncio.to_thread(physical_interface)
    if not interface:
        log('EGRESS-FAILED',line=line_id(fingerprint),reason='no physical default interface');return False
    (EGRESS/'home').mkdir(mode=0o700,parents=True,exist_ok=True);EGRESS.chmod(0o700)
    control=EGRESS/'control.sock';control.unlink(missing_ok=True)
    path=EGRESS/'config.yaml';path.write_text(json.dumps(egress_config(leaf,free_port(),interface,source),ensure_ascii=False));path.chmod(0o600)
    link=EGRESS/'cc-vm-egress'
    # A distinct process name keeps Clash Verge's cleanup of its own core processes away from this one.
    if not link.is_symlink() or os.readlink(link)!=str(CORE):
        link.unlink(missing_ok=True);link.symlink_to(CORE)
    with open(EGRESS/'core.log','ab') as output:
        os.chmod(EGRESS/'core.log',0o600)
        guard=subprocess.Popen([sys.executable,str(ROOT/'scripts/egress-guard.py'),str(os.getpid()),str(link),'-d',str(EGRESS/'home'),'-f',str(path)],
                               stdin=subprocess.DEVNULL,stdout=output,stderr=output,
                               env=dict(os.environ,SAFE_PATHS=os.pathsep.join([str(CLASH_DIR),str(EGRESS)])))
    state['egress']=egress={'guard':guard,'port':json.loads(path.read_text())['mixed-port'],'socket':str(control),'leaf':leaf,'interface':interface,'checked':time.monotonic()}
    deadline=time.monotonic()+8
    while time.monotonic()<deadline and guard.poll() is None:
        try:
            view=await asyncio.to_thread(egress_view,str(control))
            if not view[2].get('proxies'):break    # the selected node is not in the runtime file: fail now, never route
            if egress_ready(*view,leaf,leaf_type):
                # The latency test goes through the VM-LINE group, i.e. through the node it holds.
                query=urllib.parse.urlencode({'url':'https://www.gstatic.com/generate_204','timeout':5000})
                delay=await asyncio.to_thread(unix_get,str(control),'/proxies/%s/delay?%s'%(GROUP,query),7)
                if delay.get('delay'):
                    # The egress must leave from the same address as the existing Clash's followed selection. Each side
                    # counts only on its verified route: the egress's node, and the existing Clash's followed selection.
                    clash_port=(await asyncio.to_thread(unix_get,CLASH_SOCKET,'/configs')).get('mixed-port')
                    try:ours,theirs=await asyncio.gather(
                            asyncio.to_thread(exit_address,egress['port'],lambda port:require_routed_connection(egress,port,EXIT_CHECK)),
                            asyncio.to_thread(exit_address,clash_port,lambda port:require_host_route(fingerprint,port)))
                    except Closed as error:reason=str(error)
                    else:reason=None if ours==theirs else 'exit address differs from the existing Clash'
                    if reason:
                        log('EGRESS-FAILED',line=line_id(fingerprint),reason=reason)
                        await stop_egress();return False
                    log('EGRESS-READY',line=line_id(fingerprint),interface=interface,delay_ms=delay['delay'],exit_matches_existing_clash=True);return True
        except Closed:pass
        await asyncio.sleep(.3)
    log('EGRESS-FAILED',line=line_id(fingerprint),reason='core exited' if guard.poll() is not None else 'egress did not hold exactly the selected node, or could not reach it')
    await stop_egress();return False

async def stop_egress():
    egress,state['egress']=state['egress'],None
    if not egress:return
    guard=egress['guard']
    if guard.poll() is None:
        guard.terminate()
        try:await asyncio.wait_for(asyncio.to_thread(guard.wait),4)
        except asyncio.TimeoutError:
            # Kill the core first: once the guard is gone nothing else would stop it.
            for pid in subprocess.run(['/usr/bin/pgrep','-P',str(guard.pid)],capture_output=True,text=True).stdout.split():
                try:os.kill(int(pid),9)
                except ProcessLookupError:pass
            guard.kill()
    Path(egress['socket']).unlink(missing_ok=True)
    log('EGRESS-STOPPED')

def egress_still_ready(egress,leaf_type):
    if egress['guard'].poll() is not None:raise Closed('egress core exited')
    if not egress_ready(*egress_view(egress['socket']),egress['leaf'],leaf_type):
        raise Closed('egress no longer holds exactly the selected node')
    if time.monotonic()-egress['checked']>2:
        egress['checked']=time.monotonic()
        if physical_interface()!=egress['interface']:raise Closed('host network interface changed')

def close_all(reason):
    was_open=state['open'];state['open']=False
    sockets=list(_active)
    for connection in sockets:connection.close()
    if was_open or reason!=state['reason']:
        log('CLOSED',reason=reason,since_ok_ms=int((time.monotonic()-state['last_ok'])*1000) if state['last_ok'] else -1,sockets=len(sockets))
    state['reason']=reason

def own_connections(connections,port,ip):
    """Connections for exactly this local socket and pinned target."""
    found=[]
    for connection in connections:
        m=connection.get('metadata',{})
        if m.get('network','').lower()=='tcp' and m.get('sourceIP')=='127.0.0.1' and str(m.get('sourcePort'))==str(port) and m.get('destinationIP')==ip and str(m.get('destinationPort'))=='443':found.append(connection)
    return found

def require_routed_connection(egress,port,ip):
    """The egress must show exactly one connection for this socket and target, dialed by the selected node."""
    deadline=time.monotonic()+VERIFY_SECONDS
    while time.monotonic()<deadline:
        found=own_connections(unix_get(egress['socket'],'/connections').get('connections') or [],port,ip)
        if len(found)>1:raise Closed('connection route is ambiguous')
        if found:
            if (found[0].get('chains') or [])==[egress['leaf'],GROUP]:return
            log('ROUTE-MISMATCH',ip=ip)
            if state['loop']:state['loop'].call_soon_threadsafe(close_all,'route mismatch')
            raise Closed('connection did not use the selected node')
        time.sleep(.1)
    raise Closed('connection route could not be verified')

def require_host_route(chain,port):
    """The existing Clash must show exactly one connection for this exit check, dialed through the followed selection.
    In rule mode its own rules choose that route; a check they send elsewhere proves nothing and fails."""
    deadline=time.monotonic()+VERIFY_SECONDS
    while time.monotonic()<deadline:
        found=own_connections(unix_get(CLASH_SOCKET,'/connections').get('connections') or [],port,EXIT_CHECK)
        if len(found)>1:raise Closed('exit check route is ambiguous')
        if found:
            if (found[0].get('chains') or [])==list(reversed(chain[1:])):return
            raise Closed('the existing Clash did not route the exit check through the followed node')
        time.sleep(.1)
    raise Closed('exit check route could not be verified')

class VerifiedTunnel(http.client.HTTPSConnection):
    """Starts TLS, and so sends any request, only after verify(local port) accepts the route the proxy chose."""
    def __init__(self,port,verify,**options):
        super().__init__('127.0.0.1',port,**options);self.verify=verify
    def connect(self):
        http.client.HTTPConnection.connect(self)
        self.verify(self.sock.getsockname()[1])
        self.sock=self._context.wrap_socket(self.sock,server_hostname=self._tunnel_host)

def public_destination(host):
    if public_address(host):return host
    try:ipaddress.ip_address(host)
    except ValueError:pass
    else:raise ValueError('Non-public destination')
    host=host.encode('idna').decode('ascii').lower()
    if not host or len(host)>253 or host.endswith('.') or '.' not in host or any(ord(c)<33 or c in '/:@?#%\\ ' for c in host):raise ValueError('Invalid destination')
    if host.endswith(('.local','.localhost','.internal','.home','.lan')):raise ValueError('Local destination')
    cached=_dns_cache.get(host)
    if cached and cached[0]>time.monotonic():return cached[1]
    egress=state['egress']
    if not state['open'] or not egress:raise Closed('VM network closed')
    c=VerifiedTunnel(egress['port'],lambda port:require_routed_connection(egress,port,DOH),timeout=12,context=ssl.create_default_context())
    c.set_tunnel(DOH,443)
    try:
        c.request('GET','/dns-query?'+urllib.parse.urlencode({'name':host,'type':'A'}),headers={'Accept':'application/dns-json'})
        response=c.getresponse()
        if response.status!=200:raise RuntimeError('DNS unavailable')
        answer=json.loads(response.read(65536))
    finally:c.close()
    ips=[r['data'] for r in answer.get('Answer',[]) if r.get('type')==1]
    if not ips or any(not public_address(ip) for ip in ips):raise ValueError('Non-public DNS answer')
    if len(_dns_cache)>4096:_dns_cache.clear()
    _dns_cache[host]=(time.monotonic()+60,ips[0])
    return ips[0]

def admit(rate=20,burst=40):
    """Token bucket for new guest connections."""
    now=time.monotonic()
    _bucket[0]=min(burst,_bucket[0]+(now-_bucket[1])*rate);_bucket[1]=now
    if _bucket[0]<1:return False
    _bucket[0]-=1;return True

async def relay(reader,writer):
    upstream=None
    try:
        if writer.get_extra_info('peername')[0]!=GUEST:raise ValueError('Unknown guest')
        if len(_active)>=256:raise RuntimeError('VM connection limit reached')
        if not admit():raise RuntimeError('VM connection rate limit reached')
        _active.add(writer)
        header=await asyncio.wait_for(reader.readuntil(b'\r\n\r\n'),8)
        if len(header)>16384:raise ValueError('Header too large')
        method,target,version=header.split(b'\r\n',1)[0].decode('ascii').split(' ')
        if method!='CONNECT' or not target.endswith(':443'):raise ValueError('HTTPS required')
        if not state['open']:raise Closed('VM network closed')
        ip=await asyncio.to_thread(public_destination,target[:-4])
        egress=state['egress']
        if not state['open'] or not egress:raise Closed('VM network closed')
        remote,upstream=await asyncio.wait_for(asyncio.open_connection('127.0.0.1',egress['port']),5)
        _active.add(upstream)
        # Pin to the public address validated above; the egress has no route other than the selected node.
        upstream.write(f'CONNECT {ip}:443 HTTP/1.1\r\nHost: {ip}:443\r\n\r\n'.encode());await upstream.drain()
        response=await asyncio.wait_for(remote.readuntil(b'\r\n\r\n'),15)
        if response.split(b' ',2)[1]!=b'200':raise RuntimeError('Egress unavailable')
        # Guest data is released only after the egress shows this connection on the selected node.
        await asyncio.to_thread(require_routed_connection,egress,upstream.get_extra_info('sockname')[1],ip)
        if not state['open'] or state['egress'] is not egress:raise Closed('VM network closed during setup')
        writer.write(b'HTTP/1.1 200 Connection Established\r\n\r\n');await writer.drain()
        activity=[time.monotonic()]
        async def pipe(source,destination):
            while block:=await source.read(65536):
                activity[0]=time.monotonic()
                destination.write(block);await destination.drain()
        async def idle():
            while time.monotonic()-activity[0]<900:await asyncio.sleep(30)
        jobs=[asyncio.create_task(pipe(reader,upstream)),asyncio.create_task(pipe(remote,writer)),asyncio.create_task(idle())]
        done,pending=await asyncio.wait(jobs,return_when=asyncio.FIRST_COMPLETED)
        for job in pending:job.cancel()
        await asyncio.gather(*jobs,return_exceptions=True)
    except Exception:
        try:writer.write(b'HTTP/1.1 502 VM proxy unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n');await writer.drain()
        except Exception:pass
    finally:
        for connection in [writer,upstream]:
            if connection:
                _active.discard(connection)
                connection.close()

async def monitor():
    """Follows the existing Clash: closes the VM on any doubt, and reopens only on a stable selection with a ready egress."""
    pending,count,retry=None,0,{}
    while True:
        started=time.monotonic()
        try:
            fingerprint,leaf_type=await asyncio.wait_for(asyncio.to_thread(host_state),3*REQUEST_TIMEOUT)
            egress=state['egress']
            if state['open'] and egress:await asyncio.wait_for(asyncio.to_thread(egress_still_ready,egress,state['leaf_type']),3*REQUEST_TIMEOUT)
            reason=None
        except asyncio.TimeoutError:fingerprint,reason=None,'host proxy state unconfirmed (timeout)'
        except Closed as error:fingerprint,reason=None,str(error)
        except Exception as error:fingerprint,reason=None,'state check failed (%s)'%type(error).__name__
        if reason:
            pending,count=None,0
            close_all(reason)
            if state['egress']:await stop_egress()
        elif state['open'] and fingerprint==state['fingerprint']:
            state['last_ok']=time.monotonic()
        else:
            if state['open']:
                # The selected line changed: disconnect the VM first, then move the egress to the new line.
                close_all('selected line changed')
                await stop_egress()
            pending,count=(fingerprint,count+1) if fingerprint==pending else (fingerprint,1)
            if count>=STABLE_CHECKS and time.monotonic()>=retry.get(fingerprint,0):
                pending,count=None,0
                if await start_egress(fingerprint,leaf_type):
                    try:confirmed=(await asyncio.wait_for(asyncio.to_thread(host_state),3*REQUEST_TIMEOUT))[0]==fingerprint
                    except (asyncio.TimeoutError,Closed):confirmed=False
                    if confirmed:
                        state.update(open=True,fingerprint=fingerprint,leaf_type=leaf_type,last_ok=time.monotonic(),reason='open')
                        log('OPEN',line=line_id(fingerprint),node_type=leaf_type)
                    else:await stop_egress()
                else:retry[fingerprint]=time.monotonic()+RETRY_AFTER
        await asyncio.sleep(max(0,CHECK_EVERY-(time.monotonic()-started)))

async def watchdog():
    # Bounds the disconnect delay even while a state check hangs.
    while True:
        if state['open'] and time.monotonic()-state['last_ok']>STALE_AFTER:
            close_all('host proxy state unconfirmed for %d ms'%int((time.monotonic()-state['last_ok'])*1000))
            asyncio.create_task(stop_egress())
        await asyncio.sleep(WATCH_EVERY)

async def parent_watch(parent):
    # Covers SIGKILL or a crash of the launcher: the VM channel must not outlive it.
    while os.getppid()==parent:await asyncio.sleep(1)
    log('LAUNCHER-GONE')
    if state['egress'] and state['egress']['guard'].poll() is None:state['egress']['guard'].terminate()
    os._exit(0)

async def serve(parent):
    state['loop']=asyncio.get_running_loop()
    guard=asyncio.create_task(parent_watch(parent))
    while True:
        try:server=await asyncio.start_server(relay,HOST,PORT,limit=16384);break
        except OSError:await asyncio.sleep(1)
    log('READY')
    tasks=[asyncio.create_task(monitor()),asyncio.create_task(watchdog())]
    try:
        async with server:await server.serve_forever()
    finally:
        for task in tasks+[guard]:task.cancel()
        close_all('entry stopping');await stop_egress()

if __name__=='__main__':
    if '--check' in sys.argv:
        try:host_state()
        except Closed as error:raise SystemExit('Host proxy not usable: %s'%error)
        if not CORE.exists():raise SystemExit('Clash Verge core not found: %s'%CORE)
        try:current_profile()
        except Closed as error:raise SystemExit('Host proxy not usable: %s'%error)
        print('Existing Clash (%s mode) selects a proxy node for the VM; no settings changed'%unix_get(CLASH_SOCKET,'/configs').get('mode'))
    elif '--parent' in sys.argv and os.getppid()==int(sys.argv[sys.argv.index('--parent')+1]):
        try:asyncio.run(serve(os.getppid()))
        except KeyboardInterrupt:pass
    else:raise SystemExit('Start the VM network channel through Start.command')
