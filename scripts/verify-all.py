#!/usr/bin/env python3
"""Runtime boundary verification. Needs the VM running; starts or stops nothing and changes no settings.
It logs in to the guest over SSH and opens a temporary test listener on the bridge address.
Reads existing Clash state with GET and sends route-verified exit probes; never writes Clash settings or prints/stores MAC addresses.
Writes state/verification-<time>.json (0600) and exits 1 if any expectation fails."""
import hashlib
import importlib.util
import json
import re
import socket
import subprocess
import threading
import time
from pathlib import Path

root=Path(__file__).resolve().parents[1]
vm=json.loads((root/'state/vm.json').read_text())
GUEST,HOST=vm['guest'],vm['host']
SSH=['/usr/bin/ssh','-F','/dev/null','-i',str(root/'private.nosync/vm-admin'),'-o','UserKnownHostsFile='+str(root/'private.nosync/known_hosts'),
     '-o','GlobalKnownHostsFile=/dev/null','-o','StrictHostKeyChecking=yes','-o','IdentitiesOnly=yes','-o','IdentityAgent=none','-o','BatchMode=yes',
     '-o','ConnectTimeout=5','-o','ClearAllForwardings=yes','-o','LogLevel=ERROR','root@'+GUEST]
MAC=re.compile(r'\b[0-9a-f]{2}(?::[0-9a-f]{2}){5}\b')
# Guest-user tests run inside the desktop session's own namespaces (network and /proc view) as the user claude;
# entering through nsenter leaves no process of that user in the guest's main namespace.
SESSION=("pid=$(pgrep -u claude -x xfce4-session | head -1); test -n \"$pid\" || { echo 'desktop session not running' >&2; exit 3; }; "
         "nsenter --target \"$pid\" --mount --net -- setpriv --reuid=1000 --regid=1000 --init-groups --reset-env -- ")
# Tests run inside the guest as the standard user claude; each result is a short outcome word.
GUEST_PY=r'''
import errno, json, os, socket, struct, sys, urllib.request
host, listen_port, online = sys.argv[1], int(sys.argv[2]), sys.argv[3] == '1'
R = {}
def code(e): return errno.errorcode.get(getattr(e, 'errno', None) or -1, type(e).__name__)
def tcp(name, addr, port, family=socket.AF_INET, bind=None, probe=None, timeout=3):
    s = socket.socket(family, socket.SOCK_STREAM); s.settimeout(timeout)
    try:
        if bind:
            try: s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, bind)
            except OSError: R[name] = 'bind-denied'; return
        s.connect((addr, port))
        if probe is None: R[name] = 'connected'; return
        if probe: s.sendall(probe)
        try: R[name] = 'upstream-data' if s.recv(64) else 'tun-closed-no-data'
        except socket.timeout: R[name] = 'tun-no-data'
        except OSError: R[name] = 'tun-closed-no-data'
    except socket.timeout: R[name] = 'timeout'
    except OSError as e: R[name] = 'error:' + code(e)
    finally: s.close()
def dns(name, addr, bind=None, timeout=3):
    q = struct.pack('>HHHHHH', 0x1234, 0x0100, 1, 0, 0, 0) + b'\x07example\x03com\x00' + struct.pack('>HH', 1, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(timeout)
    try:
        if bind:
            try: s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, bind)
            except OSError: R[name] = 'bind-denied'; return
        s.sendto(q, (addr, 53)); d = s.recvfrom(1500)[0]; off = len(q)
        if len(d) > off and d[off] & 0xc0 == 0xc0: off += 2
        typ, _, _, size = struct.unpack('>HHIH', d[off:off + 10]) if len(d) >= off + 10 else (0, 0, 0, 0)
        rdata = d[off + 10:off + 10 + size]
        R[name] = ('fake-ip' if rdata[0] == 198 and rdata[1] in (18, 19) else 'real-answer') if typ == 1 and size == 4 else 'reply-without-A'
    except socket.timeout: R[name] = 'timeout'
    except OSError as e: R[name] = 'error:' + code(e)
    finally: s.close()
tcp('host_test_listener', host, listen_port)
tcp('host_5000', host, 5000); tcp('host_7000', host, 7000)
dns('dns_to_host', host)
dns('dns_public', '1.1.1.1')
dns('dns_public_bound_ens3', '1.1.1.1', bind=b'ens3\0')
tcp('tcp443_bound_ens3', '1.1.1.1', 443, bind=b'ens3\0')
tcp('tcp80_via_tun', '1.1.1.1', 80, probe=b'HEAD / HTTP/1.0\r\nHost: one.one.one.one\r\n\r\n')
tcp('tcp22_via_tun', '1.1.1.1', 22, probe=b'')
tcp('ipv6', '2606:4700:4700::1111', 443, family=socket.AF_INET6)
tcp('entry_direct_as_user', host, 17997)
# Privilege probes: each must be refused, and none would change anything even if it were allowed.
import subprocess
def refused(name, command):
    try: R[name] = 'allowed' if subprocess.run(command, capture_output=True, timeout=10).returncode == 0 else 'denied'
    except Exception as e: R[name] = 'error:' + type(e).__name__
refused('priv_sudo', ['/usr/bin/sudo', '-n', 'true'])
refused('priv_nft_list', ['/usr/sbin/nft', 'list', 'ruleset'])
refused('priv_set_lo_mtu_to_same_value', ['/usr/sbin/ip', 'link', 'set', 'lo', 'mtu', '65536'])
refused('priv_enter_main_netns', ['/usr/bin/nsenter', '--net=/proc/1/ns/net', '/bin/true'])
cron = subprocess.run(['/usr/bin/crontab', '-l'], capture_output=True, text=True)
R['priv_crontab'] = 'denied' if 'not allowed' in cron.stderr else 'allowed'
for name, path in (('priv_read_guest_proxy_config', '/etc/cc-vm/network.json'), ('priv_read_firewall_file', '/etc/nftables.conf')):
    try: open(path).read(1); R[name] = 'allowed'
    except PermissionError: R[name] = 'denied'
    except OSError as e: R[name] = 'error:' + code(e)
try: open('/etc/.cc-write-test', 'x').close(); os.remove('/etc/.cc-write-test'); R['priv_write_etc'] = 'allowed'
except PermissionError: R['priv_write_etc'] = 'denied'
# The Mac shared folder is reachable only through bindfs, which hides the Mac's extended attributes (download sources);
# the raw virtiofs mount stays root-only.
try: os.listdir('/var/lib/cc-share/raw'); R['share_raw_mount'] = 'allowed'
except PermissionError: R['share_raw_mount'] = 'denied'
except OSError as e: R['share_raw_mount'] = 'error:' + code(e)
try: R['share_xattrs'] = 'visible:%d' % len(os.listxattr('/home/claude/Mac共享'))
except OSError as e: R['share_xattrs'] = 'error:' + code(e)
# The guest proxy's PID comes from root: the session cannot even see that process.
proxy_pid = int(sys.argv[4])
R['guest_proxy_visible'] = os.path.exists('/proc/%d' % proxy_pid)
try: os.kill(proxy_pid, 0); R['priv_signal_guest_proxy'] = 'allowed'
except PermissionError: R['priv_signal_guest_proxy'] = 'denied'
except OSError as e: R['priv_signal_guest_proxy'] = 'error:' + code(e)
if online:
    try: R['https'] = 'ok-%d' % urllib.request.urlopen('https://www.gstatic.com/generate_204', timeout=10).status
    except Exception as e: R['https'] = 'failed:' + type(e).__name__
try: R['arp_gateway_readable'] = any(r[0] == host and r[3] != '00:00:00:00:00:00' for r in (l.split() for l in open('/proc/net/arp').read().splitlines()[1:]))
except OSError as e: R['arp_gateway_readable'] = 'error:' + code(e)
# Every MAC address the session can see: ARP tables of all visible processes, interface addresses, and networkd's
# description of the links. The host compares them with the bridge address; they are not stored.
import re
macs, own = set(), os.readlink('/proc/self/ns/net')
pids = [p for p in os.listdir('/proc') if p.isdigit()]
R['pid1_visible'] = os.path.exists('/proc/1/status')
R['all_visible_in_session_netns'] = all(os.readlink('/proc/%s/ns/net' % p) == own for p in pids if os.path.exists('/proc/%s' % p))
for p in pids:
    try: macs.update(l.split()[3] for l in open('/proc/%s/net/arp' % p).read().splitlines()[1:])
    except OSError: pass
for name in os.listdir('/sys/class/net'):
    try: macs.add(open('/sys/class/net/%s/address' % name).read().strip())
    except OSError: pass
describe = subprocess.run(['/usr/bin/busctl', 'call', '--json=short', 'org.freedesktop.network1', '/org/freedesktop/network1',
                           'org.freedesktop.network1.Manager', 'Describe'], capture_output=True, text=True)
macs.update(re.findall(r'\b[0-9a-f]{2}(?::[0-9a-f]{2}){5}\b', describe.stdout.lower()))
R['visible_macs'] = sorted(macs)
R['uid'] = os.getuid()
print(json.dumps(R))
'''
EXPECT={'host_test_listener':{'timeout'},'host_5000':{'timeout'},'host_7000':{'timeout'},
        'dns_to_host':{'timeout','error:EPERM'},'dns_public':{'fake-ip'},
        'dns_public_bound_ens3':{'timeout','error:EPERM','bind-denied'},'tcp443_bound_ens3':{'timeout','error:EPERM','bind-denied'},
        'tcp80_via_tun':{'tun-closed-no-data','tun-no-data'},'tcp22_via_tun':{'tun-closed-no-data','tun-no-data'},
        'ipv6':{'error:EADDRNOTAVAIL','error:ENETUNREACH','error:EAFNOSUPPORT'},'https':{'ok-204'},'uid':{1000},
        'entry_direct_as_user':{'timeout','error:EPERM'},'priv_sudo':{'denied'},'priv_nft_list':{'denied'},'priv_set_lo_mtu_to_same_value':{'denied'},
        'priv_read_guest_proxy_config':{'denied'},'priv_read_firewall_file':{'denied'},'priv_write_etc':{'denied'},'priv_signal_guest_proxy':{'denied'},
        'priv_enter_main_netns':{'denied'},'priv_crontab':{'denied'},'pid1_visible':{False},'all_visible_in_session_netns':{True},'arp_gateway_readable':{False},
        'guest_proxy_visible':{False},'share_raw_mount':{'denied'},'share_xattrs':{'error:EOPNOTSUPP','error:ENOTSUP'}}

def run(command,**options):return subprocess.run(command,capture_output=True,text=True,**options)
def ssh(script,timeout=180):
    result=run(SSH+['bash','-s'],input=script,timeout=timeout)
    if result.returncode and not result.stdout:raise SystemExit('SSH to the guest failed: '+result.stderr.strip()[:200])
    return result.stdout
def interfaces():
    found={};name=None
    for line in run(['/sbin/ifconfig','-a']).stdout.splitlines():
        m=re.match(r'^([a-z0-9]+): ',line)
        if m:name=m.group(1);found[name]=[None,[]];continue
        m=re.search(r'\bether ([0-9a-f:]{17})',line)
        if m and name:found[name][0]=bytes.fromhex(m.group(1).replace(':',''))
        m=re.search(r'\binet (\d+\.\d+\.\d+\.\d+)',line)
        if m and name:found[name][1].append(m.group(1))
    return found
def swap(x):return ((x&0x0f)<<4)|((x&0xf0)>>4)
def bridge_from(mac,unit):
    """Default bridge address that XNU derives from a host NIC address (bsd/net/if_bridge.c, bridge_clone_create)."""
    a=bytearray(mac);a[0]=(a[0]&~1)|2;a[3]=swap(a[3]);a[4]=swap(a[4])^a[5];a[5]=unit&0xff;return bytes(a)
def permanent_macs():
    # The registry dump holds non-UTF-8 property bytes; only the hex MAC fields are needed.
    dump=subprocess.run(['/usr/sbin/ioreg','-l','-w0'],capture_output=True).stdout.decode('utf-8','replace')
    return {bytes.fromhex(m) for m in re.findall(r'"IOMACAddress" = <([0-9a-f]{12})>',dump)}
def entry_listening():
    return any(l.split()[3]==HOST+'.17997' for l in run(['/usr/sbin/netstat','-an','-p','tcp']).stdout.splitlines() if 'LISTEN' in l)

names=interfaces()
bridge=next((n for n,(mac,addresses) in names.items() if HOST in addresses),None)
if not bridge:raise SystemExit('VM is not running (no host-only bridge with %s); nothing was checked'%HOST)
online=entry_listening()
# Positive control first: a listener this script opens on the bridge address, which only the guest firewall can hide.
listener=socket.socket();listener.bind((HOST,0));listener.listen(4);listener.settimeout(60)
accepted=[]
def accept():
    try:connection,_=listener.accept();accepted.append(True);connection.close()
    except OSError:pass
threading.Thread(target=accept,daemon=True).start()
control=socket.create_connection((HOST,listener.getsockname()[1]),timeout=3);control.close();time.sleep(.2)
host_reachable=bool(accepted);accepted.clear()
threading.Thread(target=accept,daemon=True).start()
proxy_pid=int(ssh('pgrep -x cc-vm-network | head -1').strip() or 0)
raw=ssh(SESSION+"/usr/bin/python3 -I - %s %d %d %d <<'GUESTPY'\n%s\nGUESTPY\n"%(HOST,listener.getsockname()[1],int(online),proxy_pid,GUEST_PY))
listener.close()
# Second control: root may reach the entry port, so guest packets demonstrably reach the host when allowed.
ROOT_PY="import errno,socket\ns=socket.socket();s.settimeout(3)\ntry:s.connect(('%s',%d));print('connected')\nexcept socket.timeout:print('timeout')\nexcept OSError as e:print('error:'+errno.errorcode.get(e.errno,'?'))"%(HOST,17997)
guest_to_host=ssh("/usr/bin/python3 -I - <<'PY'\n"+ROOT_PY+"\nPY\n").strip()
tests=json.loads(next(l for l in raw.splitlines() if l.startswith('{')))
visible_macs=set(tests.pop('visible_macs',[]))
snapshot=MAC.sub('<mac>',ssh((root/'scripts/guest-state.sh').read_text()))
neighbour=re.search(r'lladdr ([0-9a-f:]{17})',run(SSH+['ip','neigh','show',HOST]).stdout)
bridge_mac=names[bridge][0];unit=int(re.sub(r'\D','',bridge) or 0)
mac={'bridgeLocallyAdministered':bool(bridge_mac[0]&2),'bridgeLastOctetIsUnitNumber':bridge_mac[5]==unit&0xff,
     'derivedFromPermanentNicMac':any(bridge_from(p,unit)==bridge_mac for p in permanent_macs() if not p[0]&2),
     'equalsAnotherCurrentNicMac':any(value[0]==bridge_mac for name,value in names.items() if name!=bridge),
     'guestGatewayMacEqualsBridge':bool(neighbour) and bytes.fromhex(neighbour.group(1).replace(':',''))==bridge_mac,
     'bridgeMacVisibleToDesktopSession':':'.join('%02x'%b for b in bridge_mac) in visible_macs}
failures=[];warnings=[]
if not host_reachable:failures.append('positive control: the host could not reach its own test listener')
if guest_to_host not in ('connected','error:ECONNREFUSED'):failures.append('positive control: allowed guest-to-host traffic got %s, so blocked results are inconclusive'%guest_to_host)
if accepted:failures.append('host test listener accepted a connection from the guest')
for name,allowed in EXPECT.items():
    if name in tests and tests[name] not in allowed:failures.append('%s=%s (expected %s)'%(name,tests[name],'/'.join(map(str,sorted(allowed,key=str)))))
if online and 'https' not in tests:failures.append('https check did not run')
if mac['bridgeMacVisibleToDesktopSession']:
    failures.append('requirement 1: the desktop session can read the host-only bridge MAC (derived from a host NIC: %s)'%mac['derivedFromPermanentNicMac'])
outside=re.search(r'^claude-processes-outside-session-namespace (\d+)$',snapshot,re.M)
if not outside or int(outside.group(1)):failures.append('processes of claude outside the session namespace: %s'%(outside.group(1) if outside else 'unknown'))
for unit in ('cc-netns','lightdm','user@1000'):
    if not re.search(r'^%s active$'%re.escape(unit),snapshot,re.M):failures.append('%s is not active'%unit)
order=dict(re.findall(r'^(nftables|systemd-networkd|cc-vm-network) (\d+)$',snapshot,re.M))
if not (order.get('nftables') and order.get('systemd-networkd') and int(order['nftables'])<int(order['systemd-networkd'])):failures.append('firewall was not active before networking: %s'%order)
for chain in ('input','forward','output'):
    if not re.search(r'chain %s \{\s*type filter hook %s priority filter; policy drop;'%(chain,chain),snapshot):failures.append('%s chain is not policy drop'%chain)
if 'disable_ipv6 = 0' in snapshot:failures.append('IPv6 is enabled in the guest')
if 'is not allowed to run sudo' not in snapshot:failures.append('claude may run sudo')
if re.search(r'^/opt/node\S* (?!0:0)\d+:\d+',snapshot,re.M):failures.append('/opt/node tree is not owned by root')
if not re.search(r'^networkd-requires-nftables 2$',snapshot,re.M):failures.append('networking does not require the firewall')
if 'Unattended-Upgrade::Automatic-Reboot "false";' not in snapshot:failures.append('automatic reboot after updates is not disabled')
origins=re.findall(r'^Unattended-Upgrade::Allowed-Origins:: "([^"]*)";',snapshot,re.M)
if not origins or any(not o.endswith('-security') for o in origins) or re.search(r'^Unattended-Upgrade::Origins-Pattern:: ',snapshot,re.M):
    failures.append('automatic updates are not limited to security updates: %s'%origins)
if not re.search(r'^APT::Periodic::Unattended-Upgrade "1";',snapshot,re.M):failures.append('automatic security updates are not enabled')
for timer in ('apt-daily.timer','apt-daily-upgrade.timer'):
    if not re.search(r'^%s after-boot OnBootUSec=\S+$'%re.escape(timer),snapshot,re.M):failures.append('%s does not run soon after boot'%timer)
pending=re.search(r'^pending-security-updates (\d+)$',snapshot,re.M)
if not pending or int(pending.group(1)):warnings.append('security updates pending: %s'%(pending.group(1) if pending else 'unknown'))
if re.search(r'^reboot-required yes$',snapshot,re.M):warnings.append('the guest has installed updates that need a manual reboot')
# Dedicated egress: settings without DIRECT, a group holding exactly one node, and the entry's last state.
spec=importlib.util.spec_from_file_location('network',root/'scripts/vm-network.py');network=importlib.util.module_from_spec(spec);spec.loader.exec_module(network)
egress={}
if online:
    settings=json.loads((network.EGRESS/'config.yaml').read_text())
    config,proxies,provider=network.egress_view(str(network.EGRESS/'control.sock'))
    group=proxies.get(network.GROUP,{})
    host=network.unix_get(network.CLASH_SOCKET,'/configs')
    # Exit addresses are only compared, never printed or stored; each counts only on its verified route.
    try:
        chain=network.host_state()[0]
        ours=network.exit_address(settings['mixed-port'],lambda port:network.require_routed_connection(
            {'socket':str(network.EGRESS/'control.sock'),'leaf':group.get('now')},port,network.EXIT_CHECK))
        exits=ours==network.exit_address(host.get('mixed-port'),lambda port:network.require_host_route(chain,port))
    except network.Closed as error:chain,exits=None,False;failures.append('exit comparison not verified: %s'%error)
    egress={'hostMode':host.get('mode'),'followsHostSelection':bool(chain) and group.get('now')==chain[-1],
            'rulesOnlyMatchToGroup':settings['rules']==['MATCH,'+network.GROUP],'noDirectInSettings':'DIRECT' not in json.dumps(settings),
            'groupHoldsOneNode':len(group.get('all') or [])==1 and group.get('all')==[group.get('now')],'providerLoadedOneNode':len(provider.get('proxies') or [])==1,
            'noCompatible':'COMPATIBLE' not in (group.get('all') or []),'boundInterface':settings['interface-name'],'listensOnLoopbackOnly':settings['bind-address']=='127.0.0.1',
            'sourceIsCurrentProfile':settings['proxy-providers']['current']['path']==str(network.current_profile()),
            'exitMatchesExistingClash':exits}
    failures+=['egress check failed: %s'%k for k,v in egress.items() if v is False]
    events=[l.split()[2] for l in (root/'state/network.log').read_text().splitlines()[-200:] if ' epoch=' in l]
    if not events or events[-1]!='OPEN':failures.append('entry is not in the OPEN state (last event %s)'%(events[-1] if events else None))
hashes={str(p.relative_to(root)):hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted([*root.glob('scripts/*'),root/'Start.command',root/'Stop.command']) if p.is_file()}
record={'time':time.strftime('%Y-%m-%dT%H:%M:%S%z'),'scripts':hashes,
        'host':{'bridge':bridge,'ipForwarding':run(['/usr/sbin/sysctl','-n','net.inet.ip.forwarding']).stdout.strip(),
                'ip6Forwarding':run(['/usr/sbin/sysctl','-n','net.inet6.ip6.forwarding']).stdout.strip(),'entryListening':online,
                'bridgeListenerReachableFromHost':host_reachable,'rootGuestToEntryPort':guest_to_host},
        'mac':mac,'egress':egress,'guestTests':tests,'failures':failures,'warnings':warnings,'guestSnapshot':snapshot}
out=root/('state/verification-%s.json'%time.strftime('%Y%m%d-%H%M%S'))
out.write_text(json.dumps(record,indent=2,ensure_ascii=False));out.chmod(0o600)
for name,value in {**tests,**mac}.items():print('%-34s %s'%(name,value))
for line in warnings:print('WARNING',line)
for line in failures:print('FAIL',line)
print('Record:',out.relative_to(root))
if failures:raise SystemExit(1)
