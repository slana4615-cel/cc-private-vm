#!/usr/bin/env python3
from pathlib import Path
import gzip
import json
import os
import plistlib
import shutil
import subprocess
import uuid

root=Path(__file__).resolve().parents[1]
private=root/'private.nosync'
bundle=root/'VMs.nosync/CC Private.utm'
if (bundle/'config.plist').exists():raise SystemExit('Existing VM preserved. Use Start.command; this builder will not overwrite it.')
data=bundle/'Data'
data.mkdir(mode=0o700,parents=True,exist_ok=True)
seed=private/'cloud-seed'
(seed/'payload').mkdir(mode=0o700,parents=True,exist_ok=True)
for source,name in [('node-v24.15.0-linux-arm64.tar.xz','nodetar.xz'),('mihomo-linux-arm64-v1.19.33.gz','mihomo.gz')]:
    shutil.copy2(root/'assets.nosync'/source,seed/'payload'/name)

network={'mixed-port':17890,'allow-lan':False,'bind-address':'127.0.0.1','mode':'rule','log-level':'warning','ipv6':False,'external-controller':'',
 'interface-name':'ens3','routing-mark':6666,
 'tun':{'enable':True,'device':'cc-tun','stack':'mixed','auto-route':True,'auto-detect-interface':False,'strict-route':True,'dns-hijack':['any:53'],'route-exclude-address':['192.168.160.1/32']},
 'dns':{'enable':True,'listen':'127.0.0.1:53','ipv6':False,'enhanced-mode':'fake-ip','fake-ip-range':'198.18.0.1/16','default-nameserver':['1.1.1.1'],'nameserver':['https://1.1.1.1/dns-query#host-proxy']},
 'proxies':[{'name':'host-proxy','type':'http','server':'192.168.160.1','port':17997,'udp':False}],
 'rules':['NETWORK,UDP,REJECT','IP-CIDR,127.0.0.0/8,REJECT','IP-CIDR,10.0.0.0/8,REJECT','IP-CIDR,172.16.0.0/12,REJECT','IP-CIDR,192.168.0.0/16,REJECT','IP-CIDR,169.254.0.0/16,REJECT','IP-CIDR,100.64.0.0/10,REJECT','MATCH,host-proxy']}
firewall='''flush ruleset
table inet cc_vm {
 chain input {
  type filter hook input priority 0; policy drop;
  iifname "lo" accept
  iifname "cc-tun" accept
  ct state established,related accept
  ip saddr 192.168.160.1 tcp dport 22 accept
  counter comment "dropped by policy"
 }
 chain forward {
  type filter hook forward priority 0; policy drop;
  iifname "cc-host" oifname "cc-tun" meta nfproto ipv4 accept
  iifname "cc-tun" oifname "cc-host" ct state established,related accept
  counter comment "dropped by policy"
 }
 chain output {
  type filter hook output priority 0; policy drop;
  oifname "lo" accept
  ct state established,related accept
  oifname "cc-tun" accept
  ip daddr 192.168.160.1 tcp dport 17997 meta skuid { 0, APT_UID } accept
  counter comment "dropped by policy"
 }
}
'''
# Security updates only, never an automatic reboot; needrestart only lists services that need a restart.
unattended='''// CC Private VM: install security updates automatically, never reboot automatically.
#clear Unattended-Upgrade::Allowed-Origins;
#clear Unattended-Upgrade::Origins-Pattern;
Unattended-Upgrade::Allowed-Origins { "${distro_id}:${distro_codename}-security"; };
Unattended-Upgrade::Automatic-Reboot "false";
Unattended-Upgrade::Automatic-Reboot-WithUsers "false";
'''
# Desktop session namespace: the session sees only a veth link into the guest's main namespace, never the host-only
# bridge or its MAC address, and nftables lets its traffic reach only the guest proxy's TUN.
netns_up='''#!/bin/bash
set -euo pipefail
nft list chain inet cc_vm forward | grep -q 'iifname "cc-host" oifname "cc-tun"' || { echo 'cc-netns: firewall forward rules missing' >&2; exit 1; }
[ -e /run/netns/ccuser ] || ip netns add ccuser
ip link show cc-host >/dev/null 2>&1 || ip link add cc-host type veth peer name cc-user netns ccuser
ip netns exec ccuser sysctl -q -w net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1
ip addr replace 10.231.0.1/30 dev cc-host
ip link set cc-host up
ip -n ccuser addr replace 10.231.0.2/30 dev cc-user
ip -n ccuser link set lo up
ip -n ccuser link set cc-user up
ip -n ccuser route replace default via 10.231.0.1
'''
netns_service='''[Unit]
Description=CC Private VM: network namespace for the desktop session
Requires=nftables.service
After=nftables.service
Before=lightdm.service user@1000.service
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/cc-netns-up
[Install]
WantedBy=multi-user.target
'''
# The session and the user's service manager live in that namespace and cannot see other users' processes (so not the
# main namespace's tables through /proc/<pid>/net either). The user manager runs without its own PAM session, whose
# helper process would otherwise stay in the main namespace; PAM would have set XDG_RUNTIME_DIR.
session_dropin='''[Unit]
Requires=cc-netns.service
After=cc-netns.service
[Service]
NetworkNamespacePath=/run/netns/ccuser
ProtectProc=invisible
'''
service='''[Unit]
Description=CC private VM network
After=network-online.target nftables.service
Wants=network-online.target
Requires=nftables.service
[Service]
ExecStart=/usr/local/sbin/cc-vm-network -d /etc/cc-vm -f /etc/cc-vm/network.json
Restart=always
RestartSec=3
UMask=0077
NoNewPrivileges=true
ProtectHome=true
ProtectSystem=strict
ReadWritePaths=/etc/cc-vm /run
[Install]
WantedBy=multi-user.target
'''
sources='''Types: deb
URIs: https://ports.ubuntu.com/ubuntu-ports
Suites: noble noble-updates noble-security
Components: main restricted universe multiverse
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg
'''
def entry(path,content,mode='0644'):
    return {'path':path,'content':content,'permissions':mode,'owner':'root:root'}
public_key=(private/'vm-admin.pub').read_text().strip()
config={'hostname':'cc-private','manage_etc_hosts':True,'timezone':'UTC','ssh_pwauth':False,'disable_root':False,
 'users':[{'name':'root','lock_passwd':True,'ssh_authorized_keys':[public_key]},
          {'name':'claude','uid':1000,'lock_passwd':True,'shell':'/bin/bash','groups':['audio','video'],'sudo':None}],
 'package_update':False,'package_upgrade':False,'apt':{'preserve_sources_list':True},
 'write_files':[
  entry('/etc/apt/apt.conf.d/90cc-vm','Acquire::http::Proxy "http://192.168.160.1:17997";\nAcquire::https::Proxy "http://192.168.160.1:17997";\nAcquire::http::Dl-Limit "1024";\nAcquire::https::Dl-Limit "1024";\n'),
  entry('/etc/apt/sources.list.d/ubuntu.sources',sources),
  entry('/etc/cc-vm/network.json',json.dumps(network,indent=2),'0600'),
  entry('/etc/nftables.conf',firewall,'0600'),
  entry('/etc/systemd/system/cc-vm-network.service',service),
  # Forwarding is needed for the session namespace; the nftables forward chain only allows its traffic into the TUN.
  entry('/etc/sysctl.d/90cc-vm.conf','net.ipv6.conf.all.disable_ipv6=1\nnet.ipv6.conf.default.disable_ipv6=1\nnet.ipv4.ip_forward=1\n'),
  entry('/usr/local/sbin/cc-netns-up',netns_up,'0755'),
  entry('/etc/systemd/system/cc-netns.service',netns_service),
  entry('/etc/systemd/system/lightdm.service.d/10-cc-netns.conf',session_dropin),
  entry('/etc/systemd/system/user@1000.service.d/10-cc-netns.conf',session_dropin+'PAMName=\nEnvironment=XDG_RUNTIME_DIR=/run/user/1000\n'),
  entry('/etc/cron.allow','root\n'),
  entry('/etc/ssh/sshd_config.d/90cc-vm.conf','PasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitRootLogin prohibit-password\nAllowUsers root\n'),
  entry('/etc/lightdm/lightdm.conf.d/50cc-vm.conf','[Seat:*]\nautologin-user=claude\nautologin-user-timeout=0\nuser-session=xfce\n'),
  entry('/etc/profile.d/cc-node.sh','if [ "$(id -u)" -ne 0 ]; then PATH="$PATH:/opt/node/bin"; export PATH; fi\n'),
  entry('/etc/systemd/system/systemd-networkd.service.d/10-cc-firewall.conf','[Unit]\nRequires=nftables.service\nAfter=nftables.service\n'),
  entry('/etc/apt/apt.conf.d/20auto-upgrades','APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n'),
  entry('/etc/apt/apt.conf.d/52cc-vm-unattended',unattended),
  # The guest is online only while the host launcher runs; the daily slots alone rarely meet a working network.
  entry('/etc/systemd/system/apt-daily.timer.d/90-cc-vm.conf','[Timer]\nOnBootSec=3min\nOnUnitActiveSec=1h\nRandomizedDelaySec=1min\n'),
  entry('/etc/systemd/system/apt-daily-upgrade.timer.d/90-cc-vm.conf','[Timer]\nOnBootSec=6min\nOnUnitActiveSec=1h\nRandomizedDelaySec=1min\n'),
  entry('/etc/needrestart/conf.d/90-cc-vm.conf',"$nrconf{restart} = 'l';\n"),
  entry('/opt/cc-vm/setup.sh',(root/'scripts/guest-setup.sh').read_text(),'0700'),
 ],
 'runcmd':[['bash','-c','/opt/cc-vm/setup.sh >/var/log/cc-vm-setup.log 2>&1']]}
(seed/'user-data').write_text('#cloud-config\n'+json.dumps(config,indent=2))
instance=uuid.uuid4()
(seed/'meta-data').write_text(json.dumps({'instance-id':str(instance),'local-hostname':'cc-private'}))
netplan={'version':2,'ethernets':{'ens3':{'match':{'macaddress':'02:cc:20:00:00:10'},'set-name':'ens3','dhcp4':False,'dhcp6':False,'accept-ra':False,'link-local':[],
 'addresses':['192.168.160.10/24'],'routes':[{'to':'default','via':'192.168.160.1'}],'nameservers':{'addresses':['127.0.0.1']}}}}
(seed/'network-config').write_text(json.dumps(netplan))
for file in seed.iterdir():
    if file.is_file():file.chmod(0o600)
iso=data/'seed.iso'
if iso.exists():raise SystemExit('A VM seed already exists; refusing to overwrite a running guest')
subprocess.run(['hdiutil','makehybrid','-o',str(iso),str(seed),'-iso','-joliet','-default-volume-name','cidata'],check=True,stdout=subprocess.DEVNULL)
disk=data/'root.raw'
tool=private/'image-tool'
if not disk.exists():
    subprocess.run([str(tool),'convert','-f','qcow2','-O','raw',str(root/'assets.nosync/noble-server-cloudimg-arm64.img'),str(disk)],check=True)
    subprocess.run([str(tool),'resize','-f','raw',str(disk),'40G'],check=True)
subprocess.run(['/usr/bin/swift','-module-cache-path',str(private/'swift-cache'),str(root/'scripts/firmware.swift'),str(data)],check=True)
machine=(data/'machine-id.bin').read_bytes()
identifier=str(uuid.uuid4()).upper()
plist={'Backend':'Apple','ConfigurationVersion':4,
 'Information':{'Name':'CC Private','UUID':identifier,'IconCustom':False,'Notes':'Host-only network. Host folders, clipboard, camera, microphone, and USB sharing disabled.'},
 'System':{'Architecture':'aarch64','CPUCount':2,'MemorySize':4096,'Boot':{'OperatingSystem':'Linux','UEFIBoot':True,'SecureBoot':False,'EfiVariableStoragePath':'efi_vars.fd'},'GenericPlatform':{'machineIdentifier':machine}},
 'Virtualization':{'Audio':False,'AudioInput':False,'Balloon':True,'Entropy':True,'Keyboard':'Generic','Pointer':'Mouse','ClipboardSharing':False,'Rosetta':False},
 'Display':[{'WidthPixels':1440,'HeightPixels':900,'PixelsPerInch':80,'DynamicResolution':True}],
 'Drive':[{'ImageName':'root.raw','ReadOnly':False,'Nvme':False,'Identifier':str(uuid.uuid4())},{'ImageName':'seed.iso','ReadOnly':True,'Nvme':False,'Identifier':str(uuid.uuid4())}],
 'Network':[{'Mode':'Host','MacAddress':'02:cc:20:00:00:10'}],
 'Serial':[{'Mode':'Ptty'}]}
(bundle/'config.plist').write_bytes(plistlib.dumps(plist))
(root/'state/vm.json').write_text(json.dumps({'uuid':identifier,'bundle':str(bundle),'guest':'192.168.160.10','host':'192.168.160.1'}))
print('VM ready: '+str(bundle))
