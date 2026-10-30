#!/bin/bash
# Read-only guest snapshot for verification records. Runs as root inside the guest
# (verify-all.py pipes it over SSH). Prints facts only, changes nothing, prints no MAC addresses.
set +e
sec(){ printf '\n### %s\n' "$1"; }
sec kernel; uname -r
sec uptime-seconds; cut -d' ' -f1 /proc/uptime
sec units; for u in nftables cc-vm-network systemd-networkd cc-netns lightdm user@1000; do printf '%s %s\n' "$u" "$(systemctl is-active "$u")"; done
sec session-namespace
ns=$(stat -L -c %i /run/netns/ccuser 2>/dev/null || echo none); inside=0; outside=0
for p in $(pgrep -u claude); do i=$(stat -L -c %i /proc/$p/ns/net 2>/dev/null) || continue; if [ "$i" = "$ns" ]; then inside=$((inside+1)); else outside=$((outside+1)); fi; done
printf 'claude-processes-in-session-namespace %s\nclaude-processes-outside-session-namespace %s\n' "$inside" "$outside"
systemctl show -p NetworkNamespacePath -p ProtectProc -p PAMName lightdm user@1000 | grep -v '^$'
ip -n ccuser -o link show 2>/dev/null | awk -F': ' '{print "session-link", $2}' | cut -d@ -f1
printf 'resolv.conf %s\n' "$(test -L /etc/resolv.conf && echo symlink || echo static)"; grep -E '^nameserver' /etc/resolv.conf
printf 'cron.allow %s\n' "$(cat /etc/cron.allow 2>/dev/null | tr '\n' ' ')"
sec unit-active-monotonic-us; for u in nftables systemd-networkd cc-vm-network; do printf '%s %s\n' "$u" "$(systemctl show -p ActiveEnterTimestampMonotonic --value "$u")"; done
sec ruleset-sha256; nft list ruleset | sha256sum | cut -d' ' -f1
sec ruleset; nft list ruleset
sec sysctl; sysctl net.ipv6.conf.all.disable_ipv6 net.ipv6.conf.default.disable_ipv6 net.ipv4.ip_forward
sec addresses; ip -o addr show | awk '{print $2, $3, $4}'
sec routes; ip route show table all | grep -vE '^(local|broadcast|multicast) '
sec rules; ip rule
sec user; id claude; sudo -l -U claude 2>&1 | tail -n 1; getent passwd 1001 || echo 'no account with uid 1001'
sec node-owner; stat -c '%n %u:%g %a' /opt/node /opt/node/bin /opt/node/lib/node_modules
sec suid; find / -xdev -perm -4000 -type f 2>/dev/null | sort
sec mounts; findmnt -rn -o TARGET,SOURCE,FSTYPE
sec auto-updates; cat /etc/apt/apt.conf.d/20auto-upgrades 2>/dev/null
apt-config dump 2>/dev/null | grep -E '^Unattended-Upgrade::(Allowed-Origins|Origins-Pattern|Automatic-Reboot)'
dpkg-query -W -f='${Package} ${Status}\n' unattended-upgrades needrestart 2>/dev/null
for t in apt-daily.timer apt-daily-upgrade.timer; do printf '%s %s\n' "$t" "$(systemctl is-enabled "$t")"; done
cat /etc/needrestart/conf.d/90-cc-vm.conf 2>/dev/null
printf 'reboot-required %s\n' "$(test -f /var/run/reboot-required && echo yes || echo no)"
# The guest is online only while the host launcher runs, so both timers also fire shortly after boot.
for t in apt-daily.timer apt-daily-upgrade.timer; do printf '%s after-boot %s\n' "$t" "$(systemctl show -p TimersMonotonic --value "$t" | grep -o 'OnBootUSec=[^ ;]*')"; done
stat -c '%n %y' /var/lib/apt/periodic/update-success-stamp /var/lib/apt/periodic/unattended-upgrades-stamp 2>&1 | sed 's#^/var/lib/apt/periodic/##' | cut -c1-50
printf 'pending-security-updates %s\n' "$(apt list --upgradable 2>/dev/null | grep -c -- '-security')"
sec firewall-before-network; printf 'networkd-requires-nftables %s\n' "$(systemctl show -p Requires -p After systemd-networkd | tr ' ' '\n' | grep -c '^\(Requires=\|After=\)\?nftables.service$')"
nft list ruleset | grep -E 'skuid|counter'
