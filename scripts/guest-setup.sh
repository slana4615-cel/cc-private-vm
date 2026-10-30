#!/bin/bash
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
if [ -f /var/lib/cc-vm/ready ]; then exit 0; fi
exec 9>/run/cc-vm-setup.lock
flock -n 9 || exit 0
mkdir -p /mnt/cc-seed /opt/node /etc/cc-vm /var/lib/cc-vm
mountpoint -q /mnt/cc-seed || mount -o ro /dev/disk/by-label/cidata /mnt/cc-seed
if [ ! -x /opt/node/bin/node ]; then
 tar --no-same-owner -xJf /mnt/cc-seed/payload/nodetar.xz -C /opt/node --strip-components=1
 ln -sf /opt/node/bin/node /usr/local/bin/node
 ln -sf /opt/node/bin/npm /usr/local/bin/npm
 ln -sf /opt/node/bin/npx /usr/local/bin/npx
fi
if [ ! -x /usr/local/sbin/cc-vm-network ]; then
 gzip -dc /mnt/cc-seed/payload/mihomo.gz >/usr/local/sbin/cc-vm-network
 chmod 0755 /usr/local/sbin/cc-vm-network
fi
sysctl --system >/dev/null
apt-get -o Acquire::Retries=3 update
apt-get -o Acquire::Retries=3 install -y --no-install-recommends nftables curl gnupg ca-certificates
# Only root (guest proxy) and apt's download user may reach the host entry directly.
sed -i "s/APT_UID/$(id -u _apt)/" /etc/nftables.conf
nft -f /etc/nftables.conf
systemctl enable nftables
systemctl daemon-reload
systemctl enable --now cc-vm-network
apt-get -o Acquire::Retries=3 install -y --no-install-recommends xorg libgl1-mesa-dri xfce4 lightdm dbus-x11 xterm gnome-keyring libpam-gnome-keyring epiphany-browser fonts-noto-cjk xdg-utils
curl -fsSLo /usr/share/keyrings/claude-desktop-archive-keyring.asc https://downloads.claude.ai/claude-desktop/key.asc
fingerprint=$(gpg --show-keys --with-colons /usr/share/keyrings/claude-desktop-archive-keyring.asc | awk -F: '$1=="fpr"{print $10;exit}')
test "$fingerprint" = 31DDDE24DDFAB679F42D7BD2BAA929FF1A7ECACE
cat >/etc/apt/sources.list.d/claude-desktop.list <<'EOF'
deb [arch=arm64 signed-by=/usr/share/keyrings/claude-desktop-archive-keyring.asc] https://downloads.claude.ai/claude-desktop/apt/stable stable main
EOF
apt-get -o Acquire::Retries=3 update
apt-get -o Acquire::Retries=3 install -y --no-install-recommends claude-desktop
/opt/node/bin/npm install -g @anthropic-ai/claude-code
chown -R root:root /opt/node
mkdir -p /home/claude/Desktop /home/claude/Workspace
cat >/home/claude/Desktop/Claude.desktop <<'EOF'
[Desktop Entry]
Type=Application
Name=Claude
Exec=claude-desktop
Icon=claude-desktop
Terminal=false
EOF
cat >/home/claude/Desktop/Claude-Code.desktop <<'EOF'
[Desktop Entry]
Type=Application
Name=Claude Code
Exec=xterm -T "Claude Code" -e /opt/node/bin/claude
Icon=utilities-terminal
Terminal=false
EOF
chmod 0755 /home/claude/Desktop/*.desktop
chown -R claude:claude /home/claude
systemctl set-default graphical.target
# Static resolver: every query is answered by the guest proxy (TUN), from the main and the session namespace.
rm -f /etc/resolv.conf
printf '%s\n' 'nameserver 1.1.1.1' 'options edns0' >/etc/resolv.conf
systemctl daemon-reload
systemctl enable --now cc-netns.service
systemctl start lightdm
touch /etc/cloud/cloud-init.disabled
touch /var/lib/cc-vm/ready
umount /mnt/cc-seed || true
printf 'CC_VM_SETUP_COMPLETE\n' >/dev/console
