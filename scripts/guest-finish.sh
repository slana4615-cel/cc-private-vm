#!/bin/bash
set -euo pipefail
dpkg-query -W claude-desktop >/dev/null
/opt/node/bin/claude --version
mkdir -p /home/claude/Desktop /home/claude/Workspace /var/lib/cc-vm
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
systemctl start lightdm
# This is now a fixed local VM; no cloud metadata service is required on reboot.
touch /etc/cloud/cloud-init.disabled
systemctl reset-failed cloud-final.service || true
touch /var/lib/cc-vm/ready
printf 'CC_VM_READY\n'
