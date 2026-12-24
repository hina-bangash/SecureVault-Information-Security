#!/usr/bin/env bash
# SecureVault Linux firewall (ufw) — matching docs/windows_firewall_setup.ps1
# Default is DRY-RUN: prints the commands without applying them.
# To actually apply on YOUR OWN Linux VM/server:  sudo bash docs/linux_firewall_setup.sh --apply
# Review every rule first. Replace 192.168.1.50 with your admin workstation IP.
set -euo pipefail
ADMIN_IP="${ADMIN_IP:-192.168.1.50}"
CMDS=(
  "ufw default deny incoming"
  "ufw default allow outgoing"
  "ufw allow 443/tcp comment 'SecureVault HTTPS'"
  "ufw deny 80/tcp comment 'Block HTTP - HTTPS only'"
  "ufw deny 23/tcp comment 'Block Telnet cleartext'"
  "ufw deny 21/tcp comment 'Block FTP cleartext'"
  "ufw allow from $ADMIN_IP to any port 22 proto tcp comment 'SSH admin only'"
  "ufw --force enable"
  "ufw status verbose"
)
if [[ "${1:-}" == "--apply" ]]; then
  if [[ $EUID -ne 0 ]]; then echo "Run with sudo to apply."; exit 1; fi
  for c in "${CMDS[@]}"; do echo "+ $c"; eval "$c"; done
else
  echo "DRY-RUN (nothing applied). Commands that --apply would run:"
  printf '  %s\n' "${CMDS[@]}"
fi
