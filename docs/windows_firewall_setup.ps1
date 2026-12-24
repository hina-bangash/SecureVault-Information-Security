# SecureVault Windows Defender Firewall setup — run in ELEVATED PowerShell
# on YOUR OWN Windows laptop/server only. Review every rule before running.
# This applies the policy documented in network_security.py / Security page.

# Allow HTTPS to the app
netsh advfirewall firewall add rule name="SecureVault HTTPS" dir=in action=allow protocol=TCP localport=443
# Block cleartext protocols (app is HTTPS-only)
netsh advfirewall firewall add rule name="Block HTTP" dir=in action=block protocol=TCP localport=80
netsh advfirewall firewall add rule name="Block Telnet" dir=in action=block protocol=TCP localport=23
netsh advfirewall firewall add rule name="Block FTP" dir=in action=block protocol=TCP localport=21
# RDP only from the admin workstation — REPLACE 192.168.1.50 with its real IP
netsh advfirewall firewall add rule name="RDP admin only" dir=in action=allow protocol=TCP localport=3389 remoteip=192.168.1.50
# Default inbound = block, all profiles; firewall ON
netsh advfirewall set allprofiles firewallpolicy blockinbound,allowoutbound
netsh advfirewall set allprofiles state on
# Show result
netsh advfirewall firewall show rule name="SecureVault HTTPS"
netsh advfirewall show allprofiles
