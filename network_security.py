"""Network & endpoint defence: firewall policy + ARP-spoofing detection demo.

The detector works on ARP observations (sender IP -> sender MAC over
time). It flags the classic ARP-spoofing signature: one IP address
suddenly claimed by a new MAC, or one MAC claiming many IPs. The
built-in capture is simulated; no real network is attacked.
"""

FIREWALL_RULES = [
    {"rule": "Allow inbound HTTPS (TCP 443)", "action": "Allow",
     "reason": "Customers/staff reach the web app only over TLS."},
    {"rule": "Block inbound HTTP (TCP 80)", "action": "Block",
     "reason": "App serves HTTPS only (TLS by default); no cleartext fallback."},
    {"rule": "Block inbound Telnet/FTP (TCP 23/21)", "action": "Block",
     "reason": "Cleartext protocols leak credentials to packet sniffing."},
    {"rule": "Allow RDP/SSH (TCP 3389/22) from admin workstation IP only", "action": "Restricted allow",
     "reason": "Least privilege: only IT admin machine can manage the server."},
    {"rule": "Block all other inbound ports (default deny)", "action": "Block",
     "reason": "Unnecessary services/ports are attack surface."},
    {"rule": "Allow outbound DNS + OS/antivirus updates only", "action": "Restricted allow",
     "reason": "Server should not initiate arbitrary connections (malware C2)."},
]

HARDENING_CHECKLIST = [
    "Automatic OS security updates enabled; patch within 7 days of release.",
    "Endpoint antivirus real-time protection + tamper protection on.",
    "Unnecessary services disabled (Telnet, FTP, file/printer sharing on server).",
    "Separate admin accounts; daily work on standard (non-admin) accounts.",
    "Strong passwords + MFA for all staff accounts; screen lock after 5 minutes.",
    "Daily encrypted backup of database + keys stored separately; restore tested.",
    "Host firewall on for all network profiles.",
]


def detect_arp_spoofing(observations):
    """observations: list of dicts {timestamp, ip, mac}.

    Returns a list of alert strings. Threshold: an IP changing MAC once is
    flagged as suspicious (could be a legit NIC swap -> investigate), which
    balances detection against false alarms on a small 3-machine network
    where IP/MAC pairs almost never legitimately change.
    """
    alerts = []
    ip_to_mac = {}
    mac_to_ips = {}
    for obs in observations:
        ip, mac = obs["ip"], obs["mac"].lower()
        known = ip_to_mac.get(ip)
        if known and known != mac:
            alerts.append(
                f"[{obs['timestamp']}] ARP anomaly: {ip} was {known}, now claimed by {mac} "
                f"— possible ARP spoofing / MITM. Investigate before trusting traffic."
            )
        ip_to_mac[ip] = mac
        mac_to_ips.setdefault(mac, set()).add(ip)
    for mac, ips in mac_to_ips.items():
        if len(ips) >= 3:
            alerts.append(
                f"MAC {mac} claims {len(ips)} IP addresses ({', '.join(sorted(ips))}) "
                f"— classic ARP-poisoning pattern."
            )
    return alerts


# Simulated capture (labelled as simulated — NOT a real attack). The gateway
# 192.168.1.1 legitimately ends in :01, then an attacker MAC claims it.
SIMULATED_ARP_CAPTURE = [
    {"timestamp": "10:00:01", "ip": "192.168.1.1", "mac": "aa:bb:cc:00:00:01"},
    {"timestamp": "10:00:02", "ip": "192.168.1.10", "mac": "aa:bb:cc:00:00:10"},
    {"timestamp": "10:00:03", "ip": "192.168.1.20", "mac": "aa:bb:cc:00:00:20"},
    {"timestamp": "10:01:15", "ip": "192.168.1.1", "mac": "de:ad:be:ef:00:99"},
    {"timestamp": "10:01:16", "ip": "192.168.1.10", "mac": "de:ad:be:ef:00:99"},
    {"timestamp": "10:01:17", "ip": "192.168.1.20", "mac": "de:ad:be:ef:00:99"},
]


def read_live_arp_table():
    """Read THIS machine's live ARP table (own test setup only).

    Parses /proc/net/arp on Linux, falls back to `arp -a` output parsing
    (Windows/macOS format). Returns [{ip, mac}] for complete entries.
    Compare snapshots over time with detect_arp_spoofing(): in a two-VM
    lab, a gateway IP flipping MAC is what the detector flags.
    """
    entries = []
    try:
        with open("/proc/net/arp") as fh:
            lines = fh.read().strip().splitlines()[1:]
        for line in lines:
            parts = line.split()
            if len(parts) >= 4 and parts[3] != "00:00:00:00:00:00":
                entries.append({"ip": parts[0], "mac": parts[3].lower()})
        if entries:
            return entries
    except OSError:
        pass
    import re
    import subprocess
    try:
        out = subprocess.run(["arp", "-a"], capture_output=True, text=True,
                             timeout=5).stdout
    except (OSError, subprocess.SubprocessError):
        return entries
    for ip, mac in re.findall(r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F:-]{17})", out):
        entries.append({"ip": ip, "mac": mac.replace("-", ":").lower()})
    return entries
