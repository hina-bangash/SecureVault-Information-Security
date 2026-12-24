"""Live ARP monitor for a machine you administer.

Reads this machine's ARP table repeatedly and feeds every observation
into the detector (network_security.detect_arp_spoofing). A gateway IP
suddenly claimed by a new MAC produces an alert.

Usage:
  python tools/live_arp_monitor.py            # monitor until Ctrl+C
  python tools/live_arp_monitor.py --once     # single snapshot + check
  python tools/live_arp_monitor.py --interval 2 --duration 60
"""
import argparse
import sys
import time
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from network_security import detect_arp_spoofing, read_live_arp_table  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--once", action="store_true")
    ap.add_argument("--interval", type=float, default=2.0)
    ap.add_argument("--duration", type=float, default=0, help="seconds; 0 = until Ctrl+C")
    args = ap.parse_args()

    observations = []
    seen_alerts = set()
    start = time.time()
    print("Live ARP monitor — reading this machine's real ARP table. Ctrl+C to stop.")
    try:
        while True:
            now = datetime.now().strftime("%H:%M:%S")
            table = read_live_arp_table()
            for entry in table:
                observations.append({"timestamp": now, **entry})
            print(f"[{now}] {len(table)} ARP entr{'y' if len(table)==1 else 'ies'}: "
                  + (", ".join(f"{e['ip']}->{e['mac']}" for e in table) or "none visible"))
            for alert in detect_arp_spoofing(observations):
                if alert not in seen_alerts:
                    seen_alerts.add(alert)
                    print("🚨 ALERT:", alert)
            if args.once or (args.duration and time.time() - start >= args.duration):
                break
            time.sleep(args.interval)
    except KeyboardInterrupt:
        print("\nStopped.")
    print(f"Done. {len(observations)} observations, {len(seen_alerts)} alert(s).")


if __name__ == "__main__":
    main()
