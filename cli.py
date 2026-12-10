from __future__ import annotations

import argparse
from pathlib import Path

from gateway.engine import SecurityGateway
from gateway.simulator import NetworkSimulator


def _print_verdicts(title: str, verdicts) -> None:
    print(f"\n=== {title} ===")
    for v in verdicts:
        p = v.packet
        flags = p.arp_op if p.protocol.value == "ARP" else ",".join(sorted(p.tcp_flags)) or "-"
        src = f"{p.src_ip}:{p.src_port}" if p.src_port else p.src_ip
        dst = f"{p.dst_ip}:{p.dst_port}" if p.dst_port else p.dst_ip
        print(
            f"  [{v.action.value:<16}] [{v.stage:<17}] "
            f"{p.protocol.value:<4} {src:<21} -> {dst:<21} ({flags:<7}) | {v.reason}"
        )


def run_demo_all(export_path: str = "") -> None:
    gw = SecurityGateway()
    sim = NetworkSimulator(gw)

    _print_verdicts("1. Normal TCP 3-Way Handshake (LAN -> WAN + Stateful Return)", sim.simulate_normal_handshake())
    _print_verdicts("2. Unsolicited WAN -> LAN Intrusion (Stateful Firewall Default Deny)", sim.simulate_wan_intrusion())
    _print_verdicts("3. SYN Flood Attack from WAN (IDS/IPS Rate Detection)", sim.simulate_syn_flood()[-5:])
    _print_verdicts("4. Internal Port Scan from PC-02 (IDS/IPS + Auto-Quarantine)", sim.simulate_port_scan()[-5:])
    _print_verdicts("5. ARP Spoofing from PC-03 Impersonating Gateway (L2 IDS + Auto-Quarantine)", sim.simulate_arp_spoofing())

    # Release PC-03 briefly to also demonstrate Malware C2 auto-quarantine cleanly
    gw.release_quarantine("192.168.10.12")
    _print_verdicts("6. Malware C2 Beaconing from PC-03 (Auto-Quarantine & Post-Isolation Drop)", sim.simulate_malware_c2())

    print("\n=== Summary ===")
    print(f"Total Packets   : {gw.stats['total_packets']}")
    print(f"Allowed         : {gw.stats['allowed']}")
    print(f"Dropped         : {gw.stats['dropped']} (Quarantined drops: {gw.stats['quarantined_drops']})")
    print(f"Total Alerts    : {gw.stats['alerts_total']} -> {gw.stats['alerts_by_type']}")
    print(f"Quarantined LAN : {[q.ip for q in gw.quarantine.list_quarantined()]}")
    print(f"Blocked WAN IPs : {[b['ip'] for b in gw.quarantine.list_blocked_wan()]}")

    if export_path:
        fmt = "csv" if export_path.lower().endswith(".csv") else "json"
        content, _ = gw.export_report(fmt)
        Path(export_path).write_text(content, encoding="utf-8")
        print(f"Report exported to: {export_path}")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Smart Stateful Firewall & Real-Time Network IDS/IPS Gateway CLI"
    )
    parser.add_argument(
        "--demo-all",
        action="store_true",
        help="Run all normal traffic and attack/quarantine scenarios",
    )
    parser.add_argument(
        "--export",
        default="",
        help="Optional output path (.json or .csv) to save the incident report",
    )
    args = parser.parse_args()

    if args.demo_all:
        run_demo_all(export_path=args.export)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
