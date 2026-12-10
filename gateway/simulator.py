from __future__ import annotations

import asyncio
import random
from typing import Optional

from .engine import SecurityGateway
from .models import Action, Direction, Packet, PacketVerdict, Protocol


class NetworkSimulator:
    """Generates realistic normal LAN/WAN traffic and L2/L3/L4 attack scenarios."""

    def __init__(self, gateway: SecurityGateway) -> None:
        self.gateway = gateway
        self._bg_running = False
        self._bg_task: Optional[asyncio.Task] = None

    def _host(self, ip: str):
        return self.gateway.hosts[ip]

    def simulate_normal_handshake(
        self,
        src_ip: str = "192.168.10.10",
        dst_ip: str = "93.184.216.34",
        dst_port: int = 443,
    ) -> list[PacketVerdict]:
        """Simulate a full TCP 3-way handshake + HTTP/HTTPS data + reply through Stateful FW."""
        src = self._host(src_ip)
        dst = self._host(dst_ip)
        sport = random.randint(49152, 61000)
        verdicts: list[PacketVerdict] = []

        # 1. Client -> Server SYN
        v1 = self.gateway.process_packet(
            Packet(
                src_mac=src.mac,
                dst_mac=self.gateway.GATEWAY_LAN_MAC,
                src_ip=src.ip,
                dst_ip=dst.ip,
                protocol=Protocol.TCP,
                src_port=sport,
                dst_port=dst_port,
                tcp_flags={"SYN"},
                payload_summary=f"TCP SYN to {dst.hostname}:{dst_port}",
                direction=Direction.LAN_TO_WAN,
            )
        )
        verdicts.append(v1)
        if v1.action != Action.ALLOW:
            return verdicts

        # 2. Server -> Client SYN+ACK (allowed via Stateful Conntrack!)
        v2 = self.gateway.process_packet(
            Packet(
                src_mac=dst.mac,
                dst_mac=src.mac,
                src_ip=dst.ip,
                dst_ip=src.ip,
                protocol=Protocol.TCP,
                src_port=dst_port,
                dst_port=sport,
                tcp_flags={"SYN", "ACK"},
                payload_summary="TCP SYN-ACK (Stateful return)",
                direction=Direction.WAN_TO_LAN,
            )
        )
        verdicts.append(v2)

        # 3. Client -> Server ACK (ESTABLISHED)
        v3 = self.gateway.process_packet(
            Packet(
                src_mac=src.mac,
                dst_mac=self.gateway.GATEWAY_LAN_MAC,
                src_ip=src.ip,
                dst_ip=dst.ip,
                protocol=Protocol.TCP,
                src_port=sport,
                dst_port=dst_port,
                tcp_flags={"ACK"},
                payload_summary="TCP ACK / TLS ClientHello",
                direction=Direction.LAN_TO_WAN,
            )
        )
        verdicts.append(v3)
        return verdicts

    def simulate_dns_query(self, src_ip: str = "192.168.10.11") -> list[PacketVerdict]:
        src = self._host(src_ip)
        dns = self._host("8.8.8.8")
        sport = random.randint(49152, 61000)
        v1 = self.gateway.process_packet(
            Packet(
                src_mac=src.mac,
                dst_mac=self.gateway.GATEWAY_LAN_MAC,
                src_ip=src.ip,
                dst_ip=dns.ip,
                protocol=Protocol.UDP,
                src_port=sport,
                dst_port=53,
                payload_summary="DNS Query A example.com",
                direction=Direction.LAN_TO_WAN,
            )
        )
        verdicts = [v1]
        if v1.action == Action.ALLOW:
            verdicts.append(
                self.gateway.process_packet(
                    Packet(
                        src_mac=dns.mac,
                        dst_mac=src.mac,
                        src_ip=dns.ip,
                        dst_ip=src.ip,
                        protocol=Protocol.UDP,
                        src_port=53,
                        dst_port=sport,
                        payload_summary="DNS Response 93.184.216.34",
                        direction=Direction.WAN_TO_LAN,
                    )
                )
            )
        return verdicts

    def simulate_wan_intrusion(self) -> list[PacketVerdict]:
        """Unsolicited WAN -> LAN TCP SYN attempt blocked by Stateful Firewall."""
        attacker = self._host("198.51.100.99")
        target = self._host("192.168.10.20")
        verdict = self.gateway.process_packet(
            Packet(
                src_mac=attacker.mac,
                dst_mac=target.mac,
                src_ip=attacker.ip,
                dst_ip=target.ip,
                protocol=Protocol.TCP,
                src_port=random.randint(40000, 60000),
                dst_port=22,
                tcp_flags={"SYN"},
                payload_summary="Unsolicited SSH SYN from WAN",
                direction=Direction.WAN_TO_LAN,
            )
        )
        return [verdict]

    def simulate_syn_flood(
        self,
        src_ip: str = "198.51.100.99",
        dst_ip: str = "192.168.10.20",
        count: int = 25,
    ) -> list[PacketVerdict]:
        """Burst half-open TCP SYN packets to trigger SYN Flood IDS/IPS."""
        src = self._host(src_ip)
        dst = self._host(dst_ip)
        direction = (
            Direction.WAN_TO_LAN if src.zone == "WAN" else Direction.LAN_TO_LAN
        )
        verdicts: list[PacketVerdict] = []
        for i in range(count):
            verdicts.append(
                self.gateway.process_packet(
                    Packet(
                        src_mac=src.mac,
                        dst_mac=dst.mac,
                        src_ip=src.ip,
                        dst_ip=dst.ip,
                        protocol=Protocol.TCP,
                        src_port=30000 + i,
                        dst_port=80,
                        tcp_flags={"SYN"},
                        payload_summary=f"SYN Flood burst #{i + 1}",
                        direction=direction,
                    )
                )
            )
        return verdicts

    def simulate_port_scan(
        self,
        src_ip: str = "192.168.10.11",
        dst_ip: str = "192.168.10.20",
        ports: Optional[list[int]] = None,
    ) -> list[PacketVerdict]:
        """Probe multiple destination ports rapidly to trigger Port Scan IPS + Quarantine."""
        src = self._host(src_ip)
        dst = self._host(dst_ip)
        scan_ports = ports or [21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 3306, 3389, 8080]
        direction = (
            Direction.LAN_TO_LAN if src.zone == "LAN" and dst.zone == "LAN" else Direction.WAN_TO_LAN
        )
        verdicts: list[PacketVerdict] = []
        for idx, port in enumerate(scan_ports):
            verdicts.append(
                self.gateway.process_packet(
                    Packet(
                        src_mac=src.mac,
                        dst_mac=dst.mac,
                        src_ip=src.ip,
                        dst_ip=dst.ip,
                        protocol=Protocol.TCP,
                        src_port=52000 + idx,
                        dst_port=port,
                        tcp_flags={"SYN"},
                        payload_summary=f"TCP SYN Port Scan -> :{port}",
                        direction=direction,
                    )
                )
            )
        return verdicts

    def simulate_arp_spoofing(self, attacker_ip: str = "192.168.10.12") -> list[PacketVerdict]:
        """Compromised LAN host sends forged ARP Reply impersonating the Gateway."""
        attacker = self._host(attacker_ip)
        victim = self._host("192.168.10.10")
        verdicts: list[PacketVerdict] = []

        # Forged ARP Reply: claims Gateway IP 192.168.10.1 belongs to attacker's MAC!
        verdicts.append(
            self.gateway.process_packet(
                Packet(
                    src_mac=attacker.mac,
                    dst_mac=victim.mac,
                    src_ip=self.gateway.GATEWAY_LAN_IP,
                    dst_ip=victim.ip,
                    protocol=Protocol.ARP,
                    arp_op="REPLY",
                    payload_summary=(
                        f"Forged ARP Reply: {self.gateway.GATEWAY_LAN_IP} is at {attacker.mac}"
                    ),
                    direction=Direction.LAN_TO_LAN,
                )
            )
        )
        # Subsequent traffic from attacker proves immediate quarantine isolation
        verdicts.append(
            self.gateway.process_packet(
                Packet(
                    src_mac=attacker.mac,
                    dst_mac=self.gateway.GATEWAY_LAN_MAC,
                    src_ip=attacker.ip,
                    dst_ip="93.184.216.34",
                    protocol=Protocol.TCP,
                    src_port=54321,
                    dst_port=80,
                    tcp_flags={"SYN"},
                    payload_summary="Post-ARP-spoof outbound attempt (should be quarantined)",
                    direction=Direction.LAN_TO_WAN,
                )
            )
        )
        return verdicts

    def simulate_malware_c2(self, infected_ip: str = "192.168.10.12") -> list[PacketVerdict]:
        """Infected LAN host beacons to known Malware C2 -> Auto-Quarantine isolates host."""
        infected = self._host(infected_ip)
        c2 = self._host("198.51.100.66")
        verdicts: list[PacketVerdict] = []

        # 1. C2 Beacon packet -> Detected by MalwareC2Detector -> Auto-Quarantine
        verdicts.append(
            self.gateway.process_packet(
                Packet(
                    src_mac=infected.mac,
                    dst_mac=self.gateway.GATEWAY_LAN_MAC,
                    src_ip=infected.ip,
                    dst_ip=c2.ip,
                    protocol=Protocol.TCP,
                    src_port=random.randint(49152, 60000),
                    dst_port=4444,
                    tcp_flags={"SYN"},
                    payload_summary="Malware Reverse Shell / C2 Beacon",
                    direction=Direction.LAN_TO_WAN,
                )
            )
        )

        # 2. Follow-up normal web attempt from same host -> Dropped by Quarantine!
        verdicts.append(
            self.gateway.process_packet(
                Packet(
                    src_mac=infected.mac,
                    dst_mac=self.gateway.GATEWAY_LAN_MAC,
                    src_ip=infected.ip,
                    dst_ip="93.184.216.34",
                    protocol=Protocol.TCP,
                    src_port=55100,
                    dst_port=443,
                    tcp_flags={"SYN"},
                    payload_summary="Follow-up traffic after quarantine (blocked)",
                    direction=Direction.LAN_TO_WAN,
                )
            )
        )
        return verdicts

    @property
    def bg_running(self) -> bool:
        return self._bg_running

    async def _bg_loop(self) -> None:
        lan_clients = ["192.168.10.10", "192.168.10.11", "192.168.10.12"]
        while self._bg_running:
            src_ip = random.choice(lan_clients)
            if random.random() < 0.65:
                self.simulate_normal_handshake(
                    src_ip=src_ip, dst_ip="93.184.216.34", dst_port=random.choice([80, 443])
                )
            else:
                self.simulate_dns_query(src_ip=src_ip)
            await asyncio.sleep(2.2)

    def start_background_traffic(self) -> bool:
        if self._bg_running:
            return True
        self._bg_running = True
        self._bg_task = asyncio.create_task(self._bg_loop())
        return True

    def stop_background_traffic(self) -> bool:
        self._bg_running = False
        if self._bg_task and not self._bg_task.done():
            self._bg_task.cancel()
        self._bg_task = None
        return False
