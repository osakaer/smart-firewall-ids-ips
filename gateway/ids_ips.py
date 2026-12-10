from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Optional

from .models import Alert, AttackType, Packet, Protocol, Severity


@dataclass
class InspectionResult:
    drop: bool = False
    quarantine_source: bool = False
    block_wan_source: bool = False
    alerts: list[Alert] = field(default_factory=list)
    reason: str = ""


class SynFloodDetector:
    """Detects TCP SYN flood attacks using per-source and per-target sliding windows."""

    def __init__(self, window_sec: float = 5.0, src_threshold: int = 20) -> None:
        self.window_sec = window_sec
        self.src_threshold = src_threshold
        self._syn_by_src: dict[str, deque[float]] = defaultdict(deque)
        self._ack_by_src: dict[str, deque[float]] = defaultdict(deque)
        self._last_alert_at: dict[str, float] = {}

    def _prune(self, q: deque[float], now: float) -> None:
        cutoff = now - self.window_sec
        while q and q[0] < cutoff:
            q.popleft()

    def inspect(self, pkt: Packet) -> Optional[Alert]:
        if pkt.protocol != Protocol.TCP:
            return None

        now = pkt.timestamp
        if "ACK" in pkt.tcp_flags and "SYN" not in pkt.tcp_flags:
            ack_q = self._ack_by_src[pkt.src_ip]
            ack_q.append(now)
            self._prune(ack_q, now)
            return None

        if "SYN" not in pkt.tcp_flags or "ACK" in pkt.tcp_flags:
            return None

        syn_q = self._syn_by_src[pkt.src_ip]
        syn_q.append(now)
        self._prune(syn_q, now)

        ack_q = self._ack_by_src[pkt.src_ip]
        self._prune(ack_q, now)

        half_open = len(syn_q) - len(ack_q)
        if len(syn_q) >= self.src_threshold and half_open >= self.src_threshold // 2:
            # Cooldown prevents alert storms while IPS continues dropping packets
            last_alert = self._last_alert_at.get(pkt.src_ip, 0.0)
            if now - last_alert >= 2.0:
                self._last_alert_at[pkt.src_ip] = now
                return Alert(
                    attack_type=AttackType.SYN_FLOOD,
                    severity=Severity.CRITICAL,
                    src_ip=pkt.src_ip,
                    src_mac=pkt.src_mac,
                    dst_ip=pkt.dst_ip,
                    description=(
                        f"SYN Flood detected from {pkt.src_ip} -> {pkt.dst_ip}:{pkt.dst_port} "
                        f"({len(syn_q)} SYNs / {len(ack_q)} ACKs in {self.window_sec:.0f}s)"
                    ),
                    action_taken="DROP & ISOLATE/BLOCK SOURCE",
                    timestamp=now,
                )
            # Still actively flooding even during alert cooldown
            return Alert(
                attack_type=AttackType.SYN_FLOOD,
                severity=Severity.CRITICAL,
                src_ip=pkt.src_ip,
                src_mac=pkt.src_mac,
                dst_ip=pkt.dst_ip,
                description="",  # Suppressed duplicate alert; caller checks description
                action_taken="DROP",
                timestamp=now,
            )
        return None


class PortScanDetector:
    """Detects horizontal/vertical port scanning via distinct destination ports in a sliding window."""

    def __init__(self, window_sec: float = 5.0, port_threshold: int = 10) -> None:
        self.window_sec = window_sec
        self.port_threshold = port_threshold
        self._probes_by_src: dict[str, deque[tuple[float, str, int]]] = defaultdict(deque)
        self._last_alert_at: dict[str, float] = {}

    def inspect(self, pkt: Packet) -> Optional[Alert]:
        if pkt.protocol not in (Protocol.TCP, Protocol.UDP):
            return None
        if pkt.protocol == Protocol.TCP and "SYN" not in pkt.tcp_flags:
            return None

        now = pkt.timestamp
        q = self._probes_by_src[pkt.src_ip]
        q.append((now, pkt.dst_ip, pkt.dst_port))
        cutoff = now - self.window_sec
        while q and q[0][0] < cutoff:
            q.popleft()

        distinct_targets = {(dst_ip, dst_port) for _, dst_ip, dst_port in q}
        if len(distinct_targets) >= self.port_threshold:
            last_alert = self._last_alert_at.get(pkt.src_ip, 0.0)
            if now - last_alert >= 2.0:
                self._last_alert_at[pkt.src_ip] = now
                return Alert(
                    attack_type=AttackType.PORT_SCAN,
                    severity=Severity.HIGH,
                    src_ip=pkt.src_ip,
                    src_mac=pkt.src_mac,
                    dst_ip=pkt.dst_ip,
                    description=(
                        f"Port Scan detected from {pkt.src_ip} probing "
                        f"{len(distinct_targets)} distinct ports within {self.window_sec:.0f}s"
                    ),
                    action_taken="DROP & ISOLATE/BLOCK SOURCE",
                    timestamp=now,
                )
            return Alert(
                attack_type=AttackType.PORT_SCAN,
                severity=Severity.HIGH,
                src_ip=pkt.src_ip,
                src_mac=pkt.src_mac,
                dst_ip=pkt.dst_ip,
                description="",
                action_taken="DROP",
                timestamp=now,
            )
        return None


class ArpSpoofDetector:
    """Detects L2 ARP cache poisoning / gateway MAC impersonation."""

    def __init__(self, trusted_bindings: Optional[dict[str, str]] = None) -> None:
        # Maps IP -> trusted MAC
        self.trusted_arp: dict[str, str] = dict(trusted_bindings or {})

    def register_binding(self, ip: str, mac: str) -> None:
        self.trusted_arp[ip] = mac.lower()

    def inspect(self, pkt: Packet) -> Optional[Alert]:
        if pkt.protocol != Protocol.ARP:
            return None

        claimed_ip = pkt.src_ip
        actual_mac = pkt.src_mac.lower()

        if pkt.arp_op.upper() == "REPLY":
            expected_mac = self.trusted_arp.get(claimed_ip)
            if expected_mac is not None and expected_mac != actual_mac:
                return Alert(
                    attack_type=AttackType.ARP_SPOOFING,
                    severity=Severity.CRITICAL,
                    src_ip=claimed_ip,
                    src_mac=actual_mac,
                    dst_ip=pkt.dst_ip,
                    description=(
                        f"ARP Spoofing detected! MAC {actual_mac} claimed IP {claimed_ip} "
                        f"(trusted MAC is {expected_mac})"
                    ),
                    action_taken="DROP ARP & QUARANTINE MAC",
                    timestamp=pkt.timestamp,
                )
            # Dynamic learning for unknown LAN IPs only if no conflict exists
            if expected_mac is None:
                self.trusted_arp[claimed_ip] = actual_mac

        return None


class MalwareC2Detector:
    """Detects LAN hosts communicating with known malicious C2 IPs or suspicious C2 ports."""

    DEFAULT_MALICIOUS_IPS = {"198.51.100.66", "203.0.113.250"}
    DEFAULT_C2_PORTS = {4444, 1337, 31337, 6667}

    def __init__(
        self,
        malicious_ips: Optional[set[str]] = None,
        c2_ports: Optional[set[int]] = None,
    ) -> None:
        self.malicious_ips = set(malicious_ips or self.DEFAULT_MALICIOUS_IPS)
        self.c2_ports = set(c2_ports or self.DEFAULT_C2_PORTS)

    def inspect(self, pkt: Packet) -> Optional[Alert]:
        if pkt.protocol not in (Protocol.TCP, Protocol.UDP):
            return None

        hit_ip = pkt.dst_ip in self.malicious_ips
        hit_port = pkt.dst_port in self.c2_ports
        if hit_ip or hit_port:
            reason_bits = []
            if hit_ip:
                reason_bits.append(f"blacklisted C2 IP {pkt.dst_ip}")
            if hit_port:
                reason_bits.append(f"suspicious C2 port {pkt.dst_port}")
            return Alert(
                attack_type=AttackType.MALWARE_C2,
                severity=Severity.CRITICAL,
                src_ip=pkt.src_ip,
                src_mac=pkt.src_mac,
                dst_ip=pkt.dst_ip,
                description=(
                    f"Malware C2 communication from {pkt.src_ip} ({pkt.src_mac}) to "
                    f"{pkt.dst_ip}:{pkt.dst_port} ({', '.join(reason_bits)})"
                ),
                action_taken="DROP & AUTO-QUARANTINE HOST",
                timestamp=pkt.timestamp,
            )
        return None


class IdsIpsEngine:
    """Coordinates all L2/L3/L4 intrusion detection and prevention engines."""

    def __init__(
        self,
        lan_prefix: str = "192.168.10.",
        trusted_arp: Optional[dict[str, str]] = None,
        syn_threshold: int = 20,
        port_scan_threshold: int = 10,
    ) -> None:
        self.lan_prefix = lan_prefix
        self.arp_detector = ArpSpoofDetector(trusted_arp)
        self.syn_detector = SynFloodDetector(src_threshold=syn_threshold)
        self.port_scan_detector = PortScanDetector(port_threshold=port_scan_threshold)
        self.malware_detector = MalwareC2Detector()

    def _is_lan_ip(self, ip: str) -> bool:
        return ip.startswith(self.lan_prefix)

    def inspect(self, pkt: Packet) -> InspectionResult:
        result = InspectionResult()

        # L2 ARP inspection
        if pkt.protocol == Protocol.ARP:
            arp_alert = self.arp_detector.inspect(pkt)
            if arp_alert:
                result.drop = True
                result.quarantine_source = True
                result.alerts.append(arp_alert)
                result.reason = arp_alert.description
            return result

        # Malware C2 check (outbound from LAN)
        if self._is_lan_ip(pkt.src_ip):
            c2_alert = self.malware_detector.inspect(pkt)
            if c2_alert:
                result.drop = True
                result.quarantine_source = True
                result.alerts.append(c2_alert)
                result.reason = c2_alert.description
                return result

        # SYN Flood check
        syn_alert = self.syn_detector.inspect(pkt)
        if syn_alert:
            result.drop = True
            if self._is_lan_ip(pkt.src_ip):
                result.quarantine_source = True
            else:
                result.block_wan_source = True
            if syn_alert.description:
                result.alerts.append(syn_alert)
            result.reason = syn_alert.description or f"Active SYN Flood drop from {pkt.src_ip}"
            return result

        # Port Scan check
        scan_alert = self.port_scan_detector.inspect(pkt)
        if scan_alert:
            result.drop = True
            if self._is_lan_ip(pkt.src_ip):
                result.quarantine_source = True
            else:
                result.block_wan_source = True
            if scan_alert.description:
                result.alerts.append(scan_alert)
            result.reason = scan_alert.description or f"Active Port Scan drop from {pkt.src_ip}"
            return result

        return result
