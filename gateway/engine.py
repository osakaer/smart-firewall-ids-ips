from __future__ import annotations

from collections import deque
import csv
import io
import json
from typing import Callable, Optional

from .conntrack import ConntrackTable
from .firewall import StatefulFirewall
from .ids_ips import IdsIpsEngine
from .models import (
    Action,
    Alert,
    AttackType,
    Packet,
    PacketVerdict,
    Protocol,
    VirtualHost,
)
from .quarantine import QuarantineManager


class SecurityGateway:
    """Central L2/L3/L4 Security Gateway combining Quarantine, IDS/IPS, and Stateful Firewall."""

    GATEWAY_LAN_IP = "192.168.10.1"
    GATEWAY_LAN_MAC = "aa:bb:cc:00:00:01"
    GATEWAY_WAN_IP = "203.0.113.1"

    def __init__(
        self,
        hosts: Optional[list[VirtualHost]] = None,
        syn_threshold: int = 20,
        port_scan_threshold: int = 10,
        max_packet_log: int = 400,
    ) -> None:
        self.hosts: dict[str, VirtualHost] = {}
        self.hosts_by_mac: dict[str, VirtualHost] = {}

        default_hosts = hosts if hosts is not None else self._default_hosts()
        trusted_arp: dict[str, str] = {
            self.GATEWAY_LAN_IP: self.GATEWAY_LAN_MAC,
        }
        for host in default_hosts:
            self.register_host(host)
            if host.zone in ("LAN", "GATEWAY"):
                trusted_arp[host.ip] = host.mac.lower()

        self.conntrack = ConntrackTable(gateway_wan_ip=self.GATEWAY_WAN_IP)
        self.firewall = StatefulFirewall(self.conntrack)
        self.ids_ips = IdsIpsEngine(
            lan_prefix="192.168.10.",
            trusted_arp=trusted_arp,
            syn_threshold=syn_threshold,
            port_scan_threshold=port_scan_threshold,
        )
        self.quarantine = QuarantineManager()

        self.packet_log: deque[PacketVerdict] = deque(maxlen=max_packet_log)
        self.alerts: deque[Alert] = deque(maxlen=300)
        self.stats = {
            "total_packets": 0,
            "allowed": 0,
            "dropped": 0,
            "quarantined_drops": 0,
            "alerts_total": 0,
            "alerts_by_type": {t.value: 0 for t in AttackType},
        }
        self._listeners: list[Callable[[dict], None]] = []

    @staticmethod
    def _default_hosts() -> list[VirtualHost]:
        return [
            VirtualHost("PC-01", "192.168.10.10", "00:11:22:33:44:10", "LAN", "workstation"),
            VirtualHost("PC-02", "192.168.10.11", "00:11:22:33:44:11", "LAN", "workstation"),
            VirtualHost("PC-03", "192.168.10.12", "00:11:22:33:44:12", "LAN", "workstation"),
            VirtualHost("Internal-Web", "192.168.10.20", "00:11:22:33:44:20", "LAN", "server"),
            VirtualHost("Security-Gateway", "192.168.10.1", "aa:bb:cc:00:00:01", "GATEWAY", "gateway"),
            VirtualHost("DNS-Google", "8.8.8.8", "ff:00:00:00:00:53", "WAN", "dns"),
            VirtualHost("Public-Web", "93.184.216.34", "ff:00:00:00:00:80", "WAN", "web"),
            VirtualHost("Malware-C2", "198.51.100.66", "ff:00:00:00:06:66", "WAN", "malicious"),
            VirtualHost("External-Attacker", "198.51.100.99", "ff:00:00:00:09:99", "WAN", "attacker"),
        ]

    def register_host(self, host: VirtualHost) -> None:
        self.hosts[host.ip] = host
        self.hosts_by_mac[host.mac.lower()] = host

    def add_listener(self, callback: Callable[[dict], None]) -> None:
        self._listeners.append(callback)

    def remove_listener(self, callback: Callable[[dict], None]) -> None:
        if callback in self._listeners:
            self._listeners.remove(callback)

    def _emit(self, event_type: str, payload: dict) -> None:
        event = {"type": event_type, "data": payload}
        for cb in list(self._listeners):
            try:
                cb(event)
            except Exception:
                pass

    def _resolve_offending_lan_host(self, pkt: Packet) -> Optional[VirtualHost]:
        """Resolve real LAN host by MAC first so ARP/IP spoofing cannot frame the gateway."""
        by_mac = self.hosts_by_mac.get(pkt.src_mac.lower())
        if by_mac and by_mac.zone == "LAN":
            return by_mac
        by_ip = self.hosts.get(pkt.src_ip)
        if by_ip and by_ip.zone == "LAN":
            return by_ip
        return None

    def _record_alerts(self, new_alerts: list[Alert]) -> None:
        for alert in new_alerts:
            self.alerts.appendleft(alert)
            self.stats["alerts_total"] += 1
            self.stats["alerts_by_type"][alert.attack_type.value] += 1
            self._emit("alert", alert.to_dict())

    def _sync_host_statuses(self) -> None:
        for host in self.hosts.values():
            if host.zone == "LAN":
                host.status = (
                    "QUARANTINED"
                    if self.quarantine.is_quarantined(host.ip, host.mac)
                    else "NORMAL"
                )
            elif host.zone == "WAN":
                blocked_ips = {b["ip"] for b in self.quarantine.list_blocked_wan()}
                host.status = "BLOCKED" if host.ip in blocked_ips else "NORMAL"

    def process_packet(self, pkt: Packet) -> PacketVerdict:
        """Run a packet through Quarantine -> IDS/IPS -> Stateful Firewall."""
        self.stats["total_packets"] += 1

        # Stage 1: Quarantine / IPS Blocklist
        is_blocked, block_reason = self.quarantine.check_packet(pkt)
        if is_blocked:
            self.stats["dropped"] += 1
            self.stats["quarantined_drops"] += 1
            verdict = PacketVerdict(
                packet=pkt,
                action=Action.QUARANTINED_DROP,
                stage="QUARANTINE",
                reason=block_reason,
                connection_state="BLOCKED",
            )
            self.packet_log.appendleft(verdict)
            self._emit("packet", verdict.to_dict())
            return verdict

        # Stage 2: L2/L3/L4 IDS/IPS Inspection
        ids_result = self.ids_ips.inspect(pkt)
        if ids_result.alerts:
            self._record_alerts(ids_result.alerts)

        if ids_result.drop:
            alert_id = ids_result.alerts[0].id if ids_result.alerts else None
            if ids_result.quarantine_source:
                offender = self._resolve_offending_lan_host(pkt)
                if offender is not None:
                    self.quarantine.quarantine_host(
                        ip=offender.ip,
                        mac=offender.mac,
                        hostname=offender.hostname,
                        reason=ids_result.reason,
                        alert_id=alert_id,
                    )
                    self.conntrack.remove_by_ip(offender.ip)
                elif pkt.src_ip != self.GATEWAY_LAN_IP:
                    self.quarantine.quarantine_host(
                        ip=pkt.src_ip,
                        mac=pkt.src_mac,
                        hostname=f"Unknown-{pkt.src_ip}",
                        reason=ids_result.reason,
                        alert_id=alert_id,
                    )
                    self.conntrack.remove_by_ip(pkt.src_ip)
                self._sync_host_statuses()
                self._emit("quarantine_update", self.get_quarantine_payload())
            elif ids_result.block_wan_source:
                self.quarantine.block_wan_ip(pkt.src_ip, ids_result.reason)
                self.conntrack.remove_by_ip(pkt.src_ip)
                self._sync_host_statuses()
                self._emit("quarantine_update", self.get_quarantine_payload())

            self.stats["dropped"] += 1
            verdict = PacketVerdict(
                packet=pkt,
                action=Action.DROP,
                stage="IDS_IPS",
                reason=ids_result.reason,
                connection_state="DROPPED",
                alerts=ids_result.alerts,
            )
            self.packet_log.appendleft(verdict)
            self._emit("packet", verdict.to_dict())
            return verdict

        # Valid L2 ARP frames pass after ARP spoof verification
        if pkt.protocol == Protocol.ARP:
            self.stats["allowed"] += 1
            verdict = PacketVerdict(
                packet=pkt,
                action=Action.ALLOW,
                stage="ARP_INSPECTION",
                reason=f"Valid ARP {pkt.arp_op} verified against trusted table",
                connection_state="L2_OK",
            )
            self.packet_log.appendleft(verdict)
            self._emit("packet", verdict.to_dict())
            return verdict

        # Stage 3: Stateful Firewall + Conntrack
        fw_action, fw_reason, conn_state = self.firewall.evaluate(pkt)
        if fw_action == Action.ALLOW:
            self.stats["allowed"] += 1
        else:
            self.stats["dropped"] += 1

        verdict = PacketVerdict(
            packet=pkt,
            action=fw_action,
            stage="STATEFUL_FIREWALL",
            reason=fw_reason,
            connection_state=conn_state,
        )
        self.packet_log.appendleft(verdict)
        self._emit("packet", verdict.to_dict())
        return verdict

    def manual_quarantine(self, ip: str, reason: str = "Manual admin isolation") -> Optional[dict]:
        host = self.hosts.get(ip)
        if not host or host.zone != "LAN":
            return None
        entry = self.quarantine.quarantine_host(
            ip=host.ip, mac=host.mac, hostname=host.hostname, reason=reason
        )
        self.conntrack.remove_by_ip(host.ip)
        self._sync_host_statuses()
        self._emit("quarantine_update", self.get_quarantine_payload())
        return entry.to_dict()

    def release_quarantine(self, ip: str) -> bool:
        released = self.quarantine.release_host(ip) is not None
        unblocked = self.quarantine.unblock_wan_ip(ip)
        if released or unblocked:
            self._sync_host_statuses()
            self._emit("quarantine_update", self.get_quarantine_payload())
            return True
        return False

    def get_quarantine_payload(self) -> dict:
        return {
            "quarantined_hosts": [q.to_dict() for q in self.quarantine.list_quarantined()],
            "blocked_wan_ips": self.quarantine.list_blocked_wan(),
            "hosts": [h.to_dict() for h in self.hosts.values()],
        }

    def get_snapshot(self) -> dict:
        self._sync_host_statuses()
        return {
            "stats": self.stats,
            "hosts": [h.to_dict() for h in self.hosts.values()],
            "rules": [r.to_dict() for r in self.firewall.list_rules()],
            "connections": [c.to_dict() for c in self.conntrack.list_entries()],
            "alerts": [a.to_dict() for a in list(self.alerts)[:100]],
            "quarantined_hosts": [q.to_dict() for q in self.quarantine.list_quarantined()],
            "blocked_wan_ips": self.quarantine.list_blocked_wan(),
            "recent_packets": [v.to_dict() for v in list(self.packet_log)[:80]],
        }

    def export_report(self, fmt: str = "json") -> tuple[str, str]:
        """Export incident report as JSON or CSV. Returns (content, mime_type)."""
        if fmt.lower() == "csv":
            buf = io.StringIO()
            writer = csv.writer(buf)
            writer.writerow(
                [
                    "alert_id",
                    "timestamp",
                    "attack_type",
                    "severity",
                    "src_ip",
                    "src_mac",
                    "dst_ip",
                    "action_taken",
                    "description",
                ]
            )
            for a in self.alerts:
                writer.writerow(
                    [
                        a.id,
                        f"{a.timestamp:.3f}",
                        a.attack_type.value,
                        a.severity.value,
                        a.src_ip,
                        a.src_mac,
                        a.dst_ip,
                        a.action_taken,
                        a.description,
                    ]
                )
            return buf.getvalue(), "text/csv"

        payload = {
            "stats": self.stats,
            "quarantined_hosts": [q.to_dict() for q in self.quarantine.list_quarantined()],
            "blocked_wan_ips": self.quarantine.list_blocked_wan(),
            "alerts": [a.to_dict() for a in self.alerts],
            "recent_packets": [v.to_dict() for v in list(self.packet_log)[:150]],
        }
        return json.dumps(payload, indent=2), "application/json"
