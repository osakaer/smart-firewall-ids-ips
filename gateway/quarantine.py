from __future__ import annotations

import time
from typing import Optional

from .models import Packet, QuarantineEntry


class QuarantineManager:
    """Enforces host isolation by both IP and MAC, plus external WAN IP blocking."""

    def __init__(self) -> None:
        self._by_ip: dict[str, QuarantineEntry] = {}
        self._by_mac: dict[str, QuarantineEntry] = {}
        self._blocked_wan_ips: dict[str, dict] = {}

    def quarantine_host(
        self,
        ip: str,
        mac: str,
        hostname: str,
        reason: str,
        alert_id: Optional[str] = None,
    ) -> QuarantineEntry:
        mac_norm = mac.lower()
        existing = self._by_ip.get(ip) or self._by_mac.get(mac_norm)
        if existing and existing.active:
            if alert_id and alert_id not in existing.alert_ids:
                existing.alert_ids.append(alert_id)
            return existing

        entry = QuarantineEntry(
            ip=ip,
            mac=mac_norm,
            hostname=hostname,
            reason=reason,
            quarantined_at=time.time(),
            alert_ids=[alert_id] if alert_id else [],
            active=True,
        )
        self._by_ip[ip] = entry
        if mac_norm:
            self._by_mac[mac_norm] = entry
        return entry

    def release_host(self, ip_or_mac: str) -> Optional[QuarantineEntry]:
        key = ip_or_mac.lower()
        entry = self._by_ip.pop(ip_or_mac, None) or self._by_mac.pop(key, None)
        if entry is None:
            return None
        self._by_ip.pop(entry.ip, None)
        self._by_mac.pop(entry.mac.lower(), None)
        entry.active = False
        return entry

    def block_wan_ip(self, ip: str, reason: str) -> dict:
        record = self._blocked_wan_ips.get(ip)
        if not record:
            record = {
                "ip": ip,
                "reason": reason,
                "blocked_at": time.time(),
            }
            self._blocked_wan_ips[ip] = record
        return record

    def unblock_wan_ip(self, ip: str) -> bool:
        return self._blocked_wan_ips.pop(ip, None) is not None

    def check_packet(self, pkt: Packet) -> tuple[bool, str]:
        """Return (is_blocked, reason) if either endpoint is quarantined or blocked."""
        src_mac = pkt.src_mac.lower()
        dst_mac = pkt.dst_mac.lower()

        q_src = self._by_ip.get(pkt.src_ip) or self._by_mac.get(src_mac)
        if q_src and q_src.active:
            return (
                True,
                f"Source host {q_src.hostname} ({q_src.ip} / {q_src.mac}) is QUARANTINED: {q_src.reason}",
            )

        q_dst = self._by_ip.get(pkt.dst_ip) or self._by_mac.get(dst_mac)
        if q_dst and q_dst.active:
            return (
                True,
                f"Destination host {q_dst.hostname} ({q_dst.ip}) is QUARANTINED",
            )

        if pkt.src_ip in self._blocked_wan_ips:
            return (
                True,
                f"External WAN IP {pkt.src_ip} is BLOCKED by IPS ({self._blocked_wan_ips[pkt.src_ip]['reason']})",
            )

        return False, ""

    def is_quarantined(self, ip: str = "", mac: str = "") -> bool:
        if ip and ip in self._by_ip and self._by_ip[ip].active:
            return True
        if mac and mac.lower() in self._by_mac and self._by_mac[mac.lower()].active:
            return True
        return False

    def list_quarantined(self) -> list[QuarantineEntry]:
        return sorted(
            self._by_ip.values(), key=lambda e: e.quarantined_at, reverse=True
        )

    def list_blocked_wan(self) -> list[dict]:
        return list(self._blocked_wan_ips.values())
