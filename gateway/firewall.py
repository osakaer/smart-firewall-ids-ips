from __future__ import annotations

import ipaddress
import uuid
from typing import Optional

from .conntrack import ConntrackTable
from .models import Action, ConnectionState, Direction, FirewallRule, Packet, Protocol


def _ip_matches(pattern: str, ip_str: str) -> bool:
    if pattern == "*" or pattern == ip_str:
        return True
    try:
        if "/" in pattern:
            return ipaddress.ip_address(ip_str) in ipaddress.ip_network(
                pattern, strict=False
            )
    except ValueError:
        return False
    return False


def _port_matches(pattern: str, port: int) -> bool:
    if pattern == "*":
        return True
    for part in pattern.split(","):
        part = part.strip()
        if "-" in part:
            lo, hi = part.split("-", 1)
            if lo.isdigit() and hi.isdigit() and int(lo) <= port <= int(hi):
                return True
        elif part.isdigit() and int(part) == port:
            return True
    return False


class StatefulFirewall:
    """Stateful packet filter combining Conntrack fast-path and ordered ACL rules."""

    def __init__(self, conntrack: ConntrackTable) -> None:
        self.conntrack = conntrack
        self._rules: list[FirewallRule] = self._default_rules()

    @staticmethod
    def _default_rules() -> list[FirewallRule]:
        return [
            FirewallRule(
                id="RULE-01",
                priority=10,
                name="Allow LAN to WAN Web (HTTP/HTTPS)",
                action=Action.ALLOW,
                direction=Direction.LAN_TO_WAN.value,
                protocol=Protocol.TCP.value,
                src_ip="192.168.10.0/24",
                dst_ip="*",
                dst_port="80,443",
            ),
            FirewallRule(
                id="RULE-02",
                priority=20,
                name="Allow LAN to WAN DNS",
                action=Action.ALLOW,
                direction=Direction.LAN_TO_WAN.value,
                protocol=Protocol.UDP.value,
                src_ip="192.168.10.0/24",
                dst_ip="*",
                dst_port="53",
            ),
            FirewallRule(
                id="RULE-03",
                priority=30,
                name="Allow LAN to Internal Web Server",
                action=Action.ALLOW,
                direction=Direction.LAN_TO_LAN.value,
                protocol=Protocol.TCP.value,
                src_ip="192.168.10.0/24",
                dst_ip="192.168.10.20",
                dst_port="80,443,22",
            ),
            FirewallRule(
                id="RULE-04",
                priority=40,
                name="Allow LAN ICMP Ping Outbound",
                action=Action.ALLOW,
                direction=Direction.LAN_TO_WAN.value,
                protocol=Protocol.ICMP.value,
                src_ip="192.168.10.0/24",
                dst_ip="*",
                dst_port="*",
            ),
            FirewallRule(
                id="RULE-99",
                priority=999,
                name="Default Deny Unsolicited WAN to LAN",
                action=Action.DROP,
                direction=Direction.WAN_TO_LAN.value,
                protocol="*",
                src_ip="*",
                dst_ip="192.168.10.0/24",
                dst_port="*",
            ),
        ]

    def evaluate(self, pkt: Packet) -> tuple[Action, str, str]:
        """Return (action, reason, connection_state)."""
        self.conntrack.cleanup_expired(pkt.timestamp)

        # 1. Stateful fast-path: match established/in-progress sessions
        if pkt.protocol in (Protocol.TCP, Protocol.UDP):
            entry, is_reply = self.conntrack.lookup(pkt)
            if entry is not None and entry.state != ConnectionState.CLOSED:
                updated = self.conntrack.update_state(entry, pkt, is_reply)
                flow = "reply" if is_reply else "forward"
                return (
                    Action.ALLOW,
                    f"Stateful match ({flow} packet, state={updated.state.value})",
                    updated.state.value,
                )

            # Reject stray non-SYN TCP packets (e.g., unsolicited ACK/FIN scan)
            if pkt.protocol == Protocol.TCP and "SYN" not in pkt.tcp_flags:
                return (
                    Action.DROP,
                    "Invalid TCP state: non-SYN packet without active session",
                    "INVALID",
                )

        # 2. Evaluate ordered ACL rules for NEW connections
        for rule in sorted(self._rules, key=lambda r: r.priority):
            if not rule.enabled:
                continue
            if self._rule_matches(rule, pkt):
                if rule.action == Action.ALLOW:
                    state_label = "NEW"
                    if pkt.protocol in (Protocol.TCP, Protocol.UDP):
                        created = self.conntrack.create_entry(pkt)
                        state_label = created.state.value
                    return (
                        Action.ALLOW,
                        f"Matched rule {rule.id}: {rule.name}",
                        state_label,
                    )
                return (
                    Action.DROP,
                    f"Blocked by rule {rule.id}: {rule.name}",
                    "DENIED",
                )

        return (Action.DROP, "Default implicit deny (no matching rule)", "DENIED")

    @staticmethod
    def _rule_matches(rule: FirewallRule, pkt: Packet) -> bool:
        if rule.direction != "*" and rule.direction != pkt.direction.value:
            return False
        if rule.protocol != "*" and rule.protocol != pkt.protocol.value:
            return False
        if not _ip_matches(rule.src_ip, pkt.src_ip):
            return False
        if not _ip_matches(rule.dst_ip, pkt.dst_ip):
            return False
        if not _port_matches(rule.dst_port, pkt.dst_port):
            return False
        return True

    def list_rules(self) -> list[FirewallRule]:
        return sorted(self._rules, key=lambda r: r.priority)

    def add_rule(
        self,
        name: str,
        action: Action,
        priority: int = 50,
        direction: str = "*",
        protocol: str = "*",
        src_ip: str = "*",
        dst_ip: str = "*",
        dst_port: str = "*",
    ) -> FirewallRule:
        rule = FirewallRule(
            id=f"RULE-{uuid.uuid4().hex[:4].upper()}",
            priority=priority,
            name=name,
            action=action,
            direction=direction,
            protocol=protocol,
            src_ip=src_ip,
            dst_ip=dst_ip,
            dst_port=dst_port,
            enabled=True,
        )
        self._rules.append(rule)
        return rule

    def delete_rule(self, rule_id: str) -> bool:
        before = len(self._rules)
        self._rules = [r for r in self._rules if r.id != rule_id]
        return len(self._rules) < before

    def toggle_rule(self, rule_id: str) -> Optional[FirewallRule]:
        for rule in self._rules:
            if rule.id == rule_id:
                rule.enabled = not rule.enabled
                return rule
        return None
