from __future__ import annotations

from dataclasses import dataclass, field, asdict
from enum import Enum
import time
import uuid


class Protocol(str, Enum):
    TCP = "TCP"
    UDP = "UDP"
    ICMP = "ICMP"
    ARP = "ARP"


class Direction(str, Enum):
    LAN_TO_WAN = "LAN_TO_WAN"
    WAN_TO_LAN = "WAN_TO_LAN"
    LAN_TO_LAN = "LAN_TO_LAN"


class Action(str, Enum):
    ALLOW = "ALLOW"
    DROP = "DROP"
    QUARANTINED_DROP = "QUARANTINED_DROP"


class ConnectionState(str, Enum):
    NEW = "NEW"
    SYN_SENT = "SYN_SENT"
    SYN_RECEIVED = "SYN_RECEIVED"
    ESTABLISHED = "ESTABLISHED"
    FIN_WAIT = "FIN_WAIT"
    CLOSED = "CLOSED"
    UDP_UNREPLIED = "UDP_UNREPLIED"
    UDP_ASSURED = "UDP_ASSURED"


class Severity(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class AttackType(str, Enum):
    SYN_FLOOD = "SYN_FLOOD"
    PORT_SCAN = "PORT_SCAN"
    ARP_SPOOFING = "ARP_SPOOFING"
    MALWARE_C2 = "MALWARE_C2"


@dataclass
class Packet:
    src_mac: str
    dst_mac: str
    src_ip: str
    dst_ip: str
    protocol: Protocol
    src_port: int = 0
    dst_port: int = 0
    tcp_flags: set[str] = field(default_factory=set)
    arp_op: str = ""  # "REQUEST" or "REPLY"
    payload_summary: str = ""
    direction: Direction = Direction.LAN_TO_WAN
    timestamp: float = field(default_factory=time.time)
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:10])

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "timestamp": self.timestamp,
            "src_mac": self.src_mac,
            "dst_mac": self.dst_mac,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "protocol": self.protocol.value,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "tcp_flags": sorted(self.tcp_flags),
            "arp_op": self.arp_op,
            "payload_summary": self.payload_summary,
            "direction": self.direction.value,
        }


@dataclass
class ConnectionEntry:
    key: str
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    protocol: Protocol
    state: ConnectionState
    nat_ip: str = ""
    nat_port: int = 0
    packets: int = 1
    created_at: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)

    def to_dict(self) -> dict:
        return {
            "key": self.key,
            "src_ip": self.src_ip,
            "src_port": self.src_port,
            "dst_ip": self.dst_ip,
            "dst_port": self.dst_port,
            "protocol": self.protocol.value,
            "state": self.state.value,
            "nat_ip": self.nat_ip,
            "nat_port": self.nat_port,
            "packets": self.packets,
            "created_at": self.created_at,
            "last_seen": self.last_seen,
        }


@dataclass
class FirewallRule:
    id: str
    priority: int
    name: str
    action: Action
    direction: str = "*"  # "*", "LAN_TO_WAN", "WAN_TO_LAN", "LAN_TO_LAN"
    protocol: str = "*"   # "*", "TCP", "UDP", "ICMP"
    src_ip: str = "*"     # "*", single IP, or CIDR
    dst_ip: str = "*"     # "*", single IP, or CIDR
    dst_port: str = "*"   # "*", "80", "80,443", or "1000-2000"
    enabled: bool = True

    def to_dict(self) -> dict:
        data = asdict(self)
        data["action"] = self.action.value
        return data


@dataclass
class Alert:
    attack_type: AttackType
    severity: Severity
    src_ip: str
    src_mac: str
    dst_ip: str
    description: str
    action_taken: str
    timestamp: float = field(default_factory=time.time)
    id: str = field(default_factory=lambda: f"ALT-{uuid.uuid4().hex[:8].upper()}")

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "timestamp": self.timestamp,
            "attack_type": self.attack_type.value,
            "severity": self.severity.value,
            "src_ip": self.src_ip,
            "src_mac": self.src_mac,
            "dst_ip": self.dst_ip,
            "description": self.description,
            "action_taken": self.action_taken,
        }


@dataclass
class QuarantineEntry:
    ip: str
    mac: str
    hostname: str
    reason: str
    quarantined_at: float = field(default_factory=time.time)
    alert_ids: list[str] = field(default_factory=list)
    active: bool = True

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class VirtualHost:
    hostname: str
    ip: str
    mac: str
    zone: str  # "LAN", "GATEWAY", "WAN"
    role: str = "workstation"
    status: str = "NORMAL"  # "NORMAL", "QUARANTINED", "BLOCKED"

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class PacketVerdict:
    packet: Packet
    action: Action
    stage: str
    reason: str
    connection_state: str = ""
    alerts: list[Alert] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "packet": self.packet.to_dict(),
            "action": self.action.value,
            "stage": self.stage,
            "reason": self.reason,
            "connection_state": self.connection_state,
            "alerts": [a.to_dict() for a in self.alerts],
        }
