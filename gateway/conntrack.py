from __future__ import annotations

import time
from typing import Optional

from .models import ConnectionEntry, ConnectionState, Direction, Packet, Protocol


class ConntrackTable:
    """Tracks active TCP/UDP sessions and gateway SNAT/PAT mappings."""

    TTL_BY_STATE = {
        ConnectionState.SYN_SENT: 15.0,
        ConnectionState.SYN_RECEIVED: 20.0,
        ConnectionState.ESTABLISHED: 120.0,
        ConnectionState.FIN_WAIT: 10.0,
        ConnectionState.CLOSED: 5.0,
        ConnectionState.UDP_UNREPLIED: 20.0,
        ConnectionState.UDP_ASSURED: 45.0,
    }

    def __init__(self, gateway_wan_ip: str = "203.0.113.1") -> None:
        self.gateway_wan_ip = gateway_wan_ip
        self._entries: dict[str, ConnectionEntry] = {}
        self._next_nat_port = 40000

    @staticmethod
    def _make_key(
        proto: Protocol, ip_a: str, port_a: int, ip_b: str, port_b: int
    ) -> str:
        return f"{proto.value}:{ip_a}:{port_a}->{ip_b}:{port_b}"

    def _allocate_nat_port(self) -> int:
        port = self._next_nat_port
        self._next_nat_port = 40000 if port >= 60000 else port + 1
        return port

    def lookup(self, pkt: Packet) -> tuple[Optional[ConnectionEntry], bool]:
        """Return (entry, is_reply) if packet matches an existing session."""
        fwd_key = self._make_key(
            pkt.protocol, pkt.src_ip, pkt.src_port, pkt.dst_ip, pkt.dst_port
        )
        if fwd_key in self._entries:
            return self._entries[fwd_key], False

        rev_key = self._make_key(
            pkt.protocol, pkt.dst_ip, pkt.dst_port, pkt.src_ip, pkt.src_port
        )
        if rev_key in self._entries:
            return self._entries[rev_key], True

        return None, False

    def create_entry(self, pkt: Packet) -> ConnectionEntry:
        """Create a new tracked session for an allowed NEW connection."""
        key = self._make_key(
            pkt.protocol, pkt.src_ip, pkt.src_port, pkt.dst_ip, pkt.dst_port
        )
        if pkt.protocol == Protocol.TCP:
            state = (
                ConnectionState.SYN_SENT
                if "SYN" in pkt.tcp_flags and "ACK" not in pkt.tcp_flags
                else ConnectionState.ESTABLISHED
            )
        else:
            state = ConnectionState.UDP_UNREPLIED

        nat_ip = ""
        nat_port = 0
        if pkt.direction == Direction.LAN_TO_WAN:
            nat_ip = self.gateway_wan_ip
            nat_port = self._allocate_nat_port()

        entry = ConnectionEntry(
            key=key,
            src_ip=pkt.src_ip,
            src_port=pkt.src_port,
            dst_ip=pkt.dst_ip,
            dst_port=pkt.dst_port,
            protocol=pkt.protocol,
            state=state,
            nat_ip=nat_ip,
            nat_port=nat_port,
            created_at=pkt.timestamp,
            last_seen=pkt.timestamp,
        )
        self._entries[key] = entry
        return entry

    def update_state(
        self, entry: ConnectionEntry, pkt: Packet, is_reply: bool
    ) -> ConnectionEntry:
        """Advance TCP FSM or UDP pseudo-state for an existing session."""
        entry.packets += 1
        entry.last_seen = pkt.timestamp

        if pkt.protocol == Protocol.TCP:
            flags = pkt.tcp_flags
            if "RST" in flags:
                entry.state = ConnectionState.CLOSED
            elif "FIN" in flags:
                entry.state = (
                    ConnectionState.CLOSED
                    if entry.state == ConnectionState.FIN_WAIT
                    else ConnectionState.FIN_WAIT
                )
            elif (
                entry.state == ConnectionState.SYN_SENT
                and is_reply
                and "SYN" in flags
                and "ACK" in flags
            ):
                entry.state = ConnectionState.SYN_RECEIVED
            elif (
                entry.state == ConnectionState.SYN_RECEIVED
                and not is_reply
                and "ACK" in flags
            ):
                entry.state = ConnectionState.ESTABLISHED
        elif pkt.protocol == Protocol.UDP and is_reply:
            entry.state = ConnectionState.UDP_ASSURED

        return entry

    def cleanup_expired(self, now: Optional[float] = None) -> int:
        """Evict timed-out sessions and return count removed."""
        current = now if now is not None else time.time()
        expired_keys = [
            key
            for key, entry in self._entries.items()
            if (current - entry.last_seen) > self.TTL_BY_STATE.get(entry.state, 30.0)
        ]
        for key in expired_keys:
            del self._entries[key]
        return len(expired_keys)

    def remove_by_ip(self, ip: str) -> int:
        """Terminate all tracked sessions involving a quarantined/blocked IP."""
        target_keys = [
            key
            for key, entry in self._entries.items()
            if entry.src_ip == ip or entry.dst_ip == ip
        ]
        for key in target_keys:
            del self._entries[key]
        return len(target_keys)

    def list_entries(self) -> list[ConnectionEntry]:
        self.cleanup_expired()
        return sorted(
            self._entries.values(), key=lambda e: e.last_seen, reverse=True
        )
