import time

from gateway.conntrack import ConntrackTable
from gateway.firewall import StatefulFirewall
from gateway.models import Action, Direction, Packet, Protocol


def _tcp_pkt(src_ip, dst_ip, sport, dport, flags, direction, ts=None):
    return Packet(
        src_mac="00:11:22:33:44:10",
        dst_mac="aa:bb:cc:00:00:01",
        src_ip=src_ip,
        dst_ip=dst_ip,
        protocol=Protocol.TCP,
        src_port=sport,
        dst_port=dport,
        tcp_flags=set(flags),
        direction=direction,
        timestamp=time.time() if ts is None else ts,
    )


def test_tcp_three_way_handshake_and_stateful_return():
    ct = ConntrackTable()
    fw = StatefulFirewall(ct)
    now = time.time()

    # 1. LAN -> WAN SYN allowed by default HTTP/HTTPS rule
    act1, _, state1 = fw.evaluate(
        _tcp_pkt("192.168.10.10", "93.184.216.34", 50000, 443, {"SYN"}, Direction.LAN_TO_WAN, now)
    )
    assert act1 == Action.ALLOW
    assert state1 == "SYN_SENT"

    # 2. WAN -> LAN SYN+ACK allowed via Stateful Conntrack (even though WAN->LAN default is DROP)
    act2, _, state2 = fw.evaluate(
        _tcp_pkt("93.184.216.34", "192.168.10.10", 443, 50000, {"SYN", "ACK"}, Direction.WAN_TO_LAN, now + 0.1)
    )
    assert act2 == Action.ALLOW
    assert state2 == "SYN_RECEIVED"

    # 3. LAN -> WAN ACK completes handshake -> ESTABLISHED
    act3, _, state3 = fw.evaluate(
        _tcp_pkt("192.168.10.10", "93.184.216.34", 50000, 443, {"ACK"}, Direction.LAN_TO_WAN, now + 0.2)
    )
    assert act3 == Action.ALLOW
    assert state3 == "ESTABLISHED"
    assert len(ct.list_entries()) == 1
    assert ct.list_entries()[0].nat_port >= 40000


def test_unsolicited_wan_to_lan_is_dropped():
    fw = StatefulFirewall(ConntrackTable())
    act, reason, state = fw.evaluate(
        _tcp_pkt("198.51.100.99", "192.168.10.20", 44444, 22, {"SYN"}, Direction.WAN_TO_LAN, 100.0)
    )
    assert act == Action.DROP
    assert state == "DENIED"
    assert "RULE-99" in reason


def test_stray_non_syn_tcp_without_session_is_dropped():
    fw = StatefulFirewall(ConntrackTable())
    act, _, state = fw.evaluate(
        _tcp_pkt("192.168.10.10", "93.184.216.34", 51234, 80, {"ACK"}, Direction.LAN_TO_WAN, 100.0)
    )
    assert act == Action.DROP
    assert state == "INVALID"


def test_dynamic_rule_add_toggle_delete():
    fw = StatefulFirewall(ConntrackTable())
    # Add high-priority rule blocking port 80 outbound
    rule = fw.add_rule(
        name="Block HTTP",
        action=Action.DROP,
        priority=1,
        direction=Direction.LAN_TO_WAN.value,
        protocol=Protocol.TCP.value,
        dst_port="80",
    )

    act_blocked, _, _ = fw.evaluate(
        _tcp_pkt("192.168.10.10", "93.184.216.34", 50001, 80, {"SYN"}, Direction.LAN_TO_WAN, 200.0)
    )
    assert act_blocked == Action.DROP

    # Toggle off -> HTTP allowed again
    fw.toggle_rule(rule.id)
    act_allowed, _, _ = fw.evaluate(
        _tcp_pkt("192.168.10.10", "93.184.216.34", 50002, 80, {"SYN"}, Direction.LAN_TO_WAN, 200.1)
    )
    assert act_allowed == Action.ALLOW

    assert fw.delete_rule(rule.id) is True
    assert fw.delete_rule("NON-EXISTENT") is False
