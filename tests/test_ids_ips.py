from gateway.ids_ips import (
    ArpSpoofDetector,
    MalwareC2Detector,
    PortScanDetector,
    SynFloodDetector,
)
from gateway.models import AttackType, Direction, Packet, Protocol


def test_syn_flood_detector_triggers_at_threshold():
    detector = SynFloodDetector(window_sec=5.0, src_threshold=5)
    alerts = []
    for i in range(6):
        pkt = Packet(
            src_mac="ff:00:00:00:09:99",
            dst_mac="00:11:22:33:44:20",
            src_ip="198.51.100.99",
            dst_ip="192.168.10.20",
            protocol=Protocol.TCP,
            src_port=30000 + i,
            dst_port=80,
            tcp_flags={"SYN"},
            direction=Direction.WAN_TO_LAN,
            timestamp=1000.0 + i * 0.1,
        )
        res = detector.inspect(pkt)
        if res:
            alerts.append(res)

    assert len(alerts) >= 1
    assert alerts[0].attack_type == AttackType.SYN_FLOOD


def test_port_scan_detector_triggers_on_distinct_ports():
    detector = PortScanDetector(window_sec=5.0, port_threshold=4)
    triggered = None
    for port in (22, 80, 443, 3306):
        pkt = Packet(
            src_mac="00:11:22:33:44:11",
            dst_mac="00:11:22:33:44:20",
            src_ip="192.168.10.11",
            dst_ip="192.168.10.20",
            protocol=Protocol.TCP,
            src_port=51000 + port,
            dst_port=port,
            tcp_flags={"SYN"},
            direction=Direction.LAN_TO_LAN,
            timestamp=2000.0,
        )
        triggered = detector.inspect(pkt)

    assert triggered is not None
    assert triggered.attack_type == AttackType.PORT_SCAN


def test_arp_spoof_detector_catches_gateway_impersonation():
    detector = ArpSpoofDetector(trusted_bindings={"192.168.10.1": "aa:bb:cc:00:00:01"})

    # Legitimate ARP reply from Gateway
    legit = Packet(
        src_mac="aa:bb:cc:00:00:01",
        dst_mac="00:11:22:33:44:10",
        src_ip="192.168.10.1",
        dst_ip="192.168.10.10",
        protocol=Protocol.ARP,
        arp_op="REPLY",
        direction=Direction.LAN_TO_LAN,
    )
    assert detector.inspect(legit) is None

    # Spoofed ARP reply from attacker MAC claiming Gateway IP
    spoof = Packet(
        src_mac="00:11:22:33:44:12",
        dst_mac="00:11:22:33:44:10",
        src_ip="192.168.10.1",
        dst_ip="192.168.10.10",
        protocol=Protocol.ARP,
        arp_op="REPLY",
        direction=Direction.LAN_TO_LAN,
    )
    alert = detector.inspect(spoof)
    assert alert is not None
    assert alert.attack_type == AttackType.ARP_SPOOFING


def test_malware_c2_detector_catches_blacklisted_ip_and_port():
    detector = MalwareC2Detector()
    pkt = Packet(
        src_mac="00:11:22:33:44:12",
        dst_mac="aa:bb:cc:00:00:01",
        src_ip="192.168.10.12",
        dst_ip="198.51.100.66",
        protocol=Protocol.TCP,
        src_port=52000,
        dst_port=4444,
        tcp_flags={"SYN"},
        direction=Direction.LAN_TO_WAN,
    )
    alert = detector.inspect(pkt)
    assert alert is not None
    assert alert.attack_type == AttackType.MALWARE_C2
