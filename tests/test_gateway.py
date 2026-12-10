import asyncio

from aiohttp.test_utils import TestClient, TestServer

from gateway.engine import SecurityGateway
from gateway.models import Action, AttackType, Direction, Packet, Protocol
from gateway.simulator import NetworkSimulator
from server.app import create_app


def test_arp_spoofing_quarantines_attacker_not_gateway():
    gw = SecurityGateway()
    sim = NetworkSimulator(gw)

    verdicts = sim.simulate_arp_spoofing(attacker_ip="192.168.10.12")
    assert verdicts[0].action == Action.DROP
    assert verdicts[0].alerts[0].attack_type == AttackType.ARP_SPOOFING
    # Offending PC-03 is quarantined, NOT the gateway 192.168.10.1
    assert gw.quarantine.is_quarantined(ip="192.168.10.12")
    assert not gw.quarantine.is_quarantined(ip="192.168.10.1")
    # Follow-up packet from PC-03 is immediately dropped at Quarantine stage
    assert verdicts[1].action == Action.QUARANTINED_DROP


def test_malware_c2_auto_quarantine_blocks_even_if_ip_spoofed_then_releases():
    gw = SecurityGateway()
    sim = NetworkSimulator(gw)

    verdicts = sim.simulate_malware_c2(infected_ip="192.168.10.12")
    assert verdicts[0].action == Action.DROP
    assert verdicts[1].action == Action.QUARANTINED_DROP
    assert gw.hosts["192.168.10.12"].status == "QUARANTINED"

    # Even if malware spoofs a different IP while keeping its MAC, MAC isolation blocks it
    spoofed_ip_pkt = Packet(
        src_mac="00:11:22:33:44:12",
        dst_mac=gw.GATEWAY_LAN_MAC,
        src_ip="192.168.10.99",
        dst_ip="93.184.216.34",
        protocol=Protocol.TCP,
        src_port=53000,
        dst_port=443,
        tcp_flags={"SYN"},
        direction=Direction.LAN_TO_WAN,
    )
    assert gw.process_packet(spoofed_ip_pkt).action == Action.QUARANTINED_DROP

    # Admin releases host -> normal traffic works again
    assert gw.release_quarantine("192.168.10.12") is True
    assert gw.hosts["192.168.10.12"].status == "NORMAL"
    recovered = sim.simulate_normal_handshake(src_ip="192.168.10.12")
    assert all(v.action == Action.ALLOW for v in recovered)


def test_syn_flood_and_port_scan_integration():
    gw = SecurityGateway()
    sim = NetworkSimulator(gw)

    syn_verdicts = sim.simulate_syn_flood(count=25)
    assert any(v.action == Action.DROP and v.stage == "IDS_IPS" for v in syn_verdicts)
    assert gw.stats["alerts_by_type"][AttackType.SYN_FLOOD.value] >= 1

    scan_verdicts = sim.simulate_port_scan(src_ip="192.168.10.11")
    assert any(v.action == Action.QUARANTINED_DROP for v in scan_verdicts)
    assert gw.quarantine.is_quarantined(ip="192.168.10.11")


def test_http_api_and_websocket_end_to_end():
    async def _run():
        app = create_app()
        async with TestClient(TestServer(app)) as client:
            # 1. Index HTML loads
            resp = await client.get("/")
            assert resp.status == 200
            assert "Smart Security Gateway" in await resp.text()

            # 2. WebSocket receives initial snapshot
            async with client.ws_connect("/ws") as ws:
                msg = await asyncio.wait_for(ws.receive_json(), timeout=3.0)
                assert msg["type"] == "snapshot"
                assert "rules" in msg["data"]
                await ws.close()

            # 3. Trigger Malware C2 simulation via REST API
            sim_resp = await client.post("/api/simulate/malware_c2")
            assert sim_resp.status == 200
            assert (await sim_resp.json())["packets_processed"] == 2

            # 4. State reflects quarantined PC-03
            state = await (await client.get("/api/state")).json()
            assert any(q["ip"] == "192.168.10.12" for q in state["quarantined_hosts"])

            # 5. Add & delete dynamic firewall rule
            add_resp = await client.post(
                "/api/rules",
                json={
                    "name": "Block Telnet",
                    "action": "DROP",
                    "priority": 15,
                    "protocol": "TCP",
                    "dst_port": "23",
                },
            )
            assert add_resp.status == 201
            rule_id = (await add_resp.json())["rule"]["id"]
            del_resp = await client.delete(f"/api/rules/{rule_id}")
            assert del_resp.status == 200

            # 6. Export JSON and CSV
            exp_json = await client.get("/api/export?format=json")
            assert exp_json.status == 200
            exp_csv = await client.get("/api/export?format=csv")
            assert exp_csv.status == 200
            assert "attack_type" in await exp_csv.text()

            # 7. Release quarantined host
            rel = await client.post("/api/quarantine/192.168.10.12/release")
            assert rel.status == 200

    asyncio.run(_run())
