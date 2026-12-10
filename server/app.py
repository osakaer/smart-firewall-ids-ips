from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

from aiohttp import WSMsgType, web

from gateway.engine import SecurityGateway
from gateway.models import Action
from gateway.simulator import NetworkSimulator

WEB_DIR = Path(__file__).resolve().parent.parent / "web"

GATEWAY_KEY = web.AppKey("gateway", SecurityGateway)
SIMULATOR_KEY = web.AppKey("simulator", NetworkSimulator)
WS_CLIENTS_KEY = web.AppKey("ws_clients", set)


def create_app() -> web.Application:
    app = web.Application()
    gateway = SecurityGateway()
    simulator = NetworkSimulator(gateway)
    ws_clients: set[web.WebSocketResponse] = set()

    app[GATEWAY_KEY] = gateway
    app[SIMULATOR_KEY] = simulator
    app[WS_CLIENTS_KEY] = ws_clients

    async def broadcast(payload: dict[str, Any]) -> None:
        dead: list[web.WebSocketResponse] = []
        for ws in list(ws_clients):
            try:
                await ws.send_json(payload)
            except Exception:
                dead.append(ws)
        for ws in dead:
            ws_clients.discard(ws)

    def on_gateway_event(event: dict[str, Any]) -> None:
        try:
            loop = asyncio.get_running_loop()
            loop.create_task(broadcast(event))
        except RuntimeError:
            pass

    gateway.add_listener(on_gateway_event)

    async def index_handler(_request: web.Request) -> web.FileResponse:
        return web.FileResponse(
            WEB_DIR / "index.html",
            headers={"Cache-Control": "no-store"},
        )

    async def ws_handler(request: web.Request) -> web.WebSocketResponse:
        ws = web.WebSocketResponse()
        await ws.prepare(request)
        ws_clients.add(ws)
        snapshot = gateway.get_snapshot()
        snapshot["bg_running"] = simulator.bg_running
        await ws.send_json({"type": "snapshot", "data": snapshot})

        try:
            async for msg in ws:
                if msg.type == WSMsgType.TEXT and msg.data == "ping":
                    await ws.send_str("pong")
        finally:
            ws_clients.discard(ws)
        return ws

    async def get_state(_request: web.Request) -> web.Response:
        snapshot = gateway.get_snapshot()
        snapshot["bg_running"] = simulator.bg_running
        return web.json_response(snapshot)

    async def simulate_handler(request: web.Request) -> web.Response:
        scenario = request.match_info["scenario"]
        verdicts = []
        if scenario == "normal":
            verdicts = simulator.simulate_normal_handshake()
        elif scenario == "dns":
            verdicts = simulator.simulate_dns_query()
        elif scenario == "wan_intrusion":
            verdicts = simulator.simulate_wan_intrusion()
        elif scenario == "syn_flood":
            verdicts = simulator.simulate_syn_flood()
        elif scenario == "port_scan":
            verdicts = simulator.simulate_port_scan()
        elif scenario == "arp_spoof":
            verdicts = simulator.simulate_arp_spoofing()
        elif scenario == "malware_c2":
            verdicts = simulator.simulate_malware_c2()
        elif scenario == "toggle_bg":
            if simulator.bg_running:
                simulator.stop_background_traffic()
            else:
                simulator.start_background_traffic()
            snapshot = gateway.get_snapshot()
            snapshot["bg_running"] = simulator.bg_running
            await broadcast({"type": "snapshot", "data": snapshot})
            return web.json_response({"ok": True, "bg_running": simulator.bg_running})
        else:
            return web.json_response(
                {"error": f"Unknown scenario: {scenario}"}, status=400
            )

        snapshot = gateway.get_snapshot()
        snapshot["bg_running"] = simulator.bg_running
        await broadcast({"type": "snapshot", "data": snapshot})
        return web.json_response(
            {
                "ok": True,
                "scenario": scenario,
                "packets_processed": len(verdicts),
            }
        )

    async def add_rule_handler(request: web.Request) -> web.Response:
        try:
            body = await request.json()
        except Exception:
            return web.json_response({"error": "Invalid JSON body"}, status=400)

        name = str(body.get("name", "")).strip()
        action_raw = str(body.get("action", "DROP")).upper()
        if not name or action_raw not in ("ALLOW", "DROP"):
            return web.json_response(
                {"error": "Field 'name' is required and 'action' must be ALLOW or DROP"},
                status=400,
            )

        try:
            priority = int(body.get("priority", 50))
        except (TypeError, ValueError):
            return web.json_response({"error": "priority must be an integer"}, status=400)

        rule = gateway.firewall.add_rule(
            name=name,
            action=Action(action_raw),
            priority=priority,
            direction=str(body.get("direction", "*")),
            protocol=str(body.get("protocol", "*")).upper(),
            src_ip=str(body.get("src_ip", "*")).strip() or "*",
            dst_ip=str(body.get("dst_ip", "*")).strip() or "*",
            dst_port=str(body.get("dst_port", "*")).strip() or "*",
        )
        snapshot = gateway.get_snapshot()
        snapshot["bg_running"] = simulator.bg_running
        await broadcast({"type": "snapshot", "data": snapshot})
        return web.json_response({"ok": True, "rule": rule.to_dict()}, status=201)

    async def delete_rule_handler(request: web.Request) -> web.Response:
        rule_id = request.match_info["rule_id"]
        if not gateway.firewall.delete_rule(rule_id):
            return web.json_response({"error": "Rule not found"}, status=404)
        snapshot = gateway.get_snapshot()
        snapshot["bg_running"] = simulator.bg_running
        await broadcast({"type": "snapshot", "data": snapshot})
        return web.json_response({"ok": True})

    async def toggle_rule_handler(request: web.Request) -> web.Response:
        rule_id = request.match_info["rule_id"]
        rule = gateway.firewall.toggle_rule(rule_id)
        if rule is None:
            return web.json_response({"error": "Rule not found"}, status=404)
        snapshot = gateway.get_snapshot()
        snapshot["bg_running"] = simulator.bg_running
        await broadcast({"type": "snapshot", "data": snapshot})
        return web.json_response({"ok": True, "rule": rule.to_dict()})

    async def release_quarantine_handler(request: web.Request) -> web.Response:
        ip = request.match_info["ip"]
        ok = gateway.release_quarantine(ip)
        if not ok:
            return web.json_response({"error": "Host not quarantined/blocked"}, status=404)
        snapshot = gateway.get_snapshot()
        snapshot["bg_running"] = simulator.bg_running
        await broadcast({"type": "snapshot", "data": snapshot})
        return web.json_response({"ok": True, "ip": ip})

    async def isolate_host_handler(request: web.Request) -> web.Response:
        ip = request.match_info["ip"]
        entry = gateway.manual_quarantine(ip)
        if entry is None:
            return web.json_response({"error": "LAN host not found"}, status=404)
        snapshot = gateway.get_snapshot()
        snapshot["bg_running"] = simulator.bg_running
        await broadcast({"type": "snapshot", "data": snapshot})
        return web.json_response({"ok": True, "entry": entry})

    async def export_handler(request: web.Request) -> web.Response:
        fmt = request.query.get("format", "json").lower()
        if fmt not in ("json", "csv"):
            return web.json_response({"error": "format must be json or csv"}, status=400)
        content, mime = gateway.export_report(fmt)
        filename = f"ids_ips_report.{fmt}"
        return web.Response(
            text=content,
            content_type=mime,
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    async def on_shutdown(_app: web.Application) -> None:
        simulator.stop_background_traffic()
        for ws in list(ws_clients):
            await ws.close()

    app.on_shutdown.append(on_shutdown)

    app.router.add_get("/", index_handler)
    app.router.add_get("/ws", ws_handler)
    app.router.add_get("/api/state", get_state)
    app.router.add_post("/api/simulate/{scenario}", simulate_handler)
    app.router.add_post("/api/rules", add_rule_handler)
    app.router.add_delete("/api/rules/{rule_id}", delete_rule_handler)
    app.router.add_patch("/api/rules/{rule_id}/toggle", toggle_rule_handler)
    app.router.add_post("/api/quarantine/{ip}/release", release_quarantine_handler)
    app.router.add_post("/api/quarantine/{ip}/isolate", isolate_host_handler)
    app.router.add_get("/api/export", export_handler)
    app.router.add_static("/static/", path=WEB_DIR, name="static")

    return app


def main() -> None:
    app = create_app()
    print("Smart Stateful Firewall & IDS/IPS Gateway running at http://127.0.0.1:8080")
    web.run_app(app, host="127.0.0.1", port=8080, print=None)


if __name__ == "__main__":
    main()
