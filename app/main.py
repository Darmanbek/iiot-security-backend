"""
IIoT Security Platform — FastAPI сервер.
REST API + WebSocket для real-time мониторинга.
"""
from __future__ import annotations
import asyncio, json
from contextlib import asynccontextmanager
from datetime import datetime
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from .models import AttackConfig, ThreatLevel
from .crypto_engine import AdaptiveCryptoEngine
from .ids_engine import HybridIDSEngine
from .orchestrator import SecurityOrchestrator
from .simulator import NodeSimulator, AttackSimulator

# ─── Global instances ─────────────────────────────────────────────────────────
crypto = AdaptiveCryptoEngine()
ids = HybridIDSEngine()
orchestrator = SecurityOrchestrator(crypto, ids)
node_sim = NodeSimulator()
attack_sim = AttackSimulator()

ws_clients: list[WebSocket] = []
_bg_task = None


async def _telemetry_loop():
    """Фоновая генерация телеметрии от симулированных устройств."""
    while True:
        try:
            for dev_id in ["node-01", "node-02", "node-03", "plc-01", "gw-01"]:
                telemetry = node_sim.generate_telemetry(dev_id)
                orchestrator.add_telemetry(telemetry)
                dev = orchestrator.devices.get(dev_id)
                if dev:
                    dev.last_seen = datetime.utcnow()

            # Генерируем нормальный трафик и анализируем
            packets = node_sim.generate_normal_traffic(5)
            for pkt in packets:
                alert = ids.analyze_packet(pkt)
                if alert:
                    event = orchestrator.process_alert(alert)
                    await _broadcast({"type": "alert", "data": alert.model_dump(mode="json")})
                    await _broadcast({"type": "event", "data": event.model_dump(mode="json")})

            # Рассылаем обновление дашборда
            stats = orchestrator.get_dashboard_stats()
            await _broadcast({"type": "stats", "data": stats.model_dump(mode="json")})
        except Exception as e:
            print(f"Telemetry loop error: {e}")
        await asyncio.sleep(3)


async def _broadcast(data: dict):
    dead = []
    msg = json.dumps(data, default=str)
    for ws in ws_clients:
        try:
            await ws.send_text(msg)
        except Exception:
            dead.append(ws)
    for ws in dead:
        ws_clients.remove(ws)


@asynccontextmanager
async def lifespan(app: FastAPI):
    global _bg_task
    _bg_task = asyncio.create_task(_telemetry_loop())
    yield
    _bg_task.cancel()


app = FastAPI(
    title="IIoT Security Platform",
    description="Интегрированная архитектура безопасности промышленного IoT",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ─── WebSocket ────────────────────────────────────────────────────────────────

@app.websocket("/ws")
async def websocket_endpoint(ws: WebSocket):
    await ws.accept()
    ws_clients.append(ws)
    try:
        # Сразу отправляем текущее состояние
        stats = orchestrator.get_dashboard_stats()
        await ws.send_text(json.dumps({"type": "stats", "data": stats.model_dump(mode="json")}, default=str))
        while True:
            await ws.receive_text()  # keepalive
    except WebSocketDisconnect:
        pass
    finally:
        if ws in ws_clients:
            ws_clients.remove(ws)


# ─── Dashboard ────────────────────────────────────────────────────────────────

@app.get("/api/dashboard")
def get_dashboard():
    return orchestrator.get_dashboard_stats()


# ─── Devices ──────────────────────────────────────────────────────────────────

@app.get("/api/devices")
def get_devices():
    return [d.model_dump(mode="json") for d in orchestrator.get_devices()]


# ─── IDS ──────────────────────────────────────────────────────────────────────

@app.get("/api/ids/alerts")
def get_alerts(limit: int = 50):
    return [a.model_dump(mode="json") for a in ids.get_alerts(limit)]


@app.get("/api/ids/stats")
def get_ids_stats():
    return ids.get_stats()


@app.post("/api/ids/resolve/{alert_id}")
def resolve_alert(alert_id: str):
    ok = ids.resolve_alert(alert_id)
    return {"success": ok}


# ─── Crypto ───────────────────────────────────────────────────────────────────

@app.get("/api/crypto/sessions")
def get_crypto_sessions():
    return [s.model_dump(mode="json") for s in crypto.get_sessions_info()]


@app.get("/api/crypto/rotations")
def get_rotation_log():
    return [r.model_dump(mode="json") for r in crypto.get_rotation_log()]


@app.post("/api/crypto/rotate/{session_id}")
async def rotate_keys(session_id: str):
    try:
        event = crypto.rotate_keys(session_id, reason="manual_request")
        await _broadcast({"type": "key_rotation", "data": event.model_dump(mode="json")})
        return event.model_dump(mode="json")
    except ValueError as e:
        return {"error": str(e)}


@app.get("/api/crypto/public-key")
def get_public_key():
    return {"public_key": crypto.get_public_key_pem()}


# ─── Orchestrator ─────────────────────────────────────────────────────────────

@app.get("/api/orchestrator/events")
def get_events(limit: int = 50):
    return [e.model_dump(mode="json") for e in orchestrator.get_events(limit)]


@app.get("/api/orchestrator/blocked-ips")
def get_blocked_ips():
    return {"blocked_ips": list(orchestrator.blocked_ips)}


@app.get("/api/orchestrator/policies")
def get_policies():
    return [p.model_dump(mode="json") for p in orchestrator.policies]


# ─── Attack Simulator ────────────────────────────────────────────────────────

@app.post("/api/simulate/attack")
async def simulate_attack(config: AttackConfig):
    packets, result = attack_sim.simulate_attack(config)
    # Прогоняем через IDS
    alerts = ids.analyze_batch(packets)
    for alert in alerts:
        result.detected = True
        result.alert_id = alert.id
        event = orchestrator.process_alert(alert)
        await _broadcast({"type": "alert", "data": alert.model_dump(mode="json")})
        await _broadcast({"type": "event", "data": event.model_dump(mode="json")})

    if alerts:
        result.detection_time_ms = (alerts[0].timestamp - result.started_at).total_seconds() * 1000

    stats = orchestrator.get_dashboard_stats()
    await _broadcast({"type": "stats", "data": stats.model_dump(mode="json")})
    return {
        "result": result.model_dump(mode="json"),
        "alerts_generated": len(alerts),
        "packets_sent": len(packets),
    }


# ─── System ───────────────────────────────────────────────────────────────────

@app.post("/api/system/reset")
async def reset_system():
    ids.alerts = []
    orchestrator.events = []
    orchestrator.telemetry_history = []
    orchestrator.blocked_ips = set()
    stats = orchestrator.get_dashboard_stats()
    await _broadcast({"type": "stats", "data": stats.model_dump(mode="json")})
    return {"status": "system reset successful"}


# ─── Telemetry ────────────────────────────────────────────────────────────────

@app.get("/api/telemetry/latest")
def get_latest_telemetry():
    return [t.model_dump(mode="json") for t in orchestrator.telemetry_history[-20:]]
