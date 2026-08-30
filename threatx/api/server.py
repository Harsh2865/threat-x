"""The dashboard's HTTP and WebSocket surface.

Reads a completed or in-progress detection run and serves it. Polling the alert
file rather than being pushed to from the engine is deliberate: the engine must
not block on a UI, and a dashboard that dies must not be able to take the
detector with it. The cost is up to one poll interval of latency, which is
invisible next to the human reading the screen.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from threatx.api.store import AlertStore

STATIC = Path(__file__).parent / "static"
PUSH_HZ = 10.0


class Hub:
    """Fan-out to connected browsers, batched.

    One message per alert would put a websocket frame and a repaint on every
    detection; at flood rates that is thousands a second and the tab stops
    responding. Batching at 10 Hz keeps the stream readable and the UI alive.
    """

    def __init__(self) -> None:
        self._clients: set[WebSocket] = set()
        self._pending: list[dict] = []

    async def join(self, ws: WebSocket) -> None:
        await ws.accept()
        self._clients.add(ws)

    def leave(self, ws: WebSocket) -> None:
        self._clients.discard(ws)

    def queue(self, kind: str, data: Any) -> None:
        self._pending.append({"type": kind, "data": data})

    async def flush(self) -> None:
        if not self._pending or not self._clients:
            self._pending.clear()
            return
        payload = json.dumps({"type": "batch", "events": self._pending})
        self._pending.clear()
        for ws in list(self._clients):
            try:
                await ws.send_text(payload)
            except Exception:
                # A browser that closed mid-send is not an error worth logging
                # once per frame; drop it and carry on.
                self.leave(ws)

    @property
    def clients(self) -> int:
        return len(self._clients)


def create_app(
    alerts: Path,
    incidents: Path | None = None,
    ledger_dir: Path | None = None,
    genesis_path: Path | None = None,
    poll_s: float = 1.0,
) -> FastAPI:
    store = AlertStore(alerts, incidents)
    store.load()
    hub = Hub()

    @contextlib.asynccontextmanager
    async def lifespan(_app: FastAPI):
        task = asyncio.create_task(pump())
        try:
            yield
        finally:
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task

    app = FastAPI(title="Threat-X", docs_url=None, redoc_url=None, lifespan=lifespan)
    app.state.store = store
    app.state.hub = hub

    async def pump() -> None:
        while True:
            try:
                before = len(store.alerts)
                added = store.load()
                if added:
                    for alert in list(store.alerts)[before:]:
                        hub.queue("alert", alert)
                    hub.queue("summary", store.summary())
                await hub.flush()
            except Exception as exc:  # a poll failure must not kill the loop
                hub.queue("error", {"detail": str(exc)})
            await asyncio.sleep(max(1.0 / PUSH_HZ, poll_s))

    # -- REST ---------------------------------------------------------------

    @app.get("/api/summary")
    def summary() -> dict:
        return store.summary()

    @app.get("/api/health")
    def health() -> dict:
        s = store.health.stats
        return {
            "capture_mode": store.health.capture_mode,
            "degraded": store.health.degraded,
            "chain_head": store.health.chain_head,
            "alerts": len(store.alerts),
            "clients": hub.clients,
            "malformed_lines": store.malformed,
            "latency_p50_ms": s.get("latency_p50_ms"),
            "latency_p95_ms": s.get("latency_p95_ms"),
            "latency_p99_ms": s.get("latency_p99_ms"),
            "alerts_suppressed": s.get("alerts_suppressed"),
            "disabled_detectors": s.get("disabled_detectors", {}),
            "anomaly": s.get("anomaly", {}),
        }

    @app.get("/api/alerts")
    def alerts_list(
        threat_class: str | None = None,
        severity: str | None = None,
        entity: str | None = None,
        since: str | None = None,
        limit: int = 200,
    ) -> list[dict]:
        return store.query(threat_class, severity, entity, since, min(limit, 1000))

    @app.get("/api/alerts/{alert_id}")
    def alert_detail(alert_id: str) -> dict:
        alert = store.by_id.get(alert_id)
        if alert is None:
            raise HTTPException(404, "no such alert")
        return alert

    @app.get("/api/alerts/{alert_id}/verify")
    def alert_verify(alert_id: str) -> dict:
        alert = store.by_id.get(alert_id)
        if alert is None:
            raise HTTPException(404, "no such alert")
        record_hash = (alert.get("provenance") or {}).get("record_hash")
        if not record_hash:
            return {"ok": False, "reason": "alert carries no record hash"}
        if ledger_dir is None or genesis_path is None:
            return {"ok": False, "reason": "server started without a ledger"}
        from threatx.ledger.keys import Genesis
        from threatx.ledger.verify import verify_alert

        report = verify_alert(
            record_hash,
            Path(ledger_dir) / "chain.jsonl",
            Path(ledger_dir) / "batches.jsonl",
            Genesis.read(genesis_path),
        )
        return report.to_dict()

    @app.get("/api/incidents")
    def incidents_list(multi_stage: bool = False) -> list[dict]:
        out = store.incidents
        if multi_stage:
            out = [i for i in out if i.get("multi_stage")]
        return sorted(out, key=lambda i: (-len(i.get("stages", [])), -i.get("severity_score", 0)))

    @app.get("/api/entities/{ip}")
    def entity(ip: str) -> dict:
        return store.entity_view(ip)

    @app.get("/api/ledger/verify")
    def ledger_verify() -> dict:
        if ledger_dir is None or genesis_path is None:
            return {"ok": False, "reason": "server started without a ledger"}
        from threatx.ledger.keys import Genesis
        from threatx.ledger.verify import verify_ledger

        report = verify_ledger(Path(ledger_dir) / "chain.jsonl", Genesis.read(genesis_path))
        return report.to_dict()

    @app.get("/api/ledger/blocks")
    def ledger_blocks(limit: int = 100) -> list[dict]:
        if ledger_dir is None:
            return []
        chain = Path(ledger_dir) / "chain.jsonl"
        if not chain.exists():
            return []
        out: list[dict] = []
        with chain.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    with contextlib.suppress(json.JSONDecodeError):
                        out.append(json.loads(line))
        return out[-limit:]

    # -- WebSocket ----------------------------------------------------------

    @app.websocket("/ws")
    async def stream(ws: WebSocket) -> None:
        await hub.join(ws)
        try:
            await ws.send_text(json.dumps({"type": "summary", "data": store.summary()}))
            while True:
                # The dashboard is read-only; anything a client sends is
                # ignored rather than interpreted.
                await ws.receive_text()
        except WebSocketDisconnect:
            pass
        except Exception:
            pass
        finally:
            hub.leave(ws)

    # -- static -------------------------------------------------------------

    @app.get("/")
    def index() -> FileResponse:
        return FileResponse(STATIC / "index.html")

    if STATIC.exists():
        app.mount("/static", StaticFiles(directory=STATIC), name="static")

    @app.exception_handler(404)
    async def not_found(_request, exc) -> JSONResponse:
        return JSONResponse({"detail": str(exc.detail)}, status_code=404)

    return app
