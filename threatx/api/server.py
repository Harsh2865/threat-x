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
import mimetypes
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from threatx.api.families import ATTACK_FAMILIES
from threatx.api.store import AlertStore

STATIC = Path(__file__).parent / "static"

# Windows has no registry entry for woff2, so the static handler serves the
# vendored faces as application/octet-stream. Browsers accept that, but a
# stricter client or a proxy in front need not, and the correct type costs one
# line.
mimetypes.add_type("font/woff2", ".woff2")
mimetypes.add_type("font/woff", ".woff")
PUSH_HZ = 10.0


class _FreshStatic(StaticFiles):
    """Static files that always revalidate.

    The dashboard is served from disk and edited while it is running. A browser
    holding a stale app.js shows the previous build after a reload, which reads
    as a change that did not take rather than a cache that did -- it cost half
    an hour once. These files are local and tiny, so revalidating every request
    costs nothing worth keeping.
    """

    def file_response(self, *args: Any, **kwargs: Any) -> Any:
        response = super().file_response(*args, **kwargs)
        response.headers["Cache-Control"] = "no-cache"
        return response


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
    store = AlertStore(alerts, incidents, ledger_dir)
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
                        hub.queue("alert", store.annotate(alert))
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
            "latency_last_ms": s.get("latency_last_ms"),
            "latency_samples": s.get("latency_samples"),
            "injected": s.get("injected"),
            "injected_frames": s.get("injected_frames"),
            "injections_rejected": s.get("injections_rejected"),
            "packets_in": s.get("packets_in"),
            "packets_per_s": s.get("packets_per_s"),
            "drop_pct": s.get("drop_pct"),
            "alerts_anchored": len(store.anchored),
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
        rows = store.query(threat_class, severity, entity, since, min(limit, 1000))
        return [store.annotate(r) for r in rows]

    @app.get("/api/alerts/{alert_id}")
    def alert_detail(alert_id: str) -> dict:
        alert = store.by_id.get(alert_id)
        if alert is None:
            raise HTTPException(404, "no such alert")
        return store.annotate(alert)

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

    # -- attack injection ---------------------------------------------------
    #
    # These do not create alerts. They ask the running detector's source for
    # traffic, which then has to be detected on its own merits like anything
    # else. The request is appended to a file beside the alert log because the
    # detection run is a separate process; it tails this the way the dashboard
    # tails alerts, in the other direction.

    inject_path = alerts.with_suffix(".inject.jsonl")

    @app.get("/api/families")
    def families() -> list[dict]:
        return [f.to_dict() for f in ATTACK_FAMILIES]

    @app.post("/api/inject")
    async def inject(request: Request) -> dict:
        try:
            body = await request.json()
        except Exception:
            raise HTTPException(status_code=400, detail="body must be JSON") from None
        if not isinstance(body, dict):
            raise HTTPException(status_code=400, detail="body must be an object")

        family = body.get("family")
        known = {f.name for f in ATTACK_FAMILIES}
        if family not in known:
            raise HTTPException(status_code=400, detail=f"unknown family {family!r}")

        try:
            duration = float(body.get("duration_s", 20))
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="duration_s must be a number") from None
        duration = max(1.0, min(duration, 120.0))

        params = body.get("params")
        if params is not None and not isinstance(params, dict):
            raise HTTPException(status_code=400, detail="params must be an object")

        line = json.dumps(
            {"family": family, "duration_s": duration, "params": params or {}},
            separators=(",", ":"),
        )
        try:
            inject_path.parent.mkdir(parents=True, exist_ok=True)
            with inject_path.open("a", encoding="utf-8", newline="\n") as fh:
                fh.write(line + "\n")
        except OSError as exc:
            raise HTTPException(status_code=503, detail=f"cannot queue: {exc}") from None

        # Whether a detector fires is the detector's business, so this only
        # promises the traffic was asked for.
        return {"queued": True, "family": family, "duration_s": duration}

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
    def index() -> HTMLResponse:
        """The page, with its assets stamped by their own modification time.

        Cache-Control: no-cache asks a browser to revalidate, and a browser is
        entitled to keep using what it has. That is how an edited app.js kept
        running the previous build after a reload -- the server was serving the
        new file and the page was still executing the old one. A version that
        changes when the file changes removes the question.
        """
        html = (STATIC / "index.html").read_text(encoding="utf-8")
        for asset in ("app.js", "style.css"):
            path = STATIC / asset
            if not path.exists():
                continue
            stamp = int(path.stat().st_mtime)
            html = html.replace(f"/static/{asset}", f"/static/{asset}?v={stamp}")
        return HTMLResponse(html)

    if STATIC.exists():
        app.mount("/static", _FreshStatic(directory=STATIC), name="static")

    @app.exception_handler(404)
    async def not_found(_request, exc) -> JSONResponse:
        return JSONResponse({"detail": str(exc.detail)}, status_code=404)

    return app
