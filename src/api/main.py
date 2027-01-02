from __future__ import annotations

import json
import asyncio
import time
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Query, WebSocket, WebSocketDisconnect
from pydantic import BaseModel, Field

from src.common.config import PROJECT_ROOT, load_config
from src.common.db import Database
from src.common.models import ModelBundle
from src.runtime.replay import ReplayEngine
from src.runtime.live_collector import LiveCollector, LiveCollectorError
from src.response.isolate import ResponseEngine, ResponseError


class ReplayStart(BaseModel):
    trace_id: str
    speed: float = Field(default=1.0, ge=1.0, le=20.0)
    position: int = Field(default=0, ge=0)

class ResponseRequest(BaseModel):
    incident_id: int
    paths: list[str] = Field(default_factory=list)
    pid: int | None = Field(default=None, ge=1)
    live_response: bool = False
    target_type: str = "victim_file_copy"  # Additive field for Phase 3 P-08 previews


def create_app(
    config_path: Path | None = None,
    db_path: Path | None = None,
    data_path: Path | None = None,
) -> FastAPI:
    cfg = load_config(config_path)
    db = Database(db_path or PROJECT_ROOT / "data" / "ransomguard.db")
    models = ModelBundle()
    replay = ReplayEngine(cfg, db, models, data_path)
    response = ResponseEngine(cfg)
    live_collector = None
    try:
        from src.runtime.risk_engine import RiskEngine

        live_collector = LiveCollector(cfg, db, RiskEngine(cfg, models))
    except LiveCollectorError:
        live_collector = None
    app = FastAPI(title="RansomGuard X API", version="0.1.0")
    app.state.db = db
    app.state.replay = replay
    app.state.response = response
    app.state.live_collector = live_collector

    @app.get("/state")
    def state() -> dict[str, Any]:
        replay_status = replay.status()
        live_status = (
            live_collector.status()
            if live_collector is not None and hasattr(live_collector, "status")
            else {"status": "unavailable"}
        )
        return {
            "latest": db.latest_window(),
            "assets": db.top_assets(),
            "active_incidents": db.active_incidents(),
            "replay": replay_status,
            "live": live_status,
            "response": {"mode": "DRY_RUN" if response.dry_run else "EXECUTED"},
            "model": {
                "median_lead_time_s": models.meta.get("median_lead_time_s"),
                "features": models.features,
            },
        }

    @app.get("/history")
    def history(n: int = Query(default=300, ge=1, le=5000)) -> list[dict[str, Any]]:
        return db.history(n)

    @app.get("/traces")
    def traces() -> list[dict[str, Any]]:
        return replay.traces()

    @app.get("/incidents")
    def incidents() -> list[dict[str, Any]]:
        return db.incidents()

    @app.get("/actions")
    def actions(incident_id: int | None = Query(default=None, ge=1)) -> list[dict[str, Any]]:
        return db.actions(incident_id)

    @app.get("/incidents/{incident_id}")
    def incident(incident_id: int) -> dict[str, Any]:
        result = db.incident(incident_id)
        if result is None:
            raise HTTPException(status_code=404, detail="Incident not found")
        return result

    @app.get("/incidents/{incident_id}/timeline")
    def incident_timeline(incident_id: int) -> list[dict[str, Any]]:
        if db.incident(incident_id) is None:
            raise HTTPException(status_code=404, detail="Incident not found")
        return db.incident_timeline(incident_id)

    @app.websocket("/ws")
    async def websocket(websocket: WebSocket) -> None:
        await websocket.accept()
        last_id: int | None = None
        try:
            while True:
                latest = db.latest_window()
                current_id = latest.get("id") if latest else None
                if latest is not None and current_id != last_id:
                    await websocket.send_json({
                        "type": "window",
                        "window": latest,
                        "active_incidents": db.active_incidents(),
                    })
                    last_id = current_id
                await asyncio.sleep(1)
        except WebSocketDisconnect:
            return

    @app.post("/replay/start")
    def start(request: ReplayStart) -> dict[str, Any]:
        try:
            return replay.start(request.trace_id, request.speed, request.position)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/replay/seek")
    def seek(position: int = Query(..., ge=0)) -> dict[str, Any]:
        try:
            return replay.seek(position)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/replay/pause")
    def pause() -> dict[str, Any]:
        return replay.pause()

    @app.post("/replay/resume")
    def resume() -> dict[str, Any]:
        return replay.resume()

    @app.post("/replay/stop")
    def stop() -> dict[str, Any]:
        return replay.stop()

    @app.post("/response/isolate")
    def isolate(request: ResponseRequest) -> dict[str, Any]:
        incident_id = request.incident_id
        incident = db.incident(incident_id)
        if incident is None:
            raise HTTPException(status_code=404, detail="Incident not found")
        if incident["source"] == "REPLAY":
            action_id = db.add_action(
                incident_id, incident["opened_ts"], "isolate",
                f"trace {incident['trace_id']}", "SIMULATED",
                "Replay containment recorded; trace risk unchanged", True,
            )
            return {"action_id": action_id, "mode": "SIMULATED"}
        if not request.live_response:
            try:
                manifest = response.quarantine_files(
                    request.paths, incident_id, live_response=False
                )
            except ResponseError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            action_id = db.add_action(
                incident_id, time.time(), "isolate",
                json.dumps({"paths": request.paths}), "DRY_RUN",
                "Dry-run containment prepared", True, manifest["manifest_path"],
            )
            return {"action_id": action_id, "mode": "DRY_RUN", "manifest": manifest}
        if not request.paths and request.pid is None:
            raise HTTPException(status_code=400, detail="Provide paths or pid for live isolation")
        try:
            manifest = response.quarantine_files(
                request.paths, incident_id, live_response=True
            ) if request.paths else None
            process = response.suspend_process(
                request.pid, live_response=True
            ) if request.pid is not None else None
        except ResponseError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        if manifest is not None and request.pid is not None:
            manifest["suspended_pids"] = [request.pid]
            Path(manifest["manifest_path"]).write_text(
                json.dumps(manifest, indent=2), encoding="utf-8"
            )
        action_id = db.add_action(
            incident_id, time.time(), "isolate",
            json.dumps({"paths": request.paths, "pid": request.pid}),
            "EXECUTED", "Containment completed", True,
            manifest["manifest_path"] if manifest else None,
        )
        return {"action_id": action_id, "mode": "EXECUTED",
                "manifest": manifest, "process": process}

    @app.post("/incidents/{incident_id}/isolate")
    def isolate_legacy(incident_id: int) -> dict[str, Any]:
        return isolate(ResponseRequest(incident_id=incident_id))

    @app.post("/response/release")
    def release(request: ResponseRequest) -> dict[str, Any]:
        incident = db.incident(request.incident_id)
        if incident is None:
            raise HTTPException(status_code=404, detail="Incident not found")
        released = []
        for action in db.actions(request.incident_id):
            manifest_path = action.get("manifest_path")
            if manifest_path:
                try:
                    released.append(response.release(manifest_path))
                except ResponseError as exc:
                    raise HTTPException(status_code=409, detail=str(exc)) from exc
        db.close_incident(request.incident_id, time.time(), "CLOSED")
        action_id = db.add_action(
            request.incident_id, time.time(), "release",
            f"incident:{request.incident_id}",
            "SIMULATED" if incident["source"] == "REPLAY" else "EXECUTED",
            "Containment released and incident closed", True,
        )
        return {"action_id": action_id, "released": released, "status": "CLOSED"}

    @app.post("/live/start")
    def live_start() -> dict[str, str]:
        if live_collector is None:
            raise HTTPException(status_code=503, detail="Live collector dependencies are unavailable")
        live_collector.start()
        return {"status": "running"}

    @app.post("/live/stop")
    def live_stop() -> dict[str, str]:
        if live_collector is not None:
            live_collector.stop()
        return {"status": "stopped"}

    return app


app = create_app()
