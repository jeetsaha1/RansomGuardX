from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path
from typing import Any

from fastapi import (
    FastAPI,
    Header,
    HTTPException,
    Query,
    WebSocket,
    WebSocketDisconnect,
)
from pydantic import BaseModel, Field

from src.common.config import PROJECT_ROOT, load_config
from src.common.db import Database
from src.common.models import ModelBundle
from src.common.security import (
    ADMIN_ROLES,
    RESPONSE_ROLES,
    VALID_ROLES,
    SecurityError,
    SecurityManager,
)
from src.common.signing import SigningError, verify_policy_bundle
from src.response.isolate import ResponseEngine, ResponseError
from src.response.policy_engine import PolicyEngine
from src.runtime.live_collector import LiveCollector, LiveCollectorError
from src.runtime.replay import ReplayEngine


class ReplayStart(BaseModel):
    trace_id: str
    speed: float = Field(default=1.0, ge=1.0, le=20.0)
    position: int = Field(default=0, ge=0)


class ResponseRequest(BaseModel):
    incident_id: int
    target_ids: list[int] = Field(default_factory=list)
    paths: list[str] = Field(default_factory=list)
    pid: int | None = Field(default=None)
    live_response: bool = False


class AuthTokenRequest(BaseModel):
    username: str
    password: str
    mfa_code: str | None = None


class EndpointEnrollRequest(BaseModel):
    endpoint_id: str
    host_id: str
    device_secret: str
    policy_version: str = "1.0.0"


class EndpointHeartbeatRequest(BaseModel):
    device_secret: str
    collector_health: str = "HEALTHY"


class TelemetryIngestRequest(BaseModel):
    endpoint_id: str
    device_secret: str
    events: list[dict[str, Any]] = Field(default_factory=list)


class PolicyVerifyRequest(BaseModel):
    policy: dict[str, Any]


class AuditForwardRequest(BaseModel):
    endpoint_id: str
    device_secret: str
    head_hash: str
    entry_count: int = Field(ge=0)


class RetentionPurgeRequest(BaseModel):
    retention_days: float = Field(default=30.0, ge=0.0, le=3650.0)


def create_app(
    config_path: Path | None = None,
    db_path: Path | None = None,
    data_path: Path | None = None,
    auth_secret: str | None = None,
    policy_secret: str | None = None,
) -> FastAPI:
    cfg = load_config(config_path)
    db = Database(db_path or PROJECT_ROOT / "data" / "ransomguard.db")
    models = ModelBundle()
    replay = ReplayEngine(cfg, db, models, data_path)
    response = ResponseEngine(cfg)
    security = SecurityManager(db, secret=auth_secret)
    try:
        policy_engine: PolicyEngine | None = PolicyEngine()
    except FileNotFoundError:
        policy_engine = None

    live_collector = None
    try:
        from src.runtime.risk_engine import RiskEngine

        live_collector = LiveCollector(cfg, db, RiskEngine(cfg, models))
    except LiveCollectorError:
        live_collector = None

    app = FastAPI(title="RansomGuard X API", version="0.2.0")
    app.state.db = db
    app.state.replay = replay
    app.state.response = response
    app.state.live_collector = live_collector
    app.state.security = security
    app.state.policy_engine = policy_engine
    app.state.policy_secret = policy_secret or security.secret.decode("utf-8", errors="ignore")
    app.state.min_policy_counter = int(cfg.get("security", {}).get("min_policy_counter", 1))

    def _require_actor(
        authorization: str | None,
        x_api_token: str | None,
        allowed_roles: set[str],
        *,
        require_mfa: bool = False,
    ) -> dict[str, Any]:
        try:
            return security.authorize_request(
                authorization,
                x_api_token=x_api_token,
                allowed_roles=allowed_roles,
                require_mfa=require_mfa,
            )
        except SecurityError as exc:
            msg = str(exc)
            code = 403 if ("not authorized" in msg.lower() or "mfa" in msg.lower()) else 401
            raise HTTPException(status_code=code, detail=msg) from exc

    @app.post("/auth/token")
    def issue_auth_token(request: AuthTokenRequest) -> dict[str, Any]:
        try:
            actor = security.authenticate_user(
                request.username, request.password, mfa_code=request.mfa_code
            )
        except SecurityError as exc:
            db.append_audit(
                request.username, "Anonymous", "auth.login", "api", "DENIED", {"reason": str(exc)}
            )
            raise HTTPException(status_code=401, detail=str(exc)) from exc
        token = security.issue_token(
            actor["username"], actor["role"], mfa_verified=actor["mfa_verified"]
        )
        db.append_audit(
            actor["username"],
            actor["role"],
            "auth.login",
            "api",
            "SUCCESS",
            {"mfa_verified": actor["mfa_verified"]},
        )
        return {
            "access_token": token,
            "token_type": "bearer",
            "role": actor["role"],
            "mfa_verified": actor["mfa_verified"],
        }

    @app.get("/state")
    def state(source: str | None = Query(default=None, pattern="^(REPLAY|LIVE)$")) -> dict[str, Any]:
        replay_status = replay.status()
        live_status = (
            live_collector.status()
            if live_collector is not None and hasattr(live_collector, "status")
            else {"status": "unavailable"}
        )
        return {
            "source_filter": source,
            "latest": db.latest_window(source=source),
            "assets": db.top_assets(source=source),
            "active_incidents": db.active_incidents(source=source),
            "unacknowledged_critical": db.unacknowledged_critical_incidents(),
            "replay": replay_status,
            "live": live_status,
            "response": {"mode": "DRY_RUN" if response.dry_run else "EXECUTED"},
            "model": {
                "median_lead_time_s": models.meta.get("median_lead_time_s"),
                "features": models.features,
                "feature_schema_version": models.meta.get("feature_schema_version"),
                "explanation_method": models.meta.get("explanation_method"),
            },
            "audit": db.verify_audit_chain(),
        }

    @app.get("/history")
    def history(
        n: int = Query(default=300, ge=1, le=5000),
        source: str | None = Query(default=None, pattern="^(REPLAY|LIVE)$"),
    ) -> list[dict[str, Any]]:
        return db.history(n, source=source)

    @app.get("/traces")
    def traces() -> list[dict[str, Any]]:
        return replay.traces()

    @app.get("/incidents")
    def incidents(source: str | None = Query(default=None, pattern="^(REPLAY|LIVE)$")) -> list[dict[str, Any]]:
        return db.incidents(source=source)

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

    @app.get("/incidents/{incident_id}/targets")
    def incident_targets(incident_id: int) -> dict[str, Any]:
        inc = db.incident(incident_id)
        if inc is None:
            raise HTTPException(status_code=404, detail="Incident not found")
        ev_rows = db.incident_evidence(incident_id)
        policy_eval = (
            policy_engine.evaluate_incident(
                {
                    "risk": inc["peak_risk"],
                    "state": "Critical" if inc.get("first_critical_ts") else "High",
                    "features_available": True,
                    "feature_status": {},
                    "evidence_families": {
                        "independent_family_count": len(
                            {row["evidence_family"] for row in ev_rows}
                        )
                    },
                    "attribution_class": "UNKNOWN",
                }
            )
            if policy_engine is not None
            else None
        )
        return {
            "incident_id": incident_id,
            "source": inc["source"],
            "targets": ev_rows,
            "policy_preview": policy_eval,
        }

    @app.post("/incidents/{incident_id}/acknowledge")
    def acknowledge_incident(
        incident_id: int,
        authorization: str | None = Header(default=None),
        x_api_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        actor = _require_actor(authorization, x_api_token, {"Analyst", "Responder", "Administrator"})
        if db.incident(incident_id) is None:
            raise HTTPException(status_code=404, detail="Incident not found")
        db.acknowledge_incident(incident_id, actor["username"])
        db.append_audit(
            actor["username"],
            actor["role"],
            "incident.acknowledge",
            f"incident:{incident_id}",
            "SUCCESS",
        )
        return {"incident_id": incident_id, "acknowledged": True, "acknowledged_by": actor["username"]}

    @app.websocket("/ws")
    async def websocket(websocket: WebSocket, token: str | None = Query(default=None)) -> None:
        header_auth = websocket.headers.get("authorization")
        raw_token = token
        if header_auth and header_auth.lower().startswith("bearer "):
            raw_token = header_auth[7:].strip()
        try:
            security.verify_token(raw_token)
        except SecurityError:
            await websocket.close(code=1008)
            return

        await websocket.accept()
        last_id: int | None = None
        try:
            while True:
                latest = db.latest_window()
                current_id = latest.get("id") if latest else None
                if latest is not None and current_id != last_id:
                    await websocket.send_json(
                        {
                            "type": "window",
                            "window": latest,
                            "active_incidents": db.active_incidents(),
                        }
                    )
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
    def isolate(
        request: ResponseRequest,
        authorization: str | None = Header(default=None),
        x_api_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        actor = _require_actor(
            authorization,
            x_api_token,
            RESPONSE_ROLES,
            require_mfa=bool(request.live_response),
        )
        # P-09 & RGX-S2: Reject raw caller-supplied filesystem paths or PIDs.
        if request.paths or request.pid is not None:
            db.append_audit(
                actor["username"],
                actor["role"],
                "response.isolate",
                f"incident:{request.incident_id}",
                "REJECTED_RAW_TARGET",
            )
            raise HTTPException(
                status_code=400,
                detail="Raw caller-supplied paths and PIDs are rejected; use server-resolved incident evidence targets (P-09/RGX-S2).",
            )

        incident_id = request.incident_id
        inc = db.incident(incident_id)
        if inc is None:
            raise HTTPException(status_code=404, detail="Incident not found")

        if inc["source"] == "REPLAY":
            action_id = db.add_action(
                incident_id,
                inc["opened_ts"],
                "isolate",
                f"trace {inc['trace_id']}",
                "SIMULATED",
                "Replay containment recorded; trace risk unchanged",
                True,
                approver=actor["username"],
            )
            db.append_audit(
                actor["username"],
                actor["role"],
                "response.isolate",
                f"incident:{incident_id}",
                "SIMULATED",
            )
            return {"action_id": action_id, "mode": "SIMULATED", "approver": actor["username"]}

        # Resolve targets server-side from recorded DB evidence (RGX-S2)
        ev_rows = db.incident_evidence(incident_id)
        if request.target_ids:
            wanted = set(request.target_ids)
            ev_rows = [row for row in ev_rows if row["id"] in wanted]
        resolved_paths = [row["target_path"] for row in ev_rows if row.get("target_path")]
        resolved_pids = [int(row["pid"]) for row in ev_rows if row.get("pid") is not None]

        if not request.live_response:
            try:
                manifest = response.quarantine_files(
                    resolved_paths,
                    incident_id,
                    authorizer=actor["username"],
                    live_response=False,
                )
            except ResponseError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            action_id = db.add_action(
                incident_id,
                time.time(),
                "isolate",
                json.dumps({"paths": resolved_paths, "target_ids": [r["id"] for r in ev_rows]}),
                "DRY_RUN",
                "Dry-run containment prepared",
                True,
                manifest.get("manifest_path") or None,
                approver=actor["username"],
            )
            db.append_audit(
                actor["username"],
                actor["role"],
                "response.isolate",
                f"incident:{incident_id}",
                "DRY_RUN",
                {"targets": len(resolved_paths)},
            )
            return {
                "action_id": action_id,
                "mode": "DRY_RUN",
                "manifest": manifest,
                "approver": actor["username"],
            }

        if not resolved_paths and not resolved_pids:
            raise HTTPException(
                status_code=400,
                detail="No server-resolved targets found in incident evidence for live isolation",
            )
        try:
            manifest = (
                response.quarantine_files(
                    resolved_paths,
                    incident_id,
                    authorizer=actor["username"],
                    live_response=True,
                )
                if resolved_paths
                else None
            )
            process = (
                response.suspend_process(
                    resolved_pids[0],
                    incident_id=str(incident_id),
                    live_response=True,
                )
                if resolved_pids
                else None
            )
        except ResponseError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

        manifest_path = manifest.get("manifest_path") if manifest else None
        action_id = db.add_action(
            incident_id,
            time.time(),
            "isolate",
            json.dumps({"paths": resolved_paths, "pids": resolved_pids}),
            "EXECUTED",
            "Containment completed",
            True,
            manifest_path or None,
            approver=actor["username"],
        )
        db.append_audit(
            actor["username"],
            actor["role"],
            "response.isolate",
            f"incident:{incident_id}",
            "EXECUTED",
            {"paths": len(resolved_paths), "pids": len(resolved_pids)},
        )
        return {
            "action_id": action_id,
            "mode": "EXECUTED",
            "manifest": manifest,
            "process": process,
            "approver": actor["username"],
        }

    @app.post("/incidents/{incident_id}/isolate")
    def isolate_legacy(
        incident_id: int,
        authorization: str | None = Header(default=None),
        x_api_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        return isolate(
            ResponseRequest(incident_id=incident_id),
            authorization=authorization,
            x_api_token=x_api_token,
        )

    @app.post("/response/release")
    def release(
        request: ResponseRequest,
        authorization: str | None = Header(default=None),
        x_api_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        actor = _require_actor(authorization, x_api_token, RESPONSE_ROLES)
        inc = db.incident(request.incident_id)
        if inc is None:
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
        mode = "SIMULATED" if inc["source"] == "REPLAY" else "EXECUTED"
        action_id = db.add_action(
            request.incident_id,
            time.time(),
            "release",
            f"incident:{request.incident_id}",
            mode,
            "Containment released and incident closed",
            True,
            approver=actor["username"],
        )
        db.append_audit(
            actor["username"],
            actor["role"],
            "response.release",
            f"incident:{request.incident_id}",
            mode,
        )
        return {
            "action_id": action_id,
            "released": released,
            "status": "CLOSED",
            "approver": actor["username"],
        }

    @app.post("/live/start")
    def live_start(
        authorization: str | None = Header(default=None),
        x_api_token: str | None = Header(default=None),
    ) -> dict[str, str]:
        actor = _require_actor(authorization, x_api_token, RESPONSE_ROLES)
        if live_collector is None:
            raise HTTPException(status_code=503, detail="Live collector dependencies are unavailable")
        live_collector.start()
        db.append_audit(actor["username"], actor["role"], "live.start", "collector", "SUCCESS")
        return {"status": "running"}

    @app.post("/live/stop")
    def live_stop(
        authorization: str | None = Header(default=None),
        x_api_token: str | None = Header(default=None),
    ) -> dict[str, str]:
        actor = _require_actor(authorization, x_api_token, RESPONSE_ROLES)
        if live_collector is not None:
            live_collector.stop()
        db.append_audit(actor["username"], actor["role"], "live.stop", "collector", "SUCCESS")
        return {"status": "stopped"}

    # --- Phase 1-5 Platform, Audit, Policy Integrity & Multi-Host API ---

    @app.get("/api/v1/audit")
    def get_audit_logs(
        limit: int = Query(default=200, ge=1, le=5000),
        authorization: str | None = Header(default=None),
        x_api_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        _require_actor(authorization, x_api_token, VALID_ROLES)
        return {"chain": db.verify_audit_chain(), "entries": db.audit_logs(limit)}

    @app.post("/api/v1/policies/verify")
    def verify_signed_policy(
        request: PolicyVerifyRequest,
        authorization: str | None = Header(default=None),
        x_api_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        actor = _require_actor(authorization, x_api_token, ADMIN_ROLES, require_mfa=True)
        try:
            counter = verify_policy_bundle(
                request.policy,
                app.state.policy_secret,
                min_anti_rollback_counter=app.state.min_policy_counter,
            )
        except SigningError as exc:
            db.append_audit(
                actor["username"],
                actor["role"],
                "policy.verify",
                str(request.policy.get("policy_contract_version", "unknown")),
                "REJECTED",
                {"reason": str(exc)},
            )
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        app.state.min_policy_counter = max(app.state.min_policy_counter, counter)
        db.append_audit(
            actor["username"],
            actor["role"],
            "policy.verify",
            str(request.policy.get("policy_contract_version", "1.0.0")),
            "ACCEPTED",
            {"anti_rollback_counter": counter},
        )
        return {"verified": True, "anti_rollback_counter": counter}

    @app.get("/api/v1/endpoints")
    def list_endpoints(
        authorization: str | None = Header(default=None),
        x_api_token: str | None = Header(default=None),
    ) -> list[dict[str, Any]]:
        _require_actor(authorization, x_api_token, VALID_ROLES)
        return db.endpoints()

    @app.post("/api/v1/endpoints/enroll")
    def enroll_endpoint(
        request: EndpointEnrollRequest,
        authorization: str | None = Header(default=None),
        x_api_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        actor = _require_actor(authorization, x_api_token, ADMIN_ROLES)
        secret_hash = security.hash_device_secret(request.device_secret)
        db.register_endpoint(
            request.endpoint_id,
            request.host_id,
            secret_hash,
            policy_version=request.policy_version,
        )
        db.append_audit(
            actor["username"],
            actor["role"],
            "endpoint.enroll",
            request.endpoint_id,
            "SUCCESS",
        )
        return {"endpoint_id": request.endpoint_id, "status": "ENROLLED"}

    @app.post("/api/v1/endpoints/{endpoint_id}/heartbeat")
    def endpoint_heartbeat(
        endpoint_id: str, request: EndpointHeartbeatRequest
    ) -> dict[str, Any]:
        try:
            security.verify_endpoint_credentials(endpoint_id, request.device_secret)
        except SecurityError as exc:
            raise HTTPException(status_code=401, detail=str(exc)) from exc
        db.record_heartbeat(endpoint_id, collector_health=request.collector_health)
        return {"endpoint_id": endpoint_id, "collector_health": request.collector_health}

    @app.post("/api/v1/endpoints/check-health")
    def check_endpoints_health(
        max_age_seconds: float = Query(default=60.0, gt=0.0),
        authorization: str | None = Header(default=None),
        x_api_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        _require_actor(authorization, x_api_token, VALID_ROLES)
        stale = db.detect_stale_endpoints(max_age_seconds=max_age_seconds)
        return {"max_age_seconds": float(max_age_seconds), "stale_count": len(stale), "stale_endpoints": stale}

    @app.post("/api/v1/endpoints/{endpoint_id}/revoke")
    def revoke_endpoint(
        endpoint_id: str,
        authorization: str | None = Header(default=None),
        x_api_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        actor = _require_actor(authorization, x_api_token, ADMIN_ROLES)
        db.revoke_endpoint(endpoint_id)
        db.append_audit(
            actor["username"],
            actor["role"],
            "endpoint.revoke",
            endpoint_id,
            "REVOKED",
        )
        return {"endpoint_id": endpoint_id, "status": "REVOKED"}

    @app.post("/api/v1/telemetry/ingest")
    def ingest_telemetry(request: TelemetryIngestRequest) -> dict[str, Any]:
        try:
            security.verify_endpoint_credentials(request.endpoint_id, request.device_secret)
        except SecurityError as exc:
            raise HTTPException(status_code=401, detail=str(exc)) from exc
        valid_events = [
            ev
            for ev in request.events
            if isinstance(ev, dict) and "event_id" in ev and "event_time" in ev
        ]
        summary = db.add_events_batch(valid_events)
        return {"endpoint_id": request.endpoint_id, **summary}

    @app.get("/api/v1/events")
    def list_events(
        limit: int = Query(default=200, ge=1, le=5000),
        incident_id: int | None = Query(default=None, ge=1),
        authorization: str | None = Header(default=None),
        x_api_token: str | None = Header(default=None),
    ) -> list[dict[str, Any]]:
        _require_actor(authorization, x_api_token, VALID_ROLES)
        return db.events(limit=limit, incident_id=incident_id)

    @app.get("/api/v1/processes")
    def list_processes(
        limit: int = Query(default=100, ge=1, le=2000),
        authorization: str | None = Header(default=None),
        x_api_token: str | None = Header(default=None),
    ) -> list[dict[str, Any]]:
        _require_actor(authorization, x_api_token, VALID_ROLES)
        return db.processes(limit=limit)

    @app.get("/api/v1/incidents/{incident_id}/evidence")
    def list_incident_evidence(
        incident_id: int,
        authorization: str | None = Header(default=None),
        x_api_token: str | None = Header(default=None),
    ) -> list[dict[str, Any]]:
        _require_actor(authorization, x_api_token, VALID_ROLES)
        if db.incident(incident_id) is None:
            raise HTTPException(status_code=404, detail="Incident not found")
        return db.incident_evidence(incident_id)

    @app.post("/api/v1/audit/forward")
    def forward_audit_head(request: AuditForwardRequest) -> dict[str, Any]:
        try:
            security.verify_endpoint_credentials(request.endpoint_id, request.device_secret)
        except SecurityError as exc:
            raise HTTPException(status_code=401, detail=str(exc)) from exc
        return db.record_forwarded_audit_head(
            request.endpoint_id, request.head_hash, request.entry_count
        )

    @app.get("/api/v1/audit/forwarding")
    def list_audit_forwarding(
        limit: int = Query(default=50, ge=1, le=1000),
        authorization: str | None = Header(default=None),
        x_api_token: str | None = Header(default=None),
    ) -> list[dict[str, Any]]:
        _require_actor(authorization, x_api_token, VALID_ROLES)
        return db.audit_forwarding_status(limit=limit)

    @app.post("/api/v1/policies/publish")
    def publish_signed_policy(
        request: PolicyVerifyRequest,
        authorization: str | None = Header(default=None),
        x_api_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        actor = _require_actor(authorization, x_api_token, ADMIN_ROLES, require_mfa=True)
        try:
            counter = verify_policy_bundle(
                request.policy,
                app.state.policy_secret,
                min_anti_rollback_counter=app.state.min_policy_counter,
            )
        except SigningError as exc:
            db.append_audit(
                actor["username"],
                actor["role"],
                "policy.publish",
                str(request.policy.get("policy_contract_version", "unknown")),
                "REJECTED",
                {"reason": str(exc)},
            )
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        app.state.min_policy_counter = max(app.state.min_policy_counter, counter)
        dist = db.publish_signed_policy(request.policy, actor["username"])
        db.append_audit(
            actor["username"],
            actor["role"],
            "policy.publish",
            dist["policy_version"],
            "PUBLISHED",
            {"anti_rollback_counter": counter, "dist_id": dist["id"]},
        )
        return dist

    @app.get("/api/v1/policies/latest")
    def get_latest_policy(
        endpoint_id: str | None = Query(default=None),
        device_secret: str | None = Header(default=None, alias="X-Device-Secret"),
        authorization: str | None = Header(default=None),
        x_api_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        if endpoint_id is not None and device_secret is not None:
            try:
                security.verify_endpoint_credentials(endpoint_id, device_secret)
            except SecurityError as exc:
                raise HTTPException(status_code=401, detail=str(exc)) from exc
        else:
            _require_actor(authorization, x_api_token, VALID_ROLES)
        latest = db.latest_signed_policy()
        if latest is None:
            raise HTTPException(status_code=404, detail="No signed policy published yet")
        return latest

    @app.post("/api/v1/retention/purge")
    def purge_retention(
        request: RetentionPurgeRequest,
        authorization: str | None = Header(default=None),
        x_api_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        actor = _require_actor(authorization, x_api_token, ADMIN_ROLES)
        stats = db.purge_expired_telemetry(request.retention_days)
        db.append_audit(
            actor["username"],
            actor["role"],
            "retention.purge",
            "telemetry",
            "EXECUTED",
            {"retention_days": request.retention_days, **stats},
        )
        return stats

    return app


app = create_app()
