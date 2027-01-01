from __future__ import annotations

import hashlib
import json
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any


VALID_SOURCES = {"REPLAY", "LIVE"}

SCHEMA = """
CREATE TABLE IF NOT EXISTS windows(
  id INTEGER PRIMARY KEY, ts REAL NOT NULL, source TEXT NOT NULL,
  trace_id TEXT, entity TEXT, raw REAL NOT NULL, risk REAL NOT NULL,
  state TEXT NOT NULL, trajectory TEXT NOT NULL, slope REAL NOT NULL,
  stage TEXT NOT NULL, stage_probs TEXT NOT NULL, explanation TEXT NOT NULL,
  feature_status TEXT, evidence_families TEXT, explanation_meta TEXT
);
CREATE TABLE IF NOT EXISTS assets(
  id INTEGER PRIMARY KEY, ts REAL NOT NULL, source TEXT NOT NULL,
  trace_id TEXT, asset TEXT NOT NULL, score REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS incidents(
  id INTEGER PRIMARY KEY, opened_ts REAL NOT NULL, closed_ts REAL,
  source TEXT NOT NULL, trace_id TEXT, peak_risk REAL NOT NULL,
  first_high_ts REAL, first_critical_ts REAL, stage_at_action TEXT,
  status TEXT NOT NULL, acknowledged INTEGER NOT NULL DEFAULT 0,
  acknowledged_by TEXT, acknowledged_ts REAL,
  endpoint_id TEXT NOT NULL DEFAULT 'local-endpoint'
);
CREATE TABLE IF NOT EXISTS actions(
  id INTEGER PRIMARY KEY, incident_id INTEGER, ts REAL NOT NULL,
  kind TEXT NOT NULL, target TEXT NOT NULL, mode TEXT NOT NULL,
  result TEXT NOT NULL, reversible INTEGER NOT NULL, manifest_path TEXT,
  approver TEXT, action_hash TEXT
);
CREATE TABLE IF NOT EXISTS events(
  id INTEGER PRIMARY KEY,
  event_id TEXT UNIQUE NOT NULL,
  schema_version TEXT NOT NULL,
  event_time REAL NOT NULL,
  ingestion_time REAL NOT NULL,
  endpoint_id TEXT NOT NULL,
  host_id TEXT NOT NULL,
  event_type TEXT NOT NULL,
  source_adapter TEXT NOT NULL,
  priority_class TEXT NOT NULL,
  attribution_class TEXT NOT NULL,
  attribution_confidence REAL NOT NULL,
  collector_health TEXT NOT NULL,
  incident_id INTEGER,
  payload_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS processes(
  id INTEGER PRIMARY KEY,
  process_instance_id TEXT UNIQUE NOT NULL,
  pid INTEGER NOT NULL,
  create_time REAL NOT NULL,
  name TEXT NOT NULL,
  exe TEXT,
  sha256 TEXT,
  signer TEXT,
  attribution_class TEXT NOT NULL DEFAULT 'UNKNOWN',
  last_seen_ts REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS evidence(
  id INTEGER PRIMARY KEY,
  incident_id INTEGER NOT NULL,
  ts REAL NOT NULL,
  kind TEXT NOT NULL,
  target_type TEXT NOT NULL,
  target_path TEXT,
  pid INTEGER,
  process_instance_id TEXT,
  sha256 TEXT,
  evidence_family TEXT NOT NULL,
  detail_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY,
  username TEXT UNIQUE NOT NULL,
  role TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  mfa_secret TEXT,
  active INTEGER NOT NULL DEFAULT 1,
  created_ts REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_log(
  id INTEGER PRIMARY KEY,
  ts REAL NOT NULL,
  actor TEXT NOT NULL,
  role TEXT NOT NULL,
  action TEXT NOT NULL,
  resource TEXT NOT NULL,
  outcome TEXT NOT NULL,
  detail_json TEXT NOT NULL,
  prev_hash TEXT NOT NULL,
  entry_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS endpoints(
  id INTEGER PRIMARY KEY,
  endpoint_id TEXT UNIQUE NOT NULL,
  host_id TEXT NOT NULL,
  device_secret_hash TEXT NOT NULL,
  policy_version TEXT,
  last_heartbeat_ts REAL,
  collector_health TEXT NOT NULL DEFAULT 'UNKNOWN',
  status TEXT NOT NULL DEFAULT 'ENROLLED',
  enrolled_ts REAL NOT NULL,
  revoked_ts REAL
);
CREATE TABLE IF NOT EXISTS audit_forwarding(
  id INTEGER PRIMARY KEY,
  source_endpoint TEXT NOT NULL,
  head_hash TEXT NOT NULL,
  entry_count INTEGER NOT NULL,
  forwarded_ts REAL NOT NULL,
  verified INTEGER NOT NULL,
  alert_reason TEXT
);
CREATE TABLE IF NOT EXISTS policy_distributions(
  id INTEGER PRIMARY KEY,
  policy_version TEXT NOT NULL,
  anti_rollback_counter INTEGER NOT NULL,
  policy_json TEXT NOT NULL,
  published_by TEXT NOT NULL,
  published_ts REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_windows_source_id ON windows(source, id);
CREATE INDEX IF NOT EXISTS idx_incidents_source_status ON incidents(source, status);
CREATE INDEX IF NOT EXISTS idx_evidence_incident ON evidence(incident_id);
CREATE INDEX IF NOT EXISTS idx_events_time ON events(event_time);
CREATE TRIGGER IF NOT EXISTS trg_audit_no_update BEFORE UPDATE ON audit_log
BEGIN
  SELECT RAISE(ABORT, 'audit_log is append-only');
END;
CREATE TRIGGER IF NOT EXISTS trg_audit_no_delete BEFORE DELETE ON audit_log
BEGIN
  SELECT RAISE(ABORT, 'audit_log is append-only');
END;
CREATE TRIGGER IF NOT EXISTS trg_actions_no_update BEFORE UPDATE ON actions
BEGIN
  SELECT RAISE(ABORT, 'actions table is immutable');
END;
CREATE TRIGGER IF NOT EXISTS trg_actions_no_delete BEFORE DELETE ON actions
BEGIN
  SELECT RAISE(ABORT, 'actions table is immutable');
END;
"""


def _validate_source(source: str | None) -> str | None:
    if source is None:
        return None
    normalized = source.strip().upper()
    if normalized not in VALID_SOURCES:
        raise ValueError(f"Unsupported data source filter: {source!r}")
    return normalized


def _compute_audit_hash(
    ts: float,
    actor: str,
    role: str,
    action: str,
    resource: str,
    outcome: str,
    detail_json: str,
    prev_hash: str,
) -> str:
    payload = json.dumps(
        {
            "ts": round(float(ts), 6),
            "actor": actor,
            "role": role,
            "action": action,
            "resource": resource,
            "outcome": outcome,
            "detail_json": detail_json,
            "prev_hash": prev_hash,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class Database:
    """SQLite persistence layer with REPLAY/LIVE separation and P-21 additive schema."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as connection:
            connection.executescript(SCHEMA)
            self._run_migrations(connection)
            connection.execute("PRAGMA journal_mode=WAL")

    @staticmethod
    def _ensure_columns(
        connection: sqlite3.Connection, table: str, columns: dict[str, str]
    ) -> None:
        existing = {
            row["name"]
            for row in connection.execute(f"PRAGMA table_info({table})").fetchall()
        }
        for col_name, ddl in columns.items():
            if col_name not in existing:
                connection.execute(f"ALTER TABLE {table} ADD COLUMN {col_name} {ddl}")

    def _run_migrations(self, connection: sqlite3.Connection) -> None:
        """Apply additive column migrations cleanly on existing prototype DBs (P-21)."""
        self._ensure_columns(
            connection,
            "windows",
            {
                "feature_status": "TEXT",
                "evidence_families": "TEXT",
                "explanation_meta": "TEXT",
            },
        )
        self._ensure_columns(
            connection,
            "incidents",
            {
                "acknowledged": "INTEGER NOT NULL DEFAULT 0",
                "acknowledged_by": "TEXT",
                "acknowledged_ts": "REAL",
                "endpoint_id": "TEXT NOT NULL DEFAULT 'local-endpoint'",
            },
        )
        self._ensure_columns(
            connection,
            "actions",
            {
                "approver": "TEXT",
                "action_hash": "TEXT",
            },
        )

    @contextmanager
    def connect(self):
        connection = sqlite3.connect(self.path, timeout=10)
        connection.row_factory = sqlite3.Row
        try:
            yield connection
            connection.commit()
        finally:
            connection.close()

    def add_window(self, window: dict[str, Any]) -> int:
        feature_status = (
            json.dumps(window["feature_status"])
            if window.get("feature_status") is not None
            else None
        )
        evidence_families = (
            json.dumps(window["evidence_families"])
            if window.get("evidence_families") is not None
            else None
        )
        explanation_meta = (
            json.dumps(window["explanation_meta"])
            if window.get("explanation_meta") is not None
            else None
        )
        with self.connect() as connection:
            cursor = connection.execute(
                """
                INSERT INTO windows
                (ts, source, trace_id, entity, raw, risk, state, trajectory,
                 slope, stage, stage_probs, explanation, feature_status,
                 evidence_families, explanation_meta)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    window["ts"],
                    window["source"],
                    window.get("trace_id"),
                    window.get("entity"),
                    window["raw"],
                    window["risk"],
                    window["state"],
                    window["trajectory"],
                    window["slope"],
                    window["stage"],
                    json.dumps(window["stage_probs"]),
                    json.dumps(window["explanation"]),
                    feature_status,
                    evidence_families,
                    explanation_meta,
                ),
            )
            return int(cursor.lastrowid)

    def add_asset(
        self,
        ts: float,
        source: str,
        trace_id: str | None,
        asset: str,
        score: float,
    ) -> None:
        with self.connect() as connection:
            connection.execute(
                "INSERT INTO assets(ts, source, trace_id, asset, score) VALUES (?, ?, ?, ?, ?)",
                (ts, source, trace_id, asset, score),
            )

    def open_incident(
        self,
        ts: float,
        source: str,
        trace_id: str | None,
        risk: float,
        state: str,
        stage: str,
        endpoint_id: str = "local-endpoint",
    ) -> int:
        with self.connect() as connection:
            existing = connection.execute(
                """
                SELECT id FROM incidents
                WHERE status = 'OPEN' AND source = ?
                  AND (trace_id = ? OR (trace_id IS NULL AND ? IS NULL))
                ORDER BY id DESC LIMIT 1
                """,
                (source, trace_id, trace_id),
            ).fetchone()
            if existing:
                return int(existing["id"])
            cursor = connection.execute(
                """
                INSERT INTO incidents
                (opened_ts, source, trace_id, peak_risk, first_high_ts,
                 first_critical_ts, stage_at_action, status, endpoint_id)
                VALUES (?, ?, ?, ?, ?, ?, ?, 'OPEN', ?)
                """,
                (
                    ts,
                    source,
                    trace_id,
                    risk,
                    ts if state in {"High", "Critical"} else None,
                    ts if state == "Critical" else None,
                    stage,
                    endpoint_id,
                ),
            )
            return int(cursor.lastrowid)

    def update_incident(
        self, incident_id: int, ts: float, risk: float, state: str, stage: str
    ) -> None:
        with self.connect() as connection:
            connection.execute(
                """
                UPDATE incidents
                SET peak_risk = MAX(peak_risk, ?),
                    first_high_ts = COALESCE(first_high_ts,
                      CASE WHEN ? IN ('High', 'Critical') THEN ? END),
                    first_critical_ts = COALESCE(first_critical_ts,
                      CASE WHEN ? = 'Critical' THEN ? END),
                    stage_at_action = ?
                WHERE id = ? AND status = 'OPEN'
                """,
                (risk, state, ts, state, ts, stage, incident_id),
            )

    def acknowledge_incident(self, incident_id: int, actor: str, ts: float | None = None) -> None:
        now_ts = time.time() if ts is None else ts
        with self.connect() as connection:
            connection.execute(
                """
                UPDATE incidents
                SET acknowledged = 1, acknowledged_by = ?, acknowledged_ts = ?
                WHERE id = ?
                """,
                (actor, now_ts, incident_id),
            )

    def close_incident(self, incident_id: int, ts: float, status: str = "CLOSED") -> None:
        with self.connect() as connection:
            connection.execute(
                "UPDATE incidents SET closed_ts = ?, status = ? WHERE id = ?",
                (ts, status, incident_id),
            )

    def add_action(
        self,
        incident_id: int | None,
        ts: float,
        kind: str,
        target: str,
        mode: str,
        result: str,
        reversible: bool,
        manifest_path: str | None = None,
        approver: str | None = None,
    ) -> int:
        action_hash = hashlib.sha256(
            json.dumps(
                {
                    "incident_id": incident_id,
                    "ts": round(float(ts), 6),
                    "kind": kind,
                    "target": target,
                    "mode": mode,
                    "result": result,
                    "approver": approver,
                },
                sort_keys=True,
            ).encode("utf-8")
        ).hexdigest()
        with self.connect() as connection:
            cursor = connection.execute(
                """
                INSERT INTO actions
                (incident_id, ts, kind, target, mode, result, reversible,
                 manifest_path, approver, action_hash)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    incident_id,
                    ts,
                    kind,
                    target,
                    mode,
                    result,
                    int(reversible),
                    manifest_path,
                    approver,
                    action_hash,
                ),
            )
            return int(cursor.lastrowid)

    def latest_window(self, source: str | None = None) -> dict[str, Any] | None:
        src = _validate_source(source)
        with self.connect() as connection:
            if src is None:
                row = connection.execute(
                    "SELECT * FROM windows ORDER BY id DESC LIMIT 1"
                ).fetchone()
            else:
                row = connection.execute(
                    "SELECT * FROM windows WHERE source = ? ORDER BY id DESC LIMIT 1",
                    (src,),
                ).fetchone()
        return self._decode_window(row) if row else None

    def history(self, limit: int = 300, source: str | None = None) -> list[dict[str, Any]]:
        src = _validate_source(source)
        limit = max(1, min(limit, 5000))
        with self.connect() as connection:
            if src is None:
                rows = connection.execute(
                    "SELECT * FROM windows ORDER BY id DESC LIMIT ?", (limit,)
                ).fetchall()
            else:
                rows = connection.execute(
                    "SELECT * FROM windows WHERE source = ? ORDER BY id DESC LIMIT ?",
                    (src, limit),
                ).fetchall()
        return [self._decode_window(row) for row in reversed(rows)]

    def top_assets(self, limit: int = 5, source: str | None = None) -> list[dict[str, Any]]:
        src = _validate_source(source)
        with self.connect() as connection:
            if src is None:
                rows = connection.execute(
                    """
                    SELECT asset, MAX(score) AS score, MAX(ts) AS ts
                    FROM assets GROUP BY asset ORDER BY score DESC LIMIT ?
                    """,
                    (limit,),
                ).fetchall()
            else:
                rows = connection.execute(
                    """
                    SELECT asset, MAX(score) AS score, MAX(ts) AS ts
                    FROM assets WHERE source = ? GROUP BY asset ORDER BY score DESC LIMIT ?
                    """,
                    (src, limit),
                ).fetchall()
        return [dict(row) for row in rows]

    def incidents(self, source: str | None = None) -> list[dict[str, Any]]:
        src = _validate_source(source)
        with self.connect() as connection:
            if src is None:
                rows = connection.execute(
                    "SELECT * FROM incidents ORDER BY opened_ts DESC"
                ).fetchall()
            else:
                rows = connection.execute(
                    "SELECT * FROM incidents WHERE source = ? ORDER BY opened_ts DESC",
                    (src,),
                ).fetchall()
        return [dict(row) for row in rows]

    def active_incidents(self, source: str | None = None) -> list[dict[str, Any]]:
        src = _validate_source(source)
        with self.connect() as connection:
            if src is None:
                rows = connection.execute(
                    "SELECT * FROM incidents WHERE status = 'OPEN' ORDER BY opened_ts DESC"
                ).fetchall()
            else:
                rows = connection.execute(
                    "SELECT * FROM incidents WHERE status = 'OPEN' AND source = ? ORDER BY opened_ts DESC",
                    (src,),
                ).fetchall()
        return [dict(row) for row in rows]

    def unacknowledged_critical_incidents(self) -> list[dict[str, Any]]:
        with self.connect() as connection:
            rows = connection.execute(
                """
                SELECT * FROM incidents
                WHERE status = 'OPEN' AND acknowledged = 0 AND first_critical_ts IS NOT NULL
                ORDER BY opened_ts DESC
                """
            ).fetchall()
        return [dict(row) for row in rows]

    def actions(self, incident_id: int | None = None) -> list[dict[str, Any]]:
        with self.connect() as connection:
            if incident_id is None:
                rows = connection.execute(
                    "SELECT * FROM actions ORDER BY ts DESC"
                ).fetchall()
            else:
                rows = connection.execute(
                    "SELECT * FROM actions WHERE incident_id = ? ORDER BY ts DESC",
                    (incident_id,),
                ).fetchall()
        return [dict(row) for row in rows]

    def incident(self, incident_id: int) -> dict[str, Any] | None:
        with self.connect() as connection:
            row = connection.execute(
                "SELECT * FROM incidents WHERE id = ?", (incident_id,)
            ).fetchone()
        return dict(row) if row else None

    def incident_timeline(self, incident_id: int) -> list[dict[str, Any]]:
        incident = self.incident(incident_id)
        if incident is None:
            return []
        events: list[dict[str, Any]] = []
        for field, label in (
            ("opened_ts", "incident_opened"),
            ("first_high_ts", "first_high"),
            ("first_critical_ts", "first_critical"),
            ("closed_ts", "incident_closed"),
        ):
            if incident.get(field) is not None:
                events.append({"event": label, "ts": incident[field]})
        with self.connect() as connection:
            actions = connection.execute(
                "SELECT ts, kind, mode, result, approver FROM actions WHERE incident_id = ? ORDER BY ts",
                (incident_id,),
            ).fetchall()
            evidence_rows = connection.execute(
                "SELECT ts, kind, target_type, target_path, pid, evidence_family FROM evidence WHERE incident_id = ? ORDER BY ts",
                (incident_id,),
            ).fetchall()
        events.extend(
            {
                "event": f"action:{row['kind']}",
                "ts": row["ts"],
                "mode": row["mode"],
                "result": row["result"],
                "approver": row["approver"],
            }
            for row in actions
        )
        events.extend(
            {
                "event": f"evidence:{row['kind']}",
                "ts": row["ts"],
                "target_type": row["target_type"],
                "target_path": row["target_path"],
                "pid": row["pid"],
                "evidence_family": row["evidence_family"],
            }
            for row in evidence_rows
        )
        events.sort(key=lambda item: item["ts"])
        return events

    # --- P-21 Event, Process & Evidence Store ---

    def add_event(
        self, event: dict[str, Any], incident_id: int | None = None
    ) -> int:
        payload_json = json.dumps(event, sort_keys=True)
        with self.connect() as connection:
            cursor = connection.execute(
                """
                INSERT OR IGNORE INTO events
                (event_id, schema_version, event_time, ingestion_time,
                 endpoint_id, host_id, event_type, source_adapter,
                 priority_class, attribution_class, attribution_confidence,
                 collector_health, incident_id, payload_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(event["event_id"]),
                    str(event.get("schema_version", "1.0")),
                    float(event["event_time"]),
                    float(event.get("ingestion_time", event["event_time"])),
                    str(event["endpoint_id"]),
                    str(event["host_id"]),
                    str(event["event_type"]),
                    str(event["source_adapter"]),
                    str(event.get("priority_class", "P1")),
                    str(event.get("attribution_class", "UNKNOWN")),
                    float(event.get("attribution_confidence", 0.0)),
                    str(event.get("collector_health", "HEALTHY")),
                    incident_id,
                    payload_json,
                ),
            )
            return int(cursor.lastrowid)

    def events(
        self, limit: int = 200, incident_id: int | None = None
    ) -> list[dict[str, Any]]:
        limit = max(1, min(limit, 5000))
        with self.connect() as connection:
            if incident_id is None:
                rows = connection.execute(
                    "SELECT * FROM events ORDER BY event_time DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            else:
                rows = connection.execute(
                    "SELECT * FROM events WHERE incident_id = ? ORDER BY event_time DESC LIMIT ?",
                    (incident_id, limit),
                ).fetchall()
        results = []
        for row in rows:
            item = dict(row)
            item["payload"] = json.loads(item.pop("payload_json"))
            results.append(item)
        return results

    def upsert_process(self, proc: dict[str, Any]) -> None:
        with self.connect() as connection:
            connection.execute(
                """
                INSERT INTO processes
                (process_instance_id, pid, create_time, name, exe, sha256, signer, attribution_class, last_seen_ts)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(process_instance_id) DO UPDATE SET
                    name = excluded.name,
                    exe = COALESCE(excluded.exe, processes.exe),
                    sha256 = COALESCE(excluded.sha256, processes.sha256),
                    signer = COALESCE(excluded.signer, processes.signer),
                    attribution_class = excluded.attribution_class,
                    last_seen_ts = MAX(processes.last_seen_ts, excluded.last_seen_ts)
                """,
                (
                    str(proc["process_instance_id"]),
                    int(proc["pid"]),
                    float(proc["create_time"]),
                    str(proc.get("name", "")),
                    proc.get("exe"),
                    proc.get("sha256"),
                    proc.get("signer"),
                    str(proc.get("attribution_class", "UNKNOWN")),
                    float(proc.get("last_seen_ts", time.time())),
                ),
            )

    def processes(self, limit: int = 100) -> list[dict[str, Any]]:
        limit = max(1, min(limit, 2000))
        with self.connect() as connection:
            rows = connection.execute(
                "SELECT * FROM processes ORDER BY last_seen_ts DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(row) for row in rows]

    def add_evidence(
        self,
        incident_id: int,
        kind: str,
        target_type: str,
        evidence_family: str,
        target_path: str | None = None,
        pid: int | None = None,
        process_instance_id: str | None = None,
        sha256: str | None = None,
        detail: dict[str, Any] | None = None,
        ts: float | None = None,
    ) -> int:
        now_ts = time.time() if ts is None else ts
        detail_json = json.dumps(detail or {}, sort_keys=True)
        with self.connect() as connection:
            cursor = connection.execute(
                """
                INSERT INTO evidence
                (incident_id, ts, kind, target_type, target_path, pid,
                 process_instance_id, sha256, evidence_family, detail_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    incident_id,
                    now_ts,
                    kind,
                    target_type,
                    target_path,
                    pid,
                    process_instance_id,
                    sha256,
                    evidence_family,
                    detail_json,
                ),
            )
            return int(cursor.lastrowid)

    def incident_evidence(self, incident_id: int) -> list[dict[str, Any]]:
        with self.connect() as connection:
            rows = connection.execute(
                "SELECT * FROM evidence WHERE incident_id = ? ORDER BY ts ASC",
                (incident_id,),
            ).fetchall()
        items = []
        for row in rows:
            item = dict(row)
            item["detail"] = json.loads(item.pop("detail_json"))
            items.append(item)
        return items

    # --- P-21 / RGX-S1 Users & Tamper-Evident Audit Chain (RGX-S3) ---

    def upsert_user(
        self,
        username: str,
        role: str,
        password_hash: str,
        mfa_secret: str | None = None,
        active: bool = True,
    ) -> None:
        with self.connect() as connection:
            connection.execute(
                """
                INSERT INTO users (username, role, password_hash, mfa_secret, active, created_ts)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(username) DO UPDATE SET
                    role = excluded.role,
                    password_hash = excluded.password_hash,
                    mfa_secret = COALESCE(excluded.mfa_secret, users.mfa_secret),
                    active = excluded.active
                """,
                (username, role, password_hash, mfa_secret, int(active), time.time()),
            )

    def get_user(self, username: str) -> dict[str, Any] | None:
        with self.connect() as connection:
            row = connection.execute(
                "SELECT * FROM users WHERE username = ?", (username,)
            ).fetchone()
        return dict(row) if row else None

    def users(self) -> list[dict[str, Any]]:
        with self.connect() as connection:
            rows = connection.execute(
                "SELECT id, username, role, active, created_ts FROM users ORDER BY username"
            ).fetchall()
        return [dict(row) for row in rows]

    def append_audit(
        self,
        actor: str,
        role: str,
        action: str,
        resource: str,
        outcome: str,
        detail: dict[str, Any] | None = None,
        ts: float | None = None,
    ) -> dict[str, Any]:
        now_ts = round(float(time.time() if ts is None else ts), 6)
        detail_json = json.dumps(detail or {}, sort_keys=True)
        with self.connect() as connection:
            last = connection.execute(
                "SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1"
            ).fetchone()
            prev_hash = str(last["entry_hash"]) if last else "GENESIS"
            entry_hash = _compute_audit_hash(
                now_ts, actor, role, action, resource, outcome, detail_json, prev_hash
            )
            cursor = connection.execute(
                """
                INSERT INTO audit_log
                (ts, actor, role, action, resource, outcome, detail_json, prev_hash, entry_hash)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    now_ts,
                    actor,
                    role,
                    action,
                    resource,
                    outcome,
                    detail_json,
                    prev_hash,
                    entry_hash,
                ),
            )
            return {
                "id": int(cursor.lastrowid),
                "ts": now_ts,
                "actor": actor,
                "role": role,
                "action": action,
                "resource": resource,
                "outcome": outcome,
                "prev_hash": prev_hash,
                "entry_hash": entry_hash,
            }

    def audit_logs(self, limit: int = 200) -> list[dict[str, Any]]:
        limit = max(1, min(limit, 5000))
        with self.connect() as connection:
            rows = connection.execute(
                "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        results = []
        for row in rows:
            item = dict(row)
            item["detail"] = json.loads(item.pop("detail_json"))
            results.append(item)
        return results

    def verify_audit_chain(self) -> dict[str, Any]:
        with self.connect() as connection:
            rows = connection.execute(
                "SELECT * FROM audit_log ORDER BY id ASC"
            ).fetchall()
        expected_prev = "GENESIS"
        for idx, row in enumerate(rows):
            if row["prev_hash"] != expected_prev:
                return {"valid": False, "entries": len(rows), "broken_at_id": row["id"], "index": idx}
            expected_hash = _compute_audit_hash(
                float(row["ts"]),
                row["actor"],
                row["role"],
                row["action"],
                row["resource"],
                row["outcome"],
                row["detail_json"],
                expected_prev,
            )
            if row["entry_hash"] != expected_hash:
                return {"valid": False, "entries": len(rows), "broken_at_id": row["id"], "index": idx}
            expected_prev = row["entry_hash"]
        return {"valid": True, "entries": len(rows), "head_hash": expected_prev}

    # --- Phase 5 Multi-Host Endpoint Registry ---

    def register_endpoint(
        self,
        endpoint_id: str,
        host_id: str,
        device_secret_hash: str,
        policy_version: str = "1.0.0",
    ) -> None:
        now_ts = time.time()
        with self.connect() as connection:
            connection.execute(
                """
                INSERT INTO endpoints
                (endpoint_id, host_id, device_secret_hash, policy_version, last_heartbeat_ts, collector_health, status, enrolled_ts)
                VALUES (?, ?, ?, ?, ?, 'HEALTHY', 'ENROLLED', ?)
                ON CONFLICT(endpoint_id) DO UPDATE SET
                    host_id = excluded.host_id,
                    device_secret_hash = excluded.device_secret_hash,
                    policy_version = excluded.policy_version,
                    status = 'ENROLLED',
                    revoked_ts = NULL
                """,
                (endpoint_id, host_id, device_secret_hash, policy_version, now_ts, now_ts),
            )

    def record_heartbeat(
        self, endpoint_id: str, collector_health: str = "HEALTHY", ts: float | None = None
    ) -> bool:
        now_ts = time.time() if ts is None else ts
        with self.connect() as connection:
            cursor = connection.execute(
                """
                UPDATE endpoints
                SET last_heartbeat_ts = ?, collector_health = ?
                WHERE endpoint_id = ? AND status = 'ENROLLED'
                """,
                (now_ts, collector_health, endpoint_id),
            )
            return cursor.rowcount > 0

    def detect_stale_endpoints(
        self, max_age_seconds: float = 60.0, now_ts: float | None = None
    ) -> list[dict[str, Any]]:
        """Flag ENROLLED endpoints whose heartbeat expired as STALE and log an audit alert."""
        cutoff = (time.time() if now_ts is None else float(now_ts)) - float(max_age_seconds)
        with self.connect() as connection:
            rows = connection.execute(
                """
                SELECT id, endpoint_id, host_id, last_heartbeat_ts, collector_health, status
                FROM endpoints
                WHERE status = 'ENROLLED' AND last_heartbeat_ts < ?
                ORDER BY endpoint_id
                """,
                (cutoff,),
            ).fetchall()
            stale = [dict(r) for r in rows]
            newly_stale = [r["endpoint_id"] for r in stale if r["collector_health"] != "STALE"]
            if newly_stale:
                connection.executemany(
                    "UPDATE endpoints SET collector_health = 'STALE' WHERE endpoint_id = ?",
                    [(eid,) for eid in newly_stale],
                )
        for eid in newly_stale:
            self.append_audit(
                "system",
                "Administrator",
                "endpoint.heartbeat_timeout",
                eid,
                "STALE",
                detail={"max_age_seconds": float(max_age_seconds), "cutoff_ts": cutoff},
                ts=now_ts,
            )
        for item in stale:
            item["collector_health"] = "STALE"
            item["tamper_suspected"] = True
        return stale

    def add_events_batch(
        self, events: list[dict[str, Any]], incident_id: int | None = None
    ) -> dict[str, int]:
        """Insert a batch idempotently on event_id while tracking accepted P0 events."""
        accepted = 0
        deduplicated = 0
        p0_accepted = 0
        with self.connect() as connection:
            for event in events:
                payload_json = json.dumps(event, sort_keys=True)
                prio = str(event.get("priority_class", "P1"))
                cursor = connection.execute(
                    """
                    INSERT OR IGNORE INTO events
                    (event_id, schema_version, event_time, ingestion_time,
                     endpoint_id, host_id, event_type, source_adapter,
                     priority_class, attribution_class, attribution_confidence,
                     collector_health, incident_id, payload_json)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        str(event["event_id"]),
                        str(event.get("schema_version", "1.0")),
                        float(event["event_time"]),
                        float(event.get("ingestion_time", event["event_time"])),
                        str(event["endpoint_id"]),
                        str(event["host_id"]),
                        str(event["event_type"]),
                        str(event["source_adapter"]),
                        prio,
                        str(event.get("attribution_class", "UNKNOWN")),
                        float(event.get("attribution_confidence", 0.0)),
                        str(event.get("collector_health", "HEALTHY")),
                        incident_id,
                        payload_json,
                    ),
                )
                if cursor.rowcount > 0:
                    accepted += 1
                    if prio == "P0":
                        p0_accepted += 1
                else:
                    deduplicated += 1
        return {
            "accepted": accepted,
            "deduplicated": deduplicated,
            "p0_accepted": p0_accepted,
        }

    def revoke_endpoint(self, endpoint_id: str) -> None:
        with self.connect() as connection:
            connection.execute(
                "UPDATE endpoints SET status = 'REVOKED', revoked_ts = ? WHERE endpoint_id = ?",
                (time.time(), endpoint_id),
            )

    def get_endpoint(self, endpoint_id: str) -> dict[str, Any] | None:
        with self.connect() as connection:
            row = connection.execute(
                "SELECT id, endpoint_id, host_id, device_secret_hash, policy_version, last_heartbeat_ts, collector_health, status, enrolled_ts, revoked_ts FROM endpoints WHERE endpoint_id = ?",
                (endpoint_id,),
            ).fetchone()
        return dict(row) if row else None

    def endpoints(self) -> list[dict[str, Any]]:
        with self.connect() as connection:
            rows = connection.execute(
                "SELECT id, endpoint_id, host_id, policy_version, last_heartbeat_ts, collector_health, status, enrolled_ts, revoked_ts FROM endpoints ORDER BY endpoint_id"
            ).fetchall()
        return [dict(row) for row in rows]

    # --- Off-Host Audit Forwarding, Policy Distribution & RGX-T6 Retention ---

    def record_forwarded_audit_head(
        self,
        source_endpoint: str,
        head_hash: str,
        entry_count: int,
        ts: float | None = None,
    ) -> dict[str, Any]:
        now_ts = time.time() if ts is None else ts
        verified = True
        alert_reason: str | None = None
        with self.connect() as connection:
            prev = connection.execute(
                """
                SELECT head_hash, entry_count
                FROM audit_forwarding
                WHERE source_endpoint = ?
                ORDER BY id DESC LIMIT 1
                """,
                (source_endpoint,),
            ).fetchone()
            if prev is not None:
                if int(entry_count) < int(prev["entry_count"]):
                    verified = False
                    alert_reason = "Audit chain truncated: entry_count decreased"
                elif int(entry_count) == int(prev["entry_count"]) and str(head_hash) != str(prev["head_hash"]):
                    verified = False
                    alert_reason = "Audit head mismatch at same entry_count"
            cursor = connection.execute(
                """
                INSERT INTO audit_forwarding
                (source_endpoint, head_hash, entry_count, forwarded_ts, verified, alert_reason)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (source_endpoint, head_hash, int(entry_count), now_ts, int(verified), alert_reason),
            )
            record_id = int(cursor.lastrowid)
        if not verified:
            self.append_audit(
                source_endpoint,
                "EndpointAgent",
                "audit.forward_alert",
                source_endpoint,
                "ALERT",
                {"reason": alert_reason, "head_hash": head_hash, "entry_count": entry_count},
            )
        return {
            "id": record_id,
            "source_endpoint": source_endpoint,
            "head_hash": head_hash,
            "entry_count": int(entry_count),
            "forwarded_ts": now_ts,
            "verified": verified,
            "alert_reason": alert_reason,
        }

    def audit_forwarding_status(self, limit: int = 50) -> list[dict[str, Any]]:
        limit = max(1, min(limit, 1000))
        with self.connect() as connection:
            rows = connection.execute(
                "SELECT * FROM audit_forwarding ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(row) for row in rows]

    def publish_signed_policy(
        self, policy: dict[str, Any], published_by: str, ts: float | None = None
    ) -> dict[str, Any]:
        now_ts = time.time() if ts is None else ts
        version = str(policy.get("policy_contract_version", "1.0.0"))
        counter = int(policy.get("anti_rollback_counter", 1))
        policy_json = json.dumps(policy, sort_keys=True)
        with self.connect() as connection:
            cursor = connection.execute(
                """
                INSERT INTO policy_distributions
                (policy_version, anti_rollback_counter, policy_json, published_by, published_ts)
                VALUES (?, ?, ?, ?, ?)
                """,
                (version, counter, policy_json, published_by, now_ts),
            )
            dist_id = int(cursor.lastrowid)
        return {
            "id": dist_id,
            "policy_version": version,
            "anti_rollback_counter": counter,
            "published_by": published_by,
            "published_ts": now_ts,
        }

    def latest_signed_policy(self) -> dict[str, Any] | None:
        with self.connect() as connection:
            row = connection.execute(
                "SELECT * FROM policy_distributions ORDER BY anti_rollback_counter DESC, id DESC LIMIT 1"
            ).fetchone()
        if not row:
            return None
        return {
            "id": row["id"],
            "policy_version": row["policy_version"],
            "anti_rollback_counter": row["anti_rollback_counter"],
            "policy": json.loads(row["policy_json"]),
            "published_by": row["published_by"],
            "published_ts": row["published_ts"],
        }

    def purge_expired_telemetry(
        self, retention_days: float, now_ts: float | None = None
    ) -> dict[str, int]:
        """Remove telemetry older than retention_days while preserving immutable audit_log and actions (RGX-T6)."""
        cutoff = (time.time() if now_ts is None else float(now_ts)) - max(0.0, float(retention_days)) * 86400.0
        with self.connect() as connection:
            w_cur = connection.execute("DELETE FROM windows WHERE ts < ?", (cutoff,))
            e_cur = connection.execute("DELETE FROM events WHERE event_time < ?", (cutoff,))
            a_cur = connection.execute("DELETE FROM assets WHERE ts < ?", (cutoff,))
        return {
            "windows_purged": int(w_cur.rowcount),
            "events_purged": int(e_cur.rowcount),
            "assets_purged": int(a_cur.rowcount),
        }

    @staticmethod
    def _decode_window(row: sqlite3.Row) -> dict[str, Any]:
        result = dict(row)
        result["stage_probs"] = json.loads(result["stage_probs"])
        result["explanation"] = json.loads(result["explanation"])
        for col in ("feature_status", "evidence_families", "explanation_meta"):
            raw_val = result.get(col)
            if isinstance(raw_val, str) and raw_val:
                result[col] = json.loads(raw_val)
        return result
