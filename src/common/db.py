from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any


SCHEMA = """
CREATE TABLE IF NOT EXISTS windows(
  id INTEGER PRIMARY KEY, ts REAL NOT NULL, source TEXT NOT NULL,
  trace_id TEXT, entity TEXT, raw REAL NOT NULL, risk REAL NOT NULL,
  state TEXT NOT NULL, trajectory TEXT NOT NULL, slope REAL NOT NULL,
  stage TEXT NOT NULL, stage_probs TEXT NOT NULL, explanation TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS assets(
  id INTEGER PRIMARY KEY, ts REAL NOT NULL, source TEXT NOT NULL,
  trace_id TEXT, asset TEXT NOT NULL, score REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS incidents(
  id INTEGER PRIMARY KEY, opened_ts REAL NOT NULL, closed_ts REAL,
  source TEXT NOT NULL, trace_id TEXT, peak_risk REAL NOT NULL,
  first_high_ts REAL, first_critical_ts REAL, stage_at_action TEXT,
  status TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS actions(
  id INTEGER PRIMARY KEY, incident_id INTEGER, ts REAL NOT NULL,
  kind TEXT NOT NULL, target TEXT NOT NULL, mode TEXT NOT NULL,
  result TEXT NOT NULL, reversible INTEGER NOT NULL, manifest_path TEXT
);
"""


class Database:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as connection:
            connection.executescript(SCHEMA)
            connection.execute("PRAGMA journal_mode=WAL")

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
        with self.connect() as connection:
            cursor = connection.execute(
                """
                INSERT INTO windows
                (ts, source, trace_id, entity, raw, risk, state, trajectory,
                 slope, stage, stage_probs, explanation)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    window["ts"], window["source"], window.get("trace_id"),
                    window.get("entity"), window["raw"], window["risk"],
                    window["state"], window["trajectory"], window["slope"],
                    window["stage"], json.dumps(window["stage_probs"]),
                    json.dumps(window["explanation"]),
                ),
            )
            return int(cursor.lastrowid)

    def add_asset(self, ts: float, source: str, trace_id: str | None,
                  asset: str, score: float) -> None:
        with self.connect() as connection:
            connection.execute(
                "INSERT INTO assets(ts, source, trace_id, asset, score) VALUES (?, ?, ?, ?, ?)",
                (ts, source, trace_id, asset, score),
            )

    def open_incident(self, ts: float, source: str, trace_id: str | None,
                      risk: float, state: str, stage: str) -> int:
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
                 first_critical_ts, stage_at_action, status)
                VALUES (?, ?, ?, ?, ?, ?, ?, 'OPEN')
                """,
                (
                    ts, source, trace_id, risk,
                    ts if state in {"High", "Critical"} else None,
                    ts if state == "Critical" else None,
                    stage,
                ),
            )
            return int(cursor.lastrowid)

    def update_incident(self, incident_id: int, ts: float, risk: float,
                        state: str, stage: str) -> None:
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

    def close_incident(self, incident_id: int, ts: float, status: str = "CLOSED") -> None:
        with self.connect() as connection:
            connection.execute(
                "UPDATE incidents SET closed_ts = ?, status = ? WHERE id = ?",
                (ts, status, incident_id),
            )

    def add_action(self, incident_id: int | None, ts: float, kind: str,
                   target: str, mode: str, result: str, reversible: bool,
                   manifest_path: str | None = None) -> int:
        with self.connect() as connection:
            cursor = connection.execute(
                """
                INSERT INTO actions
                (incident_id, ts, kind, target, mode, result, reversible, manifest_path)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (incident_id, ts, kind, target, mode, result, int(reversible), manifest_path),
            )
            return int(cursor.lastrowid)

    def latest_window(self) -> dict[str, Any] | None:
        with self.connect() as connection:
            row = connection.execute("SELECT * FROM windows ORDER BY id DESC LIMIT 1").fetchone()
        return self._decode_window(row) if row else None

    def history(self, limit: int = 300) -> list[dict[str, Any]]:
        limit = max(1, min(limit, 5000))
        with self.connect() as connection:
            rows = connection.execute(
                "SELECT * FROM windows ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [self._decode_window(row) for row in reversed(rows)]

    def top_assets(self, limit: int = 5) -> list[dict[str, Any]]:
        with self.connect() as connection:
            rows = connection.execute(
                """
                SELECT asset, MAX(score) AS score, MAX(ts) AS ts
                FROM assets GROUP BY asset ORDER BY score DESC LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [dict(row) for row in rows]

    def incidents(self) -> list[dict[str, Any]]:
        with self.connect() as connection:
            rows = connection.execute(
                "SELECT * FROM incidents ORDER BY opened_ts DESC"
            ).fetchall()
        return [dict(row) for row in rows]

    def active_incidents(self) -> list[dict[str, Any]]:
        with self.connect() as connection:
            rows = connection.execute(
                "SELECT * FROM incidents WHERE status = 'OPEN' ORDER BY opened_ts DESC"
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
        events = []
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
                "SELECT ts, kind, mode, result FROM actions WHERE incident_id = ? ORDER BY ts",
                (incident_id,),
            ).fetchall()
        events.extend(
            {"event": f"action:{row['kind']}", "ts": row["ts"],
             "mode": row["mode"], "result": row["result"]}
            for row in actions
        )
        events.sort(key=lambda item: item["ts"])
        return events

    @staticmethod
    def _decode_window(row: sqlite3.Row) -> dict[str, Any]:
        result = dict(row)
        result["stage_probs"] = json.loads(result["stage_probs"])
        result["explanation"] = json.loads(result["explanation"])
        return result
