from __future__ import annotations

import threading
import time
from pathlib import Path
from typing import Any

import pandas as pd

from src.common.config import PROJECT_ROOT
from src.common.db import Database
from src.common.models import ModelBundle
from src.runtime.risk_engine import RiskEngine


class ReplayEngine:
    def __init__(self, cfg: dict[str, Any], db: Database, models: ModelBundle,
                 data_path: Path | None = None) -> None:
        self.cfg = cfg
        self.db = db
        self.models = models
        self.data_path = data_path or PROJECT_ROOT / "data" / "processed" / "features_final.parquet"
        self._lock = threading.RLock()
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._pause = threading.Event()
        self._status: dict[str, Any] = {"status": "idle", "trace_id": None, "speed": 1}
        self._incident_id: int | None = None

    def traces(self) -> list[dict[str, Any]]:
        frame = pd.read_parquet(self.data_path, columns=["trace_id", "family", "label_trace", "split"])
        frame = frame[frame["split"] == "test"].drop_duplicates("trace_id")
        return frame.rename(columns={"label_trace": "label"}).to_dict("records")

    def start(self, trace_id: str, speed: float = 1, position: int = 0) -> dict[str, Any]:
        if speed <= 0 or speed > 20:
            raise ValueError("speed must be between 1 and 20")
        available = {item["trace_id"] for item in self.traces()}
        if trace_id not in available:
            raise ValueError("trace_id must belong to the test split")
        self.stop()
        self._incident_id = None
        frame = pd.read_parquet(self.data_path)
        frame = frame[(frame["trace_id"] == trace_id) & (frame["split"] == "test")].sort_values("bin")
        if frame.empty:
            raise ValueError("trace has no replay rows")
        if position < 0 or position >= len(frame):
            raise ValueError("position must be within the trace bins")
        with self._lock:
            self._stop.clear()
            self._pause.clear()
            self._status = {"status": "running", "trace_id": trace_id, "speed": speed,
                            "family": None, "position": position, "total": len(frame)}
        self._thread = threading.Thread(
            target=self._run, args=(frame, position), daemon=True
        )
        self._thread.start()
        return self.status()

    def seek(self, position: int) -> dict[str, Any]:
        with self._lock:
            trace_id = self._status.get("trace_id")
            speed = float(self._status.get("speed", 1))
        if not trace_id:
            raise ValueError("no replay is active")
        self.stop()
        return self.start(trace_id, speed, position)

    def pause(self) -> dict[str, Any]:
        self._pause.set()
        with self._lock:
            if self._status["status"] == "running":
                self._status["status"] = "paused"
        return self.status()

    def resume(self) -> dict[str, Any]:
        self._pause.clear()
        with self._lock:
            if self._status["status"] == "paused":
                self._status["status"] = "running"
        return self.status()

    def stop(self) -> dict[str, Any]:
        self._stop.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2)
        with self._lock:
            if self._status.get("status") not in {"idle", "complete"}:
                self._status["status"] = "stopped"
        return self.status()

    def status(self) -> dict[str, Any]:
        with self._lock:
            return dict(self._status)

    def _run(self, frame: pd.DataFrame, start_position: int = 0) -> None:
        engine = RiskEngine(self.cfg, self.models)
        regions: dict[int, float] = {}
        family = str(frame.iloc[0]["family"])
        with self._lock:
            self._status["family"] = family
        for index, row in enumerate(frame.to_dict("records")[start_position:], start=start_position):
            if self._stop.is_set():
                return
            while self._pause.is_set() and not self._stop.is_set():
                time.sleep(0.05)
            features = {name: float(row[name]) for name in self.models.features}
            result = engine.update(features, float(row["bin"]), f"Disk region #{int(row['top_region_id'])}")
            window = {"source": "REPLAY", "trace_id": str(row["trace_id"]), **result}
            self.db.add_window(window)
            if result["state"] in {"High", "Critical"}:
                if self._incident_id is None:
                    self._incident_id = self.db.open_incident(
                        result["ts"], "REPLAY", str(row["trace_id"]),
                        result["risk"], result["state"], result["stage"],
                    )
                else:
                    self.db.update_incident(
                        self._incident_id, result["ts"], result["risk"],
                        result["state"], result["stage"],
                    )
            region = int(row["top_region_id"])
            if region >= 0:
                regions[region] = 0.8 * regions.get(region, 0.0) + 0.2 * result["risk"]
                self.db.add_asset(result["ts"], "REPLAY", str(row["trace_id"]),
                                  f"Disk region #{region}", regions[region])
            with self._lock:
                self._status["position"] = index + 1
            time.sleep(1.0 / float(self._status["speed"]))
        with self._lock:
            self._status["status"] = "complete"
            self._status["ground_truth"] = family
            if self._incident_id is not None:
                self.db.close_incident(self._incident_id, float(frame.iloc[-1]["bin"]))
