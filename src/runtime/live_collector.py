from __future__ import annotations

import hashlib
import math
import os
import threading
import time
from collections import Counter, defaultdict
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from src.common.db import Database
from src.runtime.risk_engine import RiskEngine


class LiveCollectorError(RuntimeError):
    pass


def _sat(value: float) -> float:
    return max(0.0, min(1.0, value))


DEFAULT_LIVE_WEIGHTS = {
    "modified": 40.0,
    "renamed": 25.0,
    "encrypted_looking": 20.0,
    "new_extensions": 10.0,
    "write_mb": 5.0,
}
DEFAULT_LIVE_DENOMINATORS = {
    "modified": 20.0,
    "renamed": 10.0,
    "encrypted_looking": 3.0,
    "new_extensions": 5.0,
    "write_mb": 200.0,
}


def calculate_live_risk(
    files_modified_per_s: float,
    files_renamed_per_s: float,
    encrypted_looking_per_s: float,
    new_extensions_per_s: float,
    write_mb_per_s: float,
    honeypot_touched: bool = False,
    live_risk_cfg: Mapping[str, Any] | None = None,
) -> float:
    cfg_weights = (live_risk_cfg or {}).get("weights", {})
    cfg_denoms = (live_risk_cfg or {}).get("denominators", {})
    floor = float((live_risk_cfg or {}).get("honeypot_floor", 85.0))

    def term(rate: float, key: str) -> float:
        weight = float(cfg_weights.get(key, DEFAULT_LIVE_WEIGHTS[key]))
        denom = float(cfg_denoms.get(key, DEFAULT_LIVE_DENOMINATORS[key]))
        if denom <= 0.0:
            raise ValueError(f"live_risk denominator for {key!r} must be > 0")
        return weight * _sat(rate / denom)

    risk = (
        term(files_modified_per_s, "modified")
        + term(files_renamed_per_s, "renamed")
        + term(encrypted_looking_per_s, "encrypted_looking")
        + term(new_extensions_per_s, "new_extensions")
        + term(write_mb_per_s, "write_mb")
    )
    return min(100.0, max(risk, floor) if honeypot_touched else risk)


class LiveCollector:
    """Watchdog/psutil live channel.  Signals are rules, not ML predictions."""

    _MAGIC: dict[str, tuple[bytes, ...]] = {
        ".zip": (b"PK\x03\x04", b"PK\x05\x06"),
        ".docx": (b"PK\x03\x04",),
        ".xlsx": (b"PK\x03\x04",),
        ".pptx": (b"PK\x03\x04",),
        ".pdf": (b"%PDF",),
        ".png": (b"\x89PNG\r\n\x1a\n",),
        ".jpg": (b"\xff\xd8\xff",),
        ".jpeg": (b"\xff\xd8\xff",),
        ".gif": (b"GIF8",),
        ".bmp": (b"BM",),
        ".gz": (b"\x1f\x8b",),
        ".7z": (b"7z\xbc\xaf\x27\x1c",),
        ".rar": (b"Rar!",),
    }

    def __init__(self, cfg: dict[str, Any], db: Database, engine: RiskEngine) -> None:
        try:
            from watchdog.events import FileSystemEventHandler
            from watchdog.observers import Observer
            import psutil
        except ImportError as exc:
            raise LiveCollectorError("watchdog and psutil are required for the live collector") from exc
        self.cfg, self.db, self.engine = cfg, db, engine
        self.Observer, self.FileSystemEventHandler, self.psutil = Observer, FileSystemEventHandler, psutil
        self.paths = [Path(path).expanduser() for path in cfg["live"]["watch_paths"]]
        self._events: dict[str, int] = defaultdict(int)
        self._folder_events: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
        self._modified: list[Path] = []
        self._seen_extensions: set[str] = set()
        self._honeypots: set[str] = set()
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._observer = None
        self.last_process_rates: list[dict[str, Any]] = []
        self._incident_id: int | None = None
        self._agent_paths = {os.path.normcase(os.path.abspath(__file__))}
        self._last_process_bytes: dict[int, int] = {}
        self._started_ts: float | None = None
        self._last_event_ts: float | None = None
        self._last_window_ts: float | None = None
        self._windows_processed: int = 0
        self._events_received: int = 0
        self._events_dropped: int = 0
        self._read_errors: int = 0
        self._disk_io_errors: int = 0

    @staticmethod
    def _key(path: str | Path) -> str:
        return os.path.normcase(os.path.abspath(os.fspath(path)))

    def start_observer(self) -> None:
        if self._observer is not None:
            return
        self._started_ts = time.time()
        for path in self.paths:
            path.mkdir(parents=True, exist_ok=True)
            self._create_honeypots(path)
        handler = self._make_handler()
        self._observer = self.Observer()
        for path in self.paths:
            self._observer.schedule(handler, str(path), recursive=True)
        self._observer.start()

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._incident_id = None
        try:
            self.start_observer()
            self._thread = threading.Thread(target=self._run, name="ransomguard-live", daemon=True)
            self._thread.start()
        except Exception:
            self._stop.set()
            if self._observer is not None:
                self._observer.stop()
                self._observer.join(timeout=3)
                self._observer = None
            self._thread = None
            raise

    def stop(self) -> None:
        self._stop.set()
        observer, thread = self._observer, self._thread
        self._observer = None
        self._thread = None
        if observer is not None:
            observer.stop()
            observer.join(timeout=3)
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=3)

    

    def health(self) -> dict[str, Any]:
        thread_alive = self._thread is not None and self._thread.is_alive()
        observer_alive = self._observer is not None and self._observer.is_alive()
        missing_paths = [str(path) for path in self.paths if not path.exists()]
        reasons: list[str] = []

        if not thread_alive and not observer_alive:
            state = "STOPPED"
        elif not observer_alive:
            state = "BLIND"
            reasons.append("observer_not_running")
        elif self.paths and len(missing_paths) == len(self.paths):
            state = "BLIND"
            reasons.append("all_watch_paths_unavailable")
        else:
            if missing_paths:
                reasons.append("watch_path_unavailable")
            if self._events_dropped > 0:
                reasons.append("file_inspection_capped")
            if self._read_errors > 0:
                reasons.append("file_read_errors")
            if self._disk_io_errors > 0:
                reasons.append("disk_io_unavailable")
            state = "DEGRADED" if reasons else "HEALTHY"

        return {
            "state": state,
            "reasons": reasons,
            "observer_alive": observer_alive,
            "thread_alive": thread_alive,
            "started_ts": self._started_ts,
            "last_event_ts": self._last_event_ts,
            "last_window_ts": self._last_window_ts,
            "windows_processed": self._windows_processed,
            "events_received": self._events_received,
            "events_dropped": self._events_dropped,
            "read_errors": self._read_errors,
            "disk_io_errors": self._disk_io_errors,
            "watch_paths_total": len(self.paths),
            "watch_paths_missing": missing_paths,
        }

    def status(self) -> dict[str, Any]:
        running = self._thread is not None and self._thread.is_alive()
        return {
            "status": "running" if running else "stopped",
            "watch_paths": [str(path) for path in self.paths],
            "top_processes": self.last_process_rates,
            "incident_id": self._active_incident_id(),
            "health": self.health(),
        }
    def _active_incident_id(self) -> int | None:
        if self._incident_id is None:
            return None
        incident = self.db.incident(self._incident_id)
        if incident is None or incident.get("status") != "OPEN":
            self._incident_id = None
        return self._incident_id
    def _sync_incident(self, result: dict[str, Any]) -> None:
        active_id = self._active_incident_id()
        if result["state"] not in {"High", "Critical"}:
            return
        if active_id is None:
            self._incident_id = self.db.open_incident(
                result["ts"], "LIVE", None, result["risk"],
                result["state"], result["stage"],
            )
        else:
            self.db.update_incident(
                active_id, result["ts"], result["risk"],
                result["state"], result["stage"],
            )

    def _create_honeypots(self, folder: Path) -> None:
        count = max(0, int(self.cfg["live"].get("honeypots_per_folder", 0)))
        if not count:
            return
        sample = next((p for p in folder.iterdir() if p.is_file() and self._key(p) not in self._honeypots), None)
        content = sample.read_bytes()[:65536] if sample else (
            b"RansomGuard X decoy document.\n" * 128
        )
        for index in range(count):
            path = folder / f"~budget_2024_{index}.xlsx"
            try:
                if not path.exists():
                    path.write_bytes(content)
                self._honeypots.add(self._key(path))
                self._agent_paths.add(self._key(path))
            except OSError:
                continue

    def _make_handler(self):
        collector = self

        class Handler(collector.FileSystemEventHandler):
            def on_modified(self, event):
                if not event.is_directory:
                    collector._record("modified", event.src_path)

            def on_created(self, event):
                if not event.is_directory:
                    collector._record("created", event.src_path)

            def on_deleted(self, event):
                if not event.is_directory:
                    collector._record("deleted", event.src_path)

            def on_moved(self, event):
                if not event.is_directory:
                    collector._record("renamed", event.dest_path, event.src_path)

        return Handler()

    def _record(self, name: str, path: str, old_path: str | None = None) -> None:
        key = self._key(path)
        with self._lock:
            self._events_received += 1
            self._last_event_ts = time.time()
            self._events[name] += 1
            folder = str(Path(path).parent)
            self._folder_events[folder][name] += 1
            if name == "modified":
                self._modified.append(Path(path))
            if name in {"created", "renamed"}:
                old_ext, new_ext = Path(old_path or "").suffix.lower(), Path(path).suffix.lower()
                if new_ext and (name == "created" or old_ext != new_ext) and new_ext not in self._seen_extensions:
                    self._events["new_extensions"] += 1
                    self._folder_events[folder]["new_extensions"] += 1
                    self._seen_extensions.add(new_ext)
            if key in self._honeypots or (old_path and self._key(old_path) in self._honeypots):
                self._events["honeypot"] += 1
                self._folder_events[folder]["honeypot"] += 1

    def step_window(
        self,
        previous_bytes: int,
        now: float | None = None,
        persist: bool = True,
        dt: float = 1.0,
        include_processes: bool = True,
    ) -> tuple[dict[str, Any], int]:
        elapsed = max(float(dt), 1e-3)
        with self._lock:
            events = dict(self._events)
            folders = {name: dict(values) for name, values in self._folder_events.items()}
            self._events_dropped += max(0, len(self._modified) - 5)
            modified = self._modified[:5]
            self._events.clear()
            self._folder_events.clear()
            self._modified.clear()
        current = self._write_bytes()
        write_mb = (max(0.0, current - previous_bytes) / 1_000_000.0) / elapsed
        encrypted_flags = [self._looks_encrypted(path) for path in modified]
        encrypted = sum(encrypted_flags)
        events["encrypted_looking"] = encrypted
        for path, is_encrypted in zip(modified, encrypted_flags):
            if is_encrypted:
                folders.setdefault(str(path.parent), {}).setdefault("encrypted_looking", 0)
                folders[str(path.parent)]["encrypted_looking"] += 1
        honeypot_touched = events.get("honeypot", 0) > 0
        mod_rate = events.get("modified", 0) / elapsed
        ren_rate = events.get("renamed", 0) / elapsed
        del_rate = events.get("deleted", 0) / elapsed
        ext_rate = events.get("new_extensions", 0) / elapsed
        enc_rate = encrypted / elapsed
        risk = calculate_live_risk(
            mod_rate,
            ren_rate,
            enc_rate,
            ext_rate,
            write_mb,
            honeypot_touched,
            live_risk_cfg=self.cfg.get("live_risk"),
        )
        features = {name: 0.0 for name in self.engine.models.features}
        feature_status = {name: "Missing" for name in self.engine.models.features}
        ts = time.time() if now is None else now
        self._windows_processed += 1
        self._last_window_ts = ts
        result = self.engine.update(
            features,
            ts,
            "LIVE",
            raw_risk=risk,
            features_available=False,
            feature_status=feature_status,
        )
        top_processes = self._process_write_rates() if include_processes else []
        result.update({
            "source": "LIVE",
            "collector_health": self.health(),
            "top_processes": top_processes,
            "signals": {
                "files_modified_per_s": mod_rate,
                "files_renamed_per_s": ren_rate,
                "files_deleted_per_s": del_rate,
                "new_extensions_per_s": ext_rate,
                "encrypted_looking_per_s": enc_rate,
                "encrypted_looking_count": encrypted,
                "write_mb_per_s": write_mb,
                "honeypot_touched": honeypot_touched,
            },
        })
        self.last_process_rates = result["top_processes"]
        if persist:
            self.db.add_window(result)
            self._sync_incident(result)
            for folder, values in folders.items():
                folder_risk = calculate_live_risk(
                    values.get("modified", 0) / elapsed,
                    values.get("renamed", 0) / elapsed,
                    values.get("encrypted_looking", 0) / elapsed,
                    values.get("new_extensions", 0) / elapsed,
                    write_mb,
                    values.get("honeypot", 0) > 0,
                    live_risk_cfg=self.cfg.get("live_risk"),
                )
                self.db.add_asset(result["ts"], "LIVE", None, folder, folder_risk)
        return result, current

    def _run(self) -> None:
        previous = self._write_bytes()
        while not self._stop.wait(1.0):
            _, previous = self.step_window(previous)
    def _looks_encrypted(self, path: Path) -> int:
        try:
            data = path.read_bytes()[:65536]
        except (OSError, ValueError):
            self._read_errors += 1
            return 0
        if not data:
            return 0
        counts = Counter(data)
        entropy = -sum(
            (count / len(data)) * math.log2(count / len(data))
            for count in counts.values() if count
        )
        suffix = path.suffix.lower()
        expected = self._MAGIC.get(suffix)
        magic_mismatch = bool(expected and not any(data.startswith(magic) for magic in expected))
        return int(
            entropy >= float(self.cfg["features"].get("hi_entropy_threshold", 7.0))
            and (expected is None or magic_mismatch)
        )

    def _process_write_rates(self) -> list[dict[str, Any]]:
        rates = []
        for process in self.psutil.process_iter(["pid", "name"]):
            try:
                counters = process.io_counters()
                total = int(getattr(counters, "write_bytes", 0))
                previous = self._last_process_bytes.get(process.pid, total)
                rates.append({"pid": process.pid, "name": process.info.get("name") or "",
                              "write_bytes": max(0, total - previous),
                              "write_rate_bytes_per_s": max(0, total - previous)})
                self._last_process_bytes[process.pid] = total
            except (OSError, AttributeError, self.psutil.Error):
                continue
        return sorted(rates, key=lambda item: item["write_bytes"], reverse=True)[:5]

    def _write_bytes(self) -> int:
        try:
            counters = self.psutil.disk_io_counters()
        except (OSError, AttributeError, self.psutil.Error):
            self._disk_io_errors += 1
            return 0
        if counters is None:
            self._disk_io_errors += 1
            return 0
        return int(counters.write_bytes)