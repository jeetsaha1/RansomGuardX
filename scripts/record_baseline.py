"""Record one-second benign live telemetry for local threshold calibration."""
from __future__ import annotations

import argparse
import json
import math
import sys
import time
from collections import defaultdict
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import psutil
from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

from src.common.config import load_config
from src.runtime.live_collector import calculate_live_risk


class BaselineHandler(FileSystemEventHandler):
    def __init__(self, events: dict[str, int], extensions: set[str]) -> None:
        self.events = events
        self.extensions = extensions

    def _file(self, name: str, path: str, old_path: str | None = None) -> None:
        self.events[name] += 1
        suffix = Path(path).suffix.lower()
        old_suffix = Path(old_path).suffix.lower() if old_path else ""
        if suffix and suffix != old_suffix:
            self.extensions.add(suffix)

    def on_created(self, event: Any) -> None:
        if not event.is_directory:
            self._file("created", event.src_path)

    def on_modified(self, event: Any) -> None:
        if not event.is_directory:
            self._file("modified", event.src_path)

    def on_deleted(self, event: Any) -> None:
        if not event.is_directory:
            self._file("deleted", event.src_path)

    def on_moved(self, event: Any) -> None:
        if not event.is_directory:
            self._file("renamed", event.dest_path, event.src_path)


def _write_bytes() -> int:
    counters = psutil.disk_io_counters()
    return int(counters.write_bytes if counters else 0)


def _percentile(values: list[float], percentile: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = min(len(ordered) - 1, math.ceil(percentile * len(ordered)) - 1)
    return float(ordered[index])


def record(duration: float, watch_paths: list[Path], output_dir: Path) -> dict[str, Any]:
    output_dir.mkdir(parents=True, exist_ok=True)
    for path in watch_paths:
        path.mkdir(parents=True, exist_ok=True)
    events: dict[str, int] = defaultdict(int)
    extensions: set[str] = set()
    handler = BaselineHandler(events, extensions)
    observer = Observer()
    for path in watch_paths:
        observer.schedule(handler, str(path), recursive=True)
    observer.start()
    rows: list[dict[str, Any]] = []
    previous_bytes = _write_bytes()
    started = time.time()
    try:
        while time.time() - started < duration:
            time.sleep(1)
            current_bytes = _write_bytes()
            write_mb = max(0, current_bytes - previous_bytes) / 1_000_000
            previous_bytes = current_bytes
            row = {
                "ts": time.time(),
                "files_modified_per_s": events["modified"],
                "files_renamed_per_s": events["renamed"],
                "files_deleted_per_s": events["deleted"],
                "new_extensions_per_s": len(extensions),
                "encrypted_looking_per_s": 0,
                "write_mb_per_s": write_mb,
                "honeypot_touched": False,
            }
            row["live_risk"] = calculate_live_risk(
                row["files_modified_per_s"], row["files_renamed_per_s"],
                0, row["new_extensions_per_s"], write_mb,
            )
            rows.append(row)
            events.clear()
            extensions.clear()
    finally:
        observer.stop()
        observer.join(timeout=3)
    jsonl = output_dir / f"baseline_{int(started)}.jsonl"
    with jsonl.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row) + "\n")
    signals = {
        key: _percentile([float(row[key]) for row in rows], 0.999)
        for key in (
            "files_modified_per_s", "files_renamed_per_s",
            "encrypted_looking_per_s", "new_extensions_per_s", "write_mb_per_s",
        )
    }
    report = {
        "duration_s": time.time() - started,
        "windows": len(rows),
        "false_high_per_hour": sum(row["live_risk"] >= 60 for row in rows) / max(duration / 3600, 1e-9),
        "false_critical_per_hour": sum(row["live_risk"] >= 80 for row in rows) / max(duration / 3600, 1e-9),
        "p999": signals,
        "jsonl": str(jsonl),
    }
    (output_dir / "baseline_summary.json").write_text(
        json.dumps(report, indent=2), encoding="utf-8"
    )
    return report


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--duration", type=float, default=7200)
    parser.add_argument("--watch-path", action="append")
    parser.add_argument("--output", type=Path, default=PROJECT_ROOT / "data" / "raw" / "own_baseline")
    args = parser.parse_args()
    cfg = load_config()
    paths = [Path(value) for value in args.watch_path] if args.watch_path else [
        Path(value) for value in cfg["live"]["watch_paths"]
    ]
    print(json.dumps(record(args.duration, paths, args.output), indent=2))


if __name__ == "__main__":
    main()
