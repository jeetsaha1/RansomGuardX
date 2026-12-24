"""Record one-second benign live telemetry through the real LiveCollector pipeline."""
from __future__ import annotations

import argparse
import copy
import json
import math
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.common.config import load_config
from src.common.db import Database
from src.common.models import ModelBundle
from src.runtime.live_collector import LiveCollector
from src.runtime.risk_engine import RiskEngine


def _percentile(values: list[float], percentile: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = min(len(ordered) - 1, math.ceil(percentile * len(ordered)) - 1)
    return float(ordered[index])


def record(
    duration: float,
    watch_paths: list[Path],
    output_dir: Path,
    cfg: dict[str, Any] | None = None,
    interval: float = 1.0,
) -> dict[str, Any]:
    output_dir.mkdir(parents=True, exist_ok=True)
    local_cfg = copy.deepcopy(cfg if cfg is not None else load_config())
    local_cfg["live"]["watch_paths"] = [str(path) for path in watch_paths]

    models = ModelBundle()
    engine = RiskEngine(local_cfg, models)
    rows: list[dict[str, Any]] = []
    encrypted_looking_total = 0

    with tempfile.TemporaryDirectory() as tmp_dir:
        db = Database(Path(tmp_dir) / "baseline.db")
        collector = LiveCollector(local_cfg, db, engine)
        collector.start_observer()
        previous_bytes = collector._write_bytes()
        started = time.time()
        last_tick = started
        next_tick = started + interval
        try:
            while time.time() - started < duration:
                sleep_for = next_tick - time.time()
                if sleep_for > 0:
                    time.sleep(sleep_for)
                now_ts = time.time()
                dt = max(now_ts - last_tick, 1e-3)
                last_tick = now_ts
                next_tick = max(next_tick + interval, now_ts)
                result, previous_bytes = collector.step_window(
                    previous_bytes,
                    now=now_ts,
                    persist=False,
                    dt=dt,
                    include_processes=False,
                )
                sig = result["signals"]
                encrypted_looking_total += int(sig["encrypted_looking_count"])
                rows.append({
                    "ts": result["ts"],
                    "dt_s": dt,
                    "files_modified_per_s": sig["files_modified_per_s"],
                    "files_renamed_per_s": sig["files_renamed_per_s"],
                    "files_deleted_per_s": sig["files_deleted_per_s"],
                    "new_extensions_per_s": sig["new_extensions_per_s"],
                    "encrypted_looking_per_s": sig["encrypted_looking_per_s"],
                    "write_mb_per_s": sig["write_mb_per_s"],
                    "honeypot_touched": sig["honeypot_touched"],
                    "live_risk": result["raw"],
                    "ema_risk": result["risk"],
                    "state": result["state"],
                    "trajectory": result["trajectory"],
                    "stage": result["stage"],
                })
        finally:
            collector.stop()

    elapsed = max(time.time() - started, 1e-9)
    hours = elapsed / 3600.0
    jsonl = output_dir / f"baseline_{int(started)}.jsonl"
    with jsonl.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row) + "\n")

    signals = {
        key: _percentile([float(row[key]) for row in rows], 0.999)
        for key in (
            "files_modified_per_s",
            "files_renamed_per_s",
            "encrypted_looking_per_s",
            "new_extensions_per_s",
            "write_mb_per_s",
            "live_risk",
            "ema_risk",
        )
    }
    false_high_windows = sum(row["state"] in {"High", "Critical"} for row in rows)
    false_critical_windows = sum(row["state"] == "Critical" for row in rows)
    report = {
        "duration_s": elapsed,
        "windows": len(rows),
        "watch_paths": [str(path) for path in watch_paths],
        "false_high_windows": false_high_windows,
        "false_critical_windows": false_critical_windows,
        "false_high_per_hour": false_high_windows / hours,
        "false_critical_per_hour": false_critical_windows / hours,
        "raw_high_per_hour": sum(row["live_risk"] >= 60 for row in rows) / hours,
        "raw_critical_per_hour": sum(row["live_risk"] >= 80 for row in rows) / hours,
        "honeypot_hits": sum(1 for row in rows if row["honeypot_touched"]),
        "encrypted_looking_total": encrypted_looking_total,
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
    print(json.dumps(record(args.duration, paths, args.output, cfg=cfg), indent=2))


if __name__ == "__main__":
    main()