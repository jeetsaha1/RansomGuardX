"""End-to-end Phase 1 verification for LiveCollector (P-03, P-04, P-05, RGX-O1, RGX-A1, RGX-T4)."""
from __future__ import annotations

import os
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from src.common.event_schema import CanonicalEvent
from src.runtime.attribution import ProcessIdentity
from src.runtime.live_collector import LiveCollector


class _StubDB:
    def __init__(self) -> None:
        self.windows: list[dict[str, Any]] = []
        self.assets: list[tuple[Any, ...]] = []
        self.incidents: dict[int, dict[str, Any]] = {}
        self._next_id = 1

    def add_window(self, result: dict[str, Any]) -> None:
        self.windows.append(result)

    def add_asset(self, ts: float, source: str, trace_id: Any, folder: str, risk: float) -> None:
        self.assets.append((ts, source, trace_id, folder, risk))

    def incident(self, incident_id: int) -> dict[str, Any] | None:
        return self.incidents.get(incident_id)

    def open_incident(
        self, ts: float, source: str, trace_id: Any, risk: float, state: str, stage: str
    ) -> int:
        inc_id = self._next_id
        self._next_id += 1
        self.incidents[inc_id] = {
            "id": inc_id,
            "status": "OPEN",
            "ts": ts,
            "source": source,
            "risk": risk,
            "state": state,
            "stage": stage,
        }
        return inc_id

    def update_incident(
        self, inc_id: int, ts: float, risk: float, state: str, stage: str
    ) -> None:
        self.incidents[inc_id].update({"ts": ts, "risk": risk, "state": state, "stage": stage})


class _StubEngine:
    def __init__(self) -> None:
        self.models = SimpleNamespace(features=["n_w_sum", "bytes_w_sum"])

    def update(
        self,
        features: dict[str, float],
        ts: float,
        source: str,
        raw_risk: float = 0.0,
        features_available: bool = False,
        feature_status: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        state = "Critical" if raw_risk >= 80.0 else ("High" if raw_risk >= 60.0 else "Normal")
        return {
            "ts": ts,
            "source": source,
            "risk": raw_risk,
            "raw_risk": raw_risk,
            "state": state,
            "stage": "Unavailable",
            "recommend_isolation": False,
            "features_available": features_available,
            "feature_status": feature_status or {},
        }


def _make_collector(tmp_path: Path, **live_overrides: Any) -> LiveCollector:
    watch_dir = tmp_path / "watch"
    watch_dir.mkdir(exist_ok=True)
    live_cfg: dict[str, Any] = {
        "watch_paths": [str(watch_dir)],
        "honeypots_per_folder": 2,
        "entropy_sample_bytes": 65536,
        "max_files_inspected_per_window": 5,
        "max_modified_buffer": 16,
        "p0_capacity": 4,
        "p1_capacity": 8,
        "p2_capacity": 8,
        "p0_spill_dir": str(tmp_path / "spill"),
        "p0_spill_max_events": 4,
        "inspect_open_files": False,
    }
    live_cfg.update(live_overrides)
    cfg = {
        "live": live_cfg,
        "features": {"hi_entropy_threshold": 7.0},
    }
    return LiveCollector(cfg, _StubDB(), _StubEngine())


def test_canonical_events_and_direct_os_attribution_flow(tmp_path: Path) -> None:
    collector = _make_collector(tmp_path, honeypots_per_folder=0)
    target = tmp_path / "watch" / "doc.txt"
    target.write_text("benign content", encoding="utf-8")

    proc_id = ProcessIdentity(
        pid=9001, create_time=1700001234.5, name="sim_writer.exe", exe="C:\\sim\\sim_writer.exe"
    )
    now = time.time()
    collector.os_adapter.ingest_os_event(str(target), proc_id, event_time=now, source_confidence=0.95)
    collector._record("modified", str(target))

    result, _ = collector.step_window(previous_bytes=0, now=now + 0.1, include_processes=False)

    assert len(result["canonical_events"]) == 1
    ev = result["canonical_events"][0]
    assert ev["schema_version"] == "1.0"
    assert ev["event_type"] == "file_modified"
    assert ev["priority_class"] == "P1"
    assert ev["attribution_class"] == "DIRECT_OS"
    assert ev["source_adapter"] == "windows_etw_file_io"
    assert ev["process"]["process_instance_id"] == proc_id.process_instance_id
    assert result["attribution_coverage"]["counts_by_class"]["DIRECT_OS"] == 1


def test_bounded_file_read_never_loads_whole_large_file(tmp_path: Path, monkeypatch) -> None:
    collector = _make_collector(tmp_path, honeypots_per_folder=0, entropy_sample_bytes=4096)
    big_file = tmp_path / "watch" / "large.bin"
    big_file.write_bytes(os.urandom(200_000))

    read_sizes: list[int] = []
    real_open = Path.open

    class _TrackingFile:
        def __init__(self, inner) -> None:
            self._inner = inner

        def read(self, size: int = -1) -> bytes:
            read_sizes.append(size)
            return self._inner.read(size)

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            self._inner.close()

    def _wrapped_open(self, *args, **kwargs):
        return _TrackingFile(real_open(self, *args, **kwargs))

    monkeypatch.setattr(Path, "open", _wrapped_open)
    flagged = collector._looks_encrypted(big_file)

    assert flagged == 1
    assert read_sizes == [4096]


def test_hardened_honeypot_integrity_emits_p0_event_and_high_risk(tmp_path: Path) -> None:
    watch_dir = tmp_path / "watch"
    watch_dir.mkdir(exist_ok=True)
    user_secret = watch_dir / "salary_private.txt"
    user_secret.write_bytes(b"CONFIDENTIAL_USER_DATA_DO_NOT_COPY")

    collector = _make_collector(tmp_path, honeypots_per_folder=2)
    collector._create_honeypots(watch_dir)

    records = collector.honeypots.records()
    assert len(records) == 2
    for rec in records:
        p = Path(rec.path)
        assert not p.name.startswith("~budget_2024_")
        assert b"CONFIDENTIAL_USER_DATA_DO_NOT_COPY" not in p.read_bytes()

    # Tamper with one decoy directly (simulating missed FS event / evasion).
    tampered = Path(records[0].path)
    tampered.write_bytes(b"corrupted_by_simulator")

    result, _ = collector.step_window(previous_bytes=0, include_processes=False)
    assert result["signals"]["honeypot_touched"] is True
    assert result["raw_risk"] >= 85.0
    assert len(result["honeypot_integrity_findings"]) == 1
    p0_events = [e for e in result["canonical_events"] if e["priority_class"] == "P0"]
    assert len(p0_events) == 1
    assert p0_events[0]["event_type"] == "honeypot_touched"
    assert p0_events[0]["source_adapter"] == "honeypot_integrity_monitor"


def test_overload_preserves_p0_and_p0_overflow_triggers_blind_health(tmp_path: Path) -> None:
    collector = _make_collector(
        tmp_path,
        honeypots_per_folder=1,
        p0_capacity=1,
        p1_capacity=2,
        p2_capacity=2,
        p0_spill_max_events=1,
    )
    watch_dir = tmp_path / "watch"
    collector._create_honeypots(watch_dir)
    canary_path = collector.honeypots.records()[0].path

    # Flood P1 queue beyond capacity, then trigger a P0 honeypot hit.
    for i in range(10):
        collector._record("modified", str(watch_dir / f"f{i}.txt"))
    collector._record("modified", canary_path)

    pre_health = collector.health()
    assert pre_health["queue"]["p1_summarized"] > 0
    assert pre_health["queue"]["p0_dropped"] == 0

    result, _ = collector.step_window(previous_bytes=0, include_processes=False)
    assert result["degraded_mode"] is True
    assert result["canonical_events"][0]["priority_class"] == "P0"

    # Now exhaust P0 memory + P0 spill buffer to prove visible BLIND state.
    for idx in range(3):
        collector.queue.push(
            CanonicalEvent(
                event_type="honeypot_touched",
                source_adapter="watchdog_fallback",
                endpoint_id="ep-test",
                host_id="host-test",
                event_time=time.time(),
                priority_class="P0",
                event_id=f"p0-exhaust-{idx}",
            )
        )
    blind_health = collector.health()
    assert blind_health["state"] == "BLIND"
    assert blind_health["queue"]["p0_dropped"] == 1
    assert "p0_dropped_blind" in blind_health["reasons"]


def test_status_publishes_coverage_inventory(tmp_path: Path) -> None:
    collector = _make_collector(tmp_path, honeypots_per_folder=0)
    status = collector.status()
    inventory = status["coverage_inventory"]

    assert inventory["schema_version"] == "1.0"
    assert "monitored locations" in inventory["scope_statement"]
    monitored_paths = {item["path"] for item in inventory["monitored"]}
    assert str(tmp_path / "watch") in monitored_paths