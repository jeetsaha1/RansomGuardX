"""End-to-end Phase 2 AI-EDR verification for LiveCollector (profiles, evasion, evidence graph)."""
from __future__ import annotations

import os
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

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
        "honeypots_per_folder": 0,
        "entropy_sample_bytes": 65536,
        "max_files_inspected_per_window": 10,
        "max_modified_buffer": 64,
        "inspect_open_files": False,
    }
    live_cfg.update(live_overrides)
    cfg = {
        "live": live_cfg,
        "features": {"hi_entropy_threshold": 7.0},
    }
    return LiveCollector(cfg, _StubDB(), _StubEngine())


def test_phase2_profiles_entropy_shift_and_evidence_graph_end_to_end(tmp_path: Path) -> None:
    collector = _make_collector(tmp_path)
    watch_dir = tmp_path / "watch"
    target = watch_dir / "report.txt"
    locked = watch_dir / "report.txt.locked"

    proc_id = ProcessIdentity(
        pid=5100,
        create_time=1700001000.0,
        name="sim_enc.exe",
        exe=r"C:\Lab\sim_enc.exe",
    )

    # Window 1: benign low-entropy write (before-state unavailable -> shift stays None)
    target.write_text("quarterly budget summary row\n" * 128, encoding="utf-8")
    t1 = time.time()
    collector.os_adapter.ingest_os_event(str(target), proc_id, event_time=t1, source_confidence=0.95)
    collector._record("modified", str(target))
    res1, _ = collector.step_window(previous_bytes=0, now=t1 + 0.1, include_processes=False)

    prof1 = collector.process_profiles.get_profile(proc_id.process_instance_id, now=t1 + 0.2)
    assert prof1 is not None
    assert prof1["entropy_profile"]["samples"] == 1
    assert prof1["entropy_profile"]["mean_entropy_shift"] is None
    assert prof1["entropy_profile"]["high_entropy_events"] == 0
    assert res1["signals"]["encrypted_looking_count"] == 0

    # Window 2: overwrite same file with high-entropy bytes -> real positive entropy shift
    target.write_bytes(os.urandom(8192))
    t2 = time.time()
    collector.os_adapter.ingest_os_event(str(target), proc_id, event_time=t2, source_confidence=0.95)
    collector._record("modified", str(target))
    res2, _ = collector.step_window(previous_bytes=0, now=t2 + 0.1, include_processes=False)
    assert res2["signals"]["encrypted_looking_count"] == 1

    # Window 3: rename with extension change
    target.rename(locked)
    t3 = time.time()
    collector.os_adapter.ingest_os_event(str(locked), proc_id, event_time=t3, source_confidence=0.95)
    collector._record("renamed", str(locked), str(target))
    res3, _ = collector.step_window(previous_bytes=0, now=t3 + 0.1, include_processes=False)

    prof3 = collector.process_profiles.get_profile(proc_id.process_instance_id, now=t3 + 0.2)
    assert prof3 is not None
    assert prof3["entropy_profile"]["shift_pairs_observed"] == 1
    assert prof3["entropy_profile"]["mean_entropy_shift"] is not None
    assert prof3["entropy_profile"]["mean_entropy_shift"] > 2.0
    assert prof3["entropy_profile"]["high_entropy_events"] == 1
    assert prof3["overwrite_behaviour"]["overwrite_events_count"] >= 1
    assert prof3["extension_profile"]["extension_changes_count"] == 1
    assert prof3["extension_profile"]["top_transitions"] == {".txt->.locked": 1}

    # Verify investigation snapshot & Member 4 table exports
    inv = collector.investigation_snapshot()
    assert inv["evidence_graph"]["summary"]["node_count"] >= 4
    assert len(inv["table_records"]["events"]) == 3
    assert len(inv["table_records"]["processes"]) >= 1
    assert len(inv["table_records"]["evidence"]) >= 1
    assert len(res3["process_profiles"]) >= 1

    status = collector.status()
    assert "process_profiles" in status
    assert "evasion_detectors" in status
    assert "evidence_graph_summary" in status


def test_injection_hook_revokes_trust_emits_p0_and_tags_subsequent_events(
    tmp_path: Path,
) -> None:
    collector = _make_collector(tmp_path)
    target = tmp_path / "watch" / "finance.docx"
    target.write_text("benign financial sheet", encoding="utf-8")

    proc_id = ProcessIdentity(
        pid=6200,
        create_time=1700002000.0,
        name="svchost.exe",
        exe=r"C:\Windows\System32\svchost.exe",
    )
    collector.injection_detector.register_trusted_process(
        proc_id.process_instance_id,
        exe=r"C:\Windows\System32\svchost.exe",
        sha256="c" * 64,
        signer="Microsoft Windows",
    )
    assert collector.injection_detector.is_trusted(proc_id.process_instance_id) is True

    # Report unsigned DLL load from Temp -> withdraws trust and queues P0 event
    alert = collector.report_module_load(
        proc_id.process_instance_id,
        r"C:\Users\alice\AppData\Local\Temp\evil_hook.dll",
        signed=False,
        expected_signer="Microsoft Windows",
        actual_signer=None,
        process_name="svchost.exe",
    )
    assert alert is not None
    assert alert["details"]["trusted_status_withdrawn"] is True
    assert collector.injection_detector.is_trusted(proc_id.process_instance_id) is False

    # Subsequent file event from that process must be tagged INJECTION_SUSPECTED
    now = time.time()
    collector.os_adapter.ingest_os_event(str(target), proc_id, event_time=now, source_confidence=0.95)
    collector._record("modified", str(target))
    result, _ = collector.step_window(previous_bytes=0, now=now + 0.1, include_processes=False)

    assert any(a["detector"] == "injection_detector" for a in result["evasion_alerts"])
    p0_events = [e for e in result["canonical_events"] if e["priority_class"] == "P0"]
    assert len(p0_events) == 1
    assert p0_events[0]["source_adapter"] == "injection_detector"

    file_events = [e for e in result["canonical_events"] if e["event_type"] == "file_modified"]
    assert len(file_events) == 1
    assert file_events[0]["attribution_class"] == "INJECTION_SUSPECTED"
    assert file_events[0]["provenance"]["can_authorize_containment"] is False

    inv = collector.investigation_snapshot()
    assert inv["injection"]["trust_revoked_count"] == 1
    assert proc_id.process_instance_id in inv["injection"]["suspected_injected_processes"]


def test_verified_canary_allowlist_suppresses_false_hit_until_injected(
    tmp_path: Path, monkeypatch
) -> None:
    watch_dir = tmp_path / "watch"
    collector = _make_collector(tmp_path, honeypots_per_folder=1)
    collector._create_honeypots(watch_dir)
    canary_path = collector.honeypots.records()[0].path

    collector.canary_allowlist.add_verified_tool(
        label="VerifiedBackupScanner",
        exe=r"C:\Program Files\Backup\scanner.exe",
        sha256="d" * 64,
        signer="BackupVendor Inc",
    )

    class _VerifiedProc:
        pid = 7300
        create_time = 1700003000.0
        process_instance_id = "7300:1700003000.000000"
        name = "scanner.exe"

        def to_dict(self) -> dict[str, Any]:
            return {
                "pid": self.pid,
                "create_time": self.create_time,
                "process_instance_id": self.process_instance_id,
                "name": self.name,
                "exe": r"C:\Program Files\Backup\scanner.exe",
                "sha256": "d" * 64,
                "signer": "BackupVendor Inc",
                "username": "SYSTEM",
            }

    verified_proc = _VerifiedProc()
    fake_attr = SimpleNamespace(
        attribution_class="DIRECT_OS",
        confidence=0.95,
        source="windows_etw_file_io",
        reason="etw_match",
        can_authorize_containment=True,
        display_label="scanner.exe (7300:1700003000.000000)",
        process=verified_proc,
    )
    monkeypatch.setattr(
        collector.attributor,
        "attribute_file_event",
        lambda path, event_time=None: fake_attr,
    )

    # 1. Verified tool touches canary (without tampering contents) -> allow-listed and logged
    collector._record("modified", canary_path)
    res_allow, _ = collector.step_window(previous_bytes=0, include_processes=False)
    assert res_allow["signals"]["honeypot_touched"] is False
    assert res_allow["raw_risk"] < 85.0
    assert collector.health()["allowlisted_canary_hits"] == 1
    assert len(collector.canary_allowlist.recorded_touches()) == 1
    assert res_allow["canonical_events"][0]["priority_class"] == "P1"
    assert res_allow["canonical_events"][0]["provenance"]["canary_allowlisted"] is True

    # 2. Remote thread injection hits the backup tool -> allow-list revoked immediately
    inj_alert = collector.report_remote_thread(
        target_process_instance_id=verified_proc.process_instance_id,
        source_process_instance_id="9999:1700009999.000000",
        source_name="injector.exe",
        target_name="scanner.exe",
    )
    assert inj_alert is not None

    collector._record("modified", canary_path)
    res_revoked, _ = collector.step_window(previous_bytes=0, include_processes=False)
    assert res_revoked["signals"]["honeypot_touched"] is True
    assert res_revoked["raw_risk"] >= 85.0
    canary_events = [
        e for e in res_revoked["canonical_events"] if e["event_type"] == "honeypot_touched"
    ]
    assert len(canary_events) == 1
    assert canary_events[0]["priority_class"] == "P0"
    assert canary_events[0]["attribution_class"] == "INJECTION_SUSPECTED"


def test_long_window_slow_throttled_encryption_triggers_corroborating_alert(
    tmp_path: Path,
) -> None:
    watch_dir = tmp_path / "watch"
    dir_a = watch_dir / "finance"
    dir_b = watch_dir / "legal"
    dir_a.mkdir(parents=True)
    dir_b.mkdir(parents=True)

    collector = _make_collector(
        tmp_path,
        honeypots_per_folder=0,
        long_window_s=7200.0,
        long_window_process_files=4,
        long_window_directory_files=4,
        long_window_user_files=4,
        long_window_min_dirs=2,
        long_window_min_corroborators=3,
    )
    slow_proc = ProcessIdentity(
        pid=8400,
        create_time=1700004000.0,
        name="slow_enc.exe",
        exe=r"C:\Lab\slow_enc.exe",
    )

    all_evasion_alerts: list[dict[str, Any]] = []
    for idx in range(4):
        folder = dir_a if idx % 2 == 0 else dir_b
        target = folder / f"doc_{idx}.bin"
        target.write_bytes(os.urandom(4096))
        now = time.time()
        collector.os_adapter.ingest_os_event(
            str(target), slow_proc, event_time=now, source_confidence=0.95
        )
        collector._record("modified", str(target))
        res, _ = collector.step_window(
            previous_bytes=0, now=now + 0.1, dt=1.0, include_processes=False
        )
        # Short-window rate stays low (1 file/s), never crossing High/Critical alone
        assert res["raw_risk"] < 60.0
        all_evasion_alerts.extend(res["evasion_alerts"])

    assert any(
        a["detector"] == "long_window_evasion_detector"
        and a["details"]["pattern"] == "slow_throttled_spread"
        for a in all_evasion_alerts
    )

    inv = collector.investigation_snapshot()
    assert inv["long_window"]["total_alerts"] >= 1
    assert any(
        row["evidence_type"] == "evasion_alert"
        and row["detector"] == "long_window_evasion_detector"
        for row in inv["table_records"]["evidence"]
    )