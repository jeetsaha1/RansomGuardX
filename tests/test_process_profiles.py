"""Tests for per-process behavioural profiles (Phase 2, Blueprint Section 3.2)."""
from __future__ import annotations

import time
from pathlib import Path

from src.common.event_schema import CanonicalEvent
from src.runtime.process_profiles import ProcessProfileTracker


def _make_proc(
    pid: int = 4100,
    create_time: float = 1700000100.0,
    name: str = "worker.exe",
    write_bytes: int = 0,
    write_rate: float = 0.0,
) -> dict:
    return {
        "pid": pid,
        "create_time": create_time,
        "process_instance_id": f"{pid}:{create_time:.6f}",
        "name": name,
        "exe": f"C:\\Tools\\{name}",
        "ppid": 1000,
        "parent_instance_id": "1000:1700000001.000000",
        "username": "analyst",
        "write_bytes": write_bytes,
        "write_rate_bytes_per_s": write_rate,
    }


def _make_event(
    event_type: str,
    proc: dict | None,
    *,
    path: str | None = None,
    old_path: str | None = None,
    event_time: float | None = None,
    attribution_class: str = "DIRECT_OS",
    priority_class: str = "P1",
    is_honeypot: bool = False,
) -> CanonicalEvent:
    file_meta = None
    if path is not None:
        file_meta = {
            "path": path,
            "extension": Path(path).suffix.lower(),
            "is_honeypot": is_honeypot,
        }
        if old_path is not None:
            file_meta["old_path"] = old_path

    return CanonicalEvent(
        event_type=event_type,
        source_adapter="windows_etw_file_io" if attribution_class == "DIRECT_OS" else "watchdog_fallback",
        endpoint_id="ep-local",
        host_id="host-local",
        event_time=time.time() if event_time is None else event_time,
        priority_class=priority_class,
        attribution_class=attribution_class,
        attribution_confidence=0.95 if attribution_class == "DIRECT_OS" else 0.35,
        file=file_meta,
        process=proc,
    )


def test_profile_tracks_behaviours_and_entropy_shifts(tmp_path: Path) -> None:
    tracker = ProcessProfileTracker()
    proc = _make_proc(pid=5100, create_time=1700000500.0, name="sim_enc.exe")
    dir_a = tmp_path / "finance"
    dir_b = tmp_path / "hr"
    dir_a.mkdir()
    dir_b.mkdir()

    t0 = 1700001000.0
    f1 = str(dir_a / "budget.xlsx")
    f1_enc = str(dir_a / "budget.xlsx.locked")
    f2 = str(dir_b / "payroll.docx")
    f2_tmp = str(dir_b / "payroll.docx.enc")

    # Repeated modify -> overwrite signal, plus valid before/after entropy shift
    tracker.ingest_event(
        _make_event("file_modified", proc, path=f1, event_time=t0),
        entropy_before=4.1,
        entropy_after=7.8,
        encrypted_looking=True,
        write_bytes=65536,
        write_rate_bytes_per_s=65536.0,
    )
    tracker.ingest_event(
        _make_event("file_modified", proc, path=f1, event_time=t0 + 1.0),
        entropy_before=4.5,
        entropy_after=7.9,
        encrypted_looking=True,
        write_bytes=131072,
        write_rate_bytes_per_s=131072.0,
    )

    # Rename with extension change
    tracker.ingest_event(
        _make_event("file_renamed", proc, path=f1_enc, old_path=f1, event_time=t0 + 2.0),
    )

    # Copy-encrypt-delete pattern in second directory (dir fan-out = 2)
    tracker.ingest_event(
        _make_event("file_created", proc, path=f2_tmp, event_time=t0 + 3.0),
        entropy_after=7.95,  # before-state missing -> should NOT fabricate a shift pair
        encrypted_looking=True,
    )
    tracker.ingest_event(
        _make_event("file_deleted", proc, path=f2, event_time=t0 + 4.0),
    )

    profile = tracker.get_profile(proc["process_instance_id"], now=t0 + 5.0)
    assert profile is not None
    assert profile["primary_attribution_class"] == "DIRECT_OS"
    assert profile["has_direct_attribution"] is True
    assert profile["write_volume"]["write_bytes_total"] == 196608
    assert profile["write_volume"]["peak_write_rate_bytes_per_s"] == 131072.0
    assert profile["file_activity"]["modified"] == 2
    assert profile["file_activity"]["renamed"] == 1
    assert profile["file_activity"]["created"] == 1
    assert profile["file_activity"]["deleted"] == 1
    assert profile["file_activity"]["unique_files_count"] == 4
    assert profile["directory_fan_out"]["unique_directories_count"] == 2
    assert profile["extension_profile"]["extension_changes_count"] == 1
    assert profile["extension_profile"]["top_transitions"] == {".xlsx->.locked": 1}
    assert profile["overwrite_behaviour"]["overwrite_events_count"] == 1
    assert profile["overwrite_behaviour"]["overwritten_files_count"] == 1
    assert profile["overwrite_behaviour"]["copy_encrypt_delete_signals"] == 1
    assert profile["entropy_profile"]["samples"] == 3
    assert profile["entropy_profile"]["shift_pairs_observed"] == 2
    assert profile["entropy_profile"]["mean_entropy_shift"] == round((3.7 + 3.4) / 2, 4)
    assert profile["entropy_profile"]["max_entropy_shift"] == 3.7
    assert profile["temporal_pattern"]["mean_inter_event_s"] == 1.0
    assert profile["behaviour_score"] > 30.0


def test_missing_before_entropy_stays_none_and_pid_reuse_stays_isolated(tmp_path: Path) -> None:
    tracker = ProcessProfileTracker()
    old_proc = _make_proc(pid=7777, create_time=1700000100.0, name="old.exe")
    reused_proc = _make_proc(pid=7777, create_time=1700009999.0, name="new.exe")

    tracker.ingest_event(
        _make_event("file_modified", old_proc, path=str(tmp_path / "a.txt"), event_time=1700000200.0),
        entropy_after=7.5,
        encrypted_looking=True,
    )
    tracker.ingest_event(
        _make_event("file_modified", reused_proc, path=str(tmp_path / "b.txt"), event_time=1700010000.0),
        entropy_after=3.2,
        encrypted_looking=False,
    )

    p_old = tracker.get_profile(old_proc["process_instance_id"], now=1700010005.0)
    p_new = tracker.get_profile(reused_proc["process_instance_id"], now=1700010005.0)
    assert p_old is not None and p_new is not None
    assert p_old["name"] == "old.exe"
    assert p_new["name"] == "new.exe"
    assert p_old["entropy_profile"]["mean_entropy_shift"] is None
    assert p_old["entropy_profile"]["high_entropy_events"] == 1
    assert p_new["entropy_profile"]["high_entropy_events"] == 0


def test_attribution_honesty_for_temporal_unknown_and_injection(tmp_path: Path) -> None:
    tracker = ProcessProfileTracker()
    temporal_proc = _make_proc(pid=3001, create_time=1700000300.0, name="backup.exe")
    injected_proc = _make_proc(pid=3002, create_time=1700000301.0, name="svchost.exe")

    # UNKNOWN event should not create a profile
    res_unknown = tracker.ingest_event(
        _make_event("file_modified", None, path=str(tmp_path / "u.txt"), attribution_class="UNKNOWN")
    )
    assert res_unknown is None
    assert tracker.summary()["unattributed_events"] == 1

    # TEMPORAL-only profile must report "attribution unavailable"
    tracker.ingest_event(
        _make_event("file_modified", temporal_proc, path=str(tmp_path / "t.txt"), attribution_class="TEMPORAL")
    )
    t_prof = tracker.get_profile(temporal_proc["process_instance_id"])
    assert t_prof is not None
    assert t_prof["primary_attribution_class"] == "TEMPORAL"
    assert t_prof["has_direct_attribution"] is False
    assert t_prof["display_label"] == "attribution unavailable"

    # INJECTION_SUSPECTED overrides DIRECT_OS trust display
    tracker.ingest_event(
        _make_event("file_modified", injected_proc, path=str(tmp_path / "i1.txt"), attribution_class="DIRECT_OS")
    )
    tracker.ingest_event(
        _make_event(
            "file_modified",
            injected_proc,
            path=str(tmp_path / "i2.txt"),
            attribution_class="INJECTION_SUSPECTED",
        )
    )
    i_prof = tracker.get_profile(injected_proc["process_instance_id"])
    assert i_prof is not None
    assert i_prof["primary_attribution_class"] == "INJECTION_SUSPECTED"
    assert "INJECTION_SUSPECTED" in i_prof["display_label"]


def test_bounded_eviction_preserves_honeypot_suspects(tmp_path: Path) -> None:
    tracker = ProcessProfileTracker(max_profiles=2)
    suspect = _make_proc(pid=901, create_time=1700000001.0, name="suspect.exe")
    benign_old = _make_proc(pid=902, create_time=1700000002.0, name="benign_old.exe")
    benign_new = _make_proc(pid=903, create_time=1700000003.0, name="benign_new.exe")

    tracker.ingest_event(
        _make_event(
            "honeypot_touched",
            suspect,
            path=str(tmp_path / "canary.txt"),
            event_time=1700000100.0,
            priority_class="P0",
            is_honeypot=True,
        )
    )
    tracker.ingest_event(
        _make_event("file_modified", benign_old, path=str(tmp_path / "b1.txt"), event_time=1700000200.0)
    )
    tracker.ingest_event(
        _make_event("file_modified", benign_new, path=str(tmp_path / "b2.txt"), event_time=1700000300.0)
    )

    summary = tracker.summary(now=1700000305.0)
    assert summary["tracked_profiles"] == 2
    assert summary["evicted_profiles"] == 1
    assert tracker.get_profile(suspect["process_instance_id"]) is not None
    assert tracker.get_profile(benign_old["process_instance_id"]) is None
    assert tracker.get_profile(benign_new["process_instance_id"]) is not None