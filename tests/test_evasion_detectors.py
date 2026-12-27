"""Tests for injection, trusted-process abuse, canary allow-list, and long-window evasion (RGX-E2)."""
from __future__ import annotations

from pathlib import Path

from src.common.event_schema import CanonicalEvent
from src.runtime.evasion_detectors import (
    InjectionDetector,
    LongWindowEvasionDetector,
    VerifiedCanaryAllowlist,
)


def _proc(
    pid: int = 4200,
    create_time: float = 1700000100.0,
    name: str = "scanner.exe",
    exe: str = r"C:\Program Files\Backup\scanner.exe",
    sha256: str = "a" * 64,
    signer: str = "TrustedCorp Code Signing",
    username: str = "alice",
) -> dict:
    return {
        "pid": pid,
        "create_time": create_time,
        "process_instance_id": f"{pid}:{create_time:.6f}",
        "name": name,
        "exe": exe,
        "username": username,
        "sha256": sha256,
        "signer": signer,
    }


def _file_event(
    event_type: str,
    path: str,
    *,
    ts: float,
    proc: dict | None = None,
    old_path: str | None = None,
    user_id: str | None = "alice",
) -> CanonicalEvent:
    file_meta = {
        "path": path,
        "extension": Path(path).suffix.lower(),
        "is_honeypot": False,
    }
    if old_path is not None:
        file_meta["old_path"] = old_path
    return CanonicalEvent(
        event_type=event_type,
        source_adapter="windows_etw_file_io",
        endpoint_id="ep-local",
        host_id="host-local",
        event_time=ts,
        user_id=user_id,
        priority_class="P1",
        attribution_class="DIRECT_OS" if proc else "UNKNOWN",
        attribution_confidence=0.95 if proc else 0.0,
        file=file_meta,
        process=proc,
    )


def test_injection_withdraws_trusted_status_and_triggers_callback() -> None:
    flagged_ids: list[str] = []
    detector = InjectionDetector(on_injection_detected=flagged_ids.append)
    proc_id = "6100:1700000600.000000"

    detector.register_trusted_process(
        proc_id,
        exe=r"C:\Windows\System32\svchost.exe",
        sha256="b" * 64,
        signer="Microsoft Windows",
    )
    assert detector.is_trusted(proc_id) is True

    # Legitimate signed DLL from System32 does not alert.
    clean = detector.inspect_module_load(
        proc_id,
        r"C:\Windows\System32\bcrypt.dll",
        signed=True,
        expected_signer="Microsoft Windows",
        actual_signer="Microsoft Windows",
    )
    assert clean is None
    assert detector.is_trusted(proc_id) is True

    # Unsigned DLL loaded from Temp withdraws trust immediately.
    alert = detector.inspect_module_load(
        proc_id,
        r"C:\Users\alice\AppData\Local\Temp\inject.dll",
        signed=False,
        expected_signer="Microsoft Windows",
        actual_signer=None,
    )
    assert alert is not None
    assert alert.details["trusted_status_withdrawn"] is True
    assert detector.is_trusted(proc_id) is False
    assert detector.is_injection_suspected(proc_id) is True
    assert flagged_ids == [proc_id]

    # Once revoked, re-registering the same process instance cannot restore trust.
    detector.register_trusted_process(
        proc_id,
        exe=r"C:\Windows\System32\svchost.exe",
        sha256="b" * 64,
        signer="Microsoft Windows",
    )
    assert detector.is_trusted(proc_id) is False


def test_remote_thread_and_anomalous_parent_child_chains() -> None:
    detector = InjectionDetector()

    rt_alert = detector.inspect_remote_thread(
        target_process_instance_id="7001:1700000700.000000",
        source_process_instance_id="7002:1700000701.000000",
        source_name="loader.exe",
        target_name="explorer.exe",
    )
    assert rt_alert is not None
    assert rt_alert.details["signal_type"] == "remote_thread_creation"
    assert detector.is_injection_suspected("7001:1700000700.000000") is True

    # Office spawning PowerShell is flagged.
    spawn_alert = detector.inspect_parent_child(
        "7003:1700000702.000000",
        child_name="powershell.exe",
        parent_name="WINWORD.EXE",
    )
    assert spawn_alert is not None
    assert spawn_alert.details["signal_type"] == "unusual_parent_child_chain"

    # System binary spawned by unexpected parent is flagged.
    sys_alert = detector.inspect_parent_child(
        "7004:1700000703.000000",
        child_name="svchost.exe",
        parent_name="cmd.exe",
    )
    assert sys_alert is not None
    assert sys_alert.details["signal_type"] == "unexpected_system_parent"

    # Normal services.exe -> svchost.exe does not alert.
    normal = detector.inspect_parent_child(
        "7005:1700000704.000000",
        child_name="svchost.exe",
        parent_name="services.exe",
    )
    assert normal is None


def test_canary_allowlist_requires_verified_identity_and_revokes_on_injection() -> None:
    injection = InjectionDetector()
    allowlist = VerifiedCanaryAllowlist(injection_detector=injection)
    allowlist.add_verified_tool(
        label="CorpBackupAgent",
        exe=r"C:\Program Files\Backup\scanner.exe",
        sha256="a" * 64,
        signer="TrustedCorp Code Signing",
    )

    legit = _proc()
    ok, label = allowlist.check_canary_touch(legit, r"C:\Docs\canary_1.txt")
    assert ok is True
    assert label == "CorpBackupAgent"
    assert len(allowlist.recorded_touches()) == 1

    # Same name/path but wrong hash is rejected.
    spoof = _proc(pid=4201, sha256="f" * 64)
    ok_spoof, label_spoof = allowlist.check_canary_touch(spoof, r"C:\Docs\canary_1.txt")
    assert ok_spoof is False
    assert label_spoof is None

    # If the verified tool is later injected, allow-list stops applying immediately.
    injection.inspect_remote_thread(
        target_process_instance_id=legit["process_instance_id"],
        source_process_instance_id="9999:1700000999.000000",
        source_name="evil.exe",
        target_name="scanner.exe",
    )
    ok_after, label_after = allowlist.check_canary_touch(legit, r"C:\Docs\canary_2.txt")
    assert ok_after is False
    assert label_after is None


def test_long_window_catches_throttled_multi_hour_encryption(tmp_path: Path) -> None:
    root = tmp_path / "vault"
    sub_a = root / "finance"
    sub_b = root / "legal"
    sub_a.mkdir(parents=True)
    sub_b.mkdir(parents=True)

    detector = LongWindowEvasionDetector(
        window_s=7200.0,  # 2-hour window
        process_unique_file_threshold=6,
        directory_unique_file_threshold=6,
        user_unique_file_threshold=6,
        min_directory_spread=2,
        min_corroborating_signals=3,
        watch_roots=(str(root),),
    )
    proc = _proc(pid=8100, create_time=1700000001.0, name="slow_enc.exe", username="bob")

    # Drip 1 file every 10 minutes (600s) across two directories -> invisible to 1s rate detectors.
    t0 = 1700001000.0
    collected_alerts: list[dict] = []
    for idx in range(6):
        folder = sub_a if idx % 2 == 0 else sub_b
        target = folder / f"doc_{idx}.docx"
        ev = _file_event(
            "file_modified",
            str(target),
            ts=t0 + idx * 600.0,
            proc=proc,
            user_id="bob",
        )
        collected_alerts.extend(detector.ingest_event(ev, encrypted_looking=True))

    entity_types = {a["entity_type"] for a in collected_alerts}
    assert entity_types == {"process", "directory_tree", "user"}
    assert all(a["details"]["pattern"] == "slow_throttled_spread" for a in collected_alerts)


def test_long_window_catches_copy_encrypt_delete_and_ignores_benign_edits(
    tmp_path: Path,
) -> None:
    root = tmp_path / "work"
    root.mkdir()

    # 1. Benign plain edits (low entropy, no extension change, no delete-after-create) should NOT alert.
    benign_detector = LongWindowEvasionDetector(
        window_s=3600.0,
        process_unique_file_threshold=4,
        directory_unique_file_threshold=4,
        user_unique_file_threshold=4,
        min_directory_spread=1,
        min_corroborating_signals=3,
        watch_roots=(str(root),),
    )
    benign_proc = _proc(pid=8200, name="notes.exe", username="carol")
    for idx in range(10):
        ev = _file_event(
            "file_modified",
            str(root / f"note_{idx}.txt"),
            ts=1700002000.0 + idx * 10.0,
            proc=benign_proc,
            user_id="carol",
        )
        assert benign_detector.ingest_event(ev, encrypted_looking=False) == []

    # 2. Copy-encrypt-delete cycles trigger even below high total file threshold.
    ced_detector = LongWindowEvasionDetector(
        window_s=3600.0,
        process_unique_file_threshold=50,
        directory_unique_file_threshold=50,
        user_unique_file_threshold=50,
        min_directory_spread=2,
        min_corroborating_signals=3,
        watch_roots=(str(root),),
    )
    ced_proc = _proc(pid=8201, name="ced_sim.exe", username="dave")
    alerts: list[dict] = []
    for idx in range(3):
        t = 1700003000.0 + idx * 30.0
        alerts.extend(
            ced_detector.ingest_event(
                _file_event("file_created", str(root / f"f{idx}.enc"), ts=t, proc=ced_proc, user_id="dave"),
                encrypted_looking=True,
            )
        )
        alerts.extend(
            ced_detector.ingest_event(
                _file_event("file_deleted", str(root / f"f{idx}.docx"), ts=t + 1.0, proc=ced_proc, user_id="dave"),
                encrypted_looking=False,
            )
        )

    assert len(alerts) >= 1
    assert any(a["details"]["pattern"] == "copy_encrypt_delete_pattern" for a in alerts)