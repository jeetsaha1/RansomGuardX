"""Tests for OS telemetry attribution classes, PID reuse, and bounded sampling (P-04, RGX-A1, P-03)."""
from __future__ import annotations

import time
from pathlib import Path
from types import SimpleNamespace

from src.runtime.attribution import (
    OSTelemetryAdapter,
    ProcessAttributor,
    ProcessIdentity,
)


class _FakeProc:
    def __init__(
        self,
        pid: int,
        create_time: float,
        name: str = "worker.exe",
        write_bytes: int = 0,
        open_paths: list[str] | None = None,
        exe: str | None = None,
        ppid: int | None = 1,
        username: str | None = "tester",
    ) -> None:
        self.pid = pid
        self._create_time = create_time
        self._write_bytes = write_bytes
        self._open_paths = list(open_paths or [])
        self.info = {
            "pid": pid,
            "name": name,
            "create_time": create_time,
            "exe": exe or f"C:\\Tools\\{name}",
            "ppid": ppid,
            "username": username,
        }

    def create_time(self) -> float:
        return self._create_time

    def io_counters(self):
        return SimpleNamespace(write_bytes=self._write_bytes)

    def open_files(self):
        return [SimpleNamespace(path=p) for p in self._open_paths]


class _FakePsutil:
    Error = RuntimeError

    def __init__(self, procs: list[_FakeProc]) -> None:
        self.procs = procs

    def process_iter(self, attrs=None):
        return list(self.procs)

    def Process(self, pid: int) -> _FakeProc:
        for proc in self.procs:
            if proc.pid == pid:
                return proc
        raise self.Error(f"PID {pid} not found")


def test_direct_os_attribution_authorizes_containment(tmp_path: Path) -> None:
    target = tmp_path / "report.docx"
    adapter = OSTelemetryAdapter()
    proc_id = ProcessIdentity(
        pid=4242, create_time=1700000100.0, name="encryptor.exe", exe="C:\\tmp\\encryptor.exe"
    )
    now = time.time()
    adapter.ingest_os_event(str(target), proc_id, event_time=now, source_confidence=0.96)

    attributor = ProcessAttributor(_FakePsutil([]), os_adapter=adapter)
    result = attributor.attribute_file_event(str(target), event_time=now + 0.1)

    assert result.attribution_class == "DIRECT_OS"
    assert result.can_authorize_containment is True
    assert result.process is not None
    assert result.process.process_instance_id == proc_id.process_instance_id
    assert result.confidence >= 0.9


def test_open_handle_fallback_yields_direct_os(tmp_path: Path) -> None:
    target = tmp_path / "notes.txt"
    proc = _FakeProc(
        pid=2222, create_time=1700000200.0, name="editor.exe", write_bytes=1024, open_paths=[str(target)]
    )
    attributor = ProcessAttributor(_FakePsutil([proc]), os_adapter=OSTelemetryAdapter())
    attributor.sample_process_writers(elapsed=1.0)

    result = attributor.attribute_file_event(str(target))
    assert result.attribution_class == "DIRECT_OS"
    assert result.source == "os_open_file_handle"
    assert result.can_authorize_containment is True
    assert result.process is not None
    assert result.process.pid == 2222


def test_temporal_and_unknown_never_authorize_containment(tmp_path: Path) -> None:
    target = tmp_path / "file.txt"
    proc = _FakeProc(pid=3333, create_time=1700000300.0, name="writer.exe", write_bytes=1000)
    fake_psutil = _FakePsutil([proc])
    attributor = ProcessAttributor(fake_psutil, os_adapter=OSTelemetryAdapter())

    # First sample establishes baseline (0 delta) -> UNKNOWN
    attributor.sample_process_writers(elapsed=1.0)
    unknown = attributor.attribute_file_event(str(target))
    assert unknown.attribution_class == "UNKNOWN"
    assert unknown.can_authorize_containment is False
    assert unknown.display_label == "attribution unavailable"

    # Second sample shows write activity without direct handle/ETW match -> TEMPORAL
    proc._write_bytes = 50_000
    attributor.sample_process_writers(elapsed=1.0)
    temporal = attributor.attribute_file_event(str(target))
    assert temporal.attribution_class == "TEMPORAL"
    assert temporal.can_authorize_containment is False
    assert temporal.display_label == "attribution unavailable"


def test_injection_suspected_withdraws_auto_containment(tmp_path: Path) -> None:
    target = tmp_path / "sheet.xlsx"
    adapter = OSTelemetryAdapter()
    proc_id = ProcessIdentity(pid=5555, create_time=1700000500.0, name="svchost.exe")
    now = time.time()
    adapter.ingest_os_event(str(target), proc_id, event_time=now)

    attributor = ProcessAttributor(_FakePsutil([]), os_adapter=adapter)
    attributor.mark_injection_suspected(proc_id.process_instance_id)

    result = attributor.attribute_file_event(str(target), event_time=now)
    assert result.attribution_class == "INJECTION_SUSPECTED"
    assert result.can_authorize_containment is False


def test_remote_share_paths_and_system_server_classified_as_remote_share(tmp_path: Path) -> None:
    mounted_share = tmp_path / "mounted_share"
    mounted_share.mkdir()
    shared_file = mounted_share / "invoice.pdf"

    attributor = ProcessAttributor(
        _FakePsutil([]),
        os_adapter=OSTelemetryAdapter(),
        remote_roots=(str(mounted_share),),
    )

    unc_result = attributor.attribute_file_event(r"\\fileserver\finance\q4.xlsx")
    assert unc_result.attribution_class == "REMOTE_SHARE"
    assert unc_result.can_authorize_containment is False

    mount_result = attributor.attribute_file_event(str(shared_file))
    assert mount_result.attribution_class == "REMOTE_SHARE"
    assert mount_result.can_authorize_containment is False


def test_pid_reuse_detected_and_bounded_sampling_caps_work() -> None:
    procs = [
        _FakeProc(pid=100 + i, create_time=1700000000.0 + i, name=f"p{i}.exe", write_bytes=1000)
        for i in range(10)
    ]
    fake_psutil = _FakePsutil(procs)
    attributor = ProcessAttributor(
        fake_psutil,
        os_adapter=OSTelemetryAdapter(),
        max_processes_per_sample=4,
    )

    seen_pids: set[int] = set()
    for _ in range(3):
        batch = attributor.sample_process_writers(elapsed=1.0, top_n=10)
        assert len(batch) == 4
        seen_pids.update(item["pid"] for item in batch)
    assert len(seen_pids) == 10

    # Simulate PID 100 being reused with a newer create_time and lower write counter.
    reused = _FakeProc(pid=100, create_time=1700009999.0, name="new_proc.exe", write_bytes=200)
    fake_psutil.procs = [reused]
    sample1 = attributor.sample_process_writers(elapsed=1.0, top_n=5)
    assert sample1[0]["write_bytes"] == 0  # fresh baseline for new instance
    assert attributor.coverage_report()["pid_reuse_events"] == 1

    reused._write_bytes = 1200
    sample2 = attributor.sample_process_writers(elapsed=1.0, top_n=5)
    assert sample2[0]["write_bytes"] == 1000


def test_coverage_report_tracks_counts_and_shares(tmp_path: Path) -> None:
    adapter = OSTelemetryAdapter()
    f1 = tmp_path / "a.txt"
    now = time.time()
    adapter.ingest_os_event(
        str(f1), ProcessIdentity(pid=11, create_time=1700000011.0, name="a.exe"), event_time=now
    )
    attributor = ProcessAttributor(_FakePsutil([]), os_adapter=adapter)
    attributor.attribute_file_event(str(f1), event_time=now)
    attributor.attribute_file_event(r"\\server\share\b.txt", event_time=now)
    attributor.attribute_file_event(str(tmp_path / "c.txt"), event_time=now)

    report = attributor.coverage_report()
    assert report["total_attributed_events"] == 3
    assert report["counts_by_class"]["DIRECT_OS"] == 1
    assert report["counts_by_class"]["REMOTE_SHARE"] == 1
    assert report["counts_by_class"]["UNKNOWN"] == 1
    assert round(sum(report["share_by_class"].values()), 2) == 1.0