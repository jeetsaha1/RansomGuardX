"""End-to-end Phase 3 integration tests for LiveCollector + ProcessIdentityService."""
from __future__ import annotations

import hashlib
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from src.runtime.attribution import ProcessIdentity
from src.runtime.live_collector import LiveCollector


class _FakeNoSuchProcess(Exception):
    pass


class _FakeAccessDenied(Exception):
    pass


class _FakeProcess:
    def __init__(
        self,
        *,
        pid: int,
        create_time: float,
        name: str,
        exe: str | None = None,
        ppid: int | None = None,
        username: str | None = "alice",
        status: str = "running",
        cmdline: list[str] | None = None,
        cwd: str | None = None,
        open_files: list[str] | None = None,
        children: list["_FakeProcess"] | None = None,
    ) -> None:
        self.pid = pid
        self._create_time = create_time
        self._name = name
        self._exe = exe
        self._ppid = ppid
        self._username = username
        self._status = status
        self._cmdline = cmdline if cmdline is not None else [exe or name]
        self._cwd = cwd
        self._open_files = open_files or []
        self._children = children or []

    def create_time(self) -> float:
        return self._create_time

    def name(self) -> str:
        return self._name

    def exe(self) -> str | None:
        return self._exe

    def ppid(self) -> int | None:
        return self._ppid

    def parent(self) -> None:
        return None

    def username(self) -> str | None:
        return self._username

    def status(self) -> str:
        return self._status

    def cmdline(self) -> list[str]:
        return list(self._cmdline)

    def cwd(self) -> str | None:
        return self._cwd

    def open_files(self) -> list[SimpleNamespace]:
        return [SimpleNamespace(path=p) for p in self._open_files]

    def children(self, recursive: bool = True) -> list["_FakeProcess"]:
        return list(self._children)

    def memory_info(self) -> SimpleNamespace:
        return SimpleNamespace(rss=8_388_608, vms=16_777_216)

    def num_threads(self) -> int:
        return 3


class _FakePsutil:
    NoSuchProcess = _FakeNoSuchProcess
    AccessDenied = _FakeAccessDenied

    def __init__(self, procs: dict[int, _FakeProcess]) -> None:
        self._procs = procs

    def Process(self, pid: int) -> _FakeProcess:
        proc = self._procs.get(int(pid))
        if proc is None:
            raise _FakeNoSuchProcess(f"pid {pid} not found")
        return proc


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
        self.incidents[inc_id] = {"id": inc_id, "status": "OPEN"}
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
        return {
            "ts": ts,
            "source": source,
            "risk": raw_risk,
            "raw_risk": raw_risk,
            "state": "Critical" if raw_risk >= 80.0 else "Normal",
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
        "inspect_open_files": False,
    }
    live_cfg.update(live_overrides)
    cfg = {"live": live_cfg, "features": {"hi_entropy_threshold": 7.0}}
    return LiveCollector(cfg, _StubDB(), _StubEngine())


def _write_bin(path: Path, data: bytes) -> tuple[Path, str]:
    path.write_bytes(data)
    return path, hashlib.sha256(data).hexdigest()


def test_unobserved_target_refused_and_direct_os_target_verified_and_released(
    tmp_path: Path,
) -> None:
    collector = _make_collector(tmp_path)

    # 1. Server-resolved enforcement: unobserved target is refused everywhere
    unobs_id = "99999:1700000001.000000"
    refused = collector.verify_containment_target(unobs_id)
    assert refused["verified"] is False
    assert refused["status"] == "UNOBSERVED_TARGET"
    assert collector.resolve_containment_tree(unobs_id)["verified"] is False
    assert collector.capture_target_volatile_evidence(unobs_id) is None

    # 2. Observe a DIRECT_OS process via OS telemetry + step_window
    sim_exe, sim_sha = _write_bin(tmp_path / "sim_enc.exe", b"sim-encryptor-binary")
    victim = tmp_path / "watch" / "budget.xlsx"
    victim.write_text("budget rows", encoding="utf-8")

    proc_id = ProcessIdentity(
        pid=5100,
        create_time=1700001000.0,
        name="sim_enc.exe",
        exe=str(sim_exe),
    )
    now = time.time()
    collector.os_adapter.ingest_os_event(str(victim), proc_id, event_time=now, source_confidence=0.95)
    collector._record("modified", str(victim))
    collector.step_window(previous_bytes=0, now=now + 0.1, include_processes=False)

    proc_map = {
        5100: _FakeProcess(
            pid=5100,
            create_time=1700001000.0,
            name="sim_enc.exe",
            exe=str(sim_exe),
        )
    }
    collector.identity_service._psutil = _FakePsutil(proc_map)

    # 3. Pre-containment verification succeeds and authorizes fail-safe suspension
    ver = collector.verify_containment_target(proc_id.process_instance_id, action="suspend")
    assert ver["verified"] is True
    assert ver["status"] == "VERIFIED"
    assert ver["can_authorize_fail_safe"] is True
    assert ver["can_authorize_approved_containment"] is True
    assert ver["token"]["exe_sha256"] == sim_sha

    # 4. Restart-safe token verification succeeds while same instance is live
    rel = collector.verify_release_token(ver["token"])
    assert rel["verified"] is True
    assert rel["action"] == "resume"

    # 5. PID reuse blocks both containment and post-restart release
    proc_map[5100] = _FakeProcess(
        pid=5100,
        create_time=1700009999.0,
        name="reused.exe",
        exe=str(sim_exe),
    )
    ver_reused = collector.verify_containment_target(proc_id.process_instance_id, action="suspend")
    rel_reused = collector.verify_release_token(ver["token"])
    assert ver_reused["verified"] is False
    assert ver_reused["status"] == "PID_REUSED"
    assert rel_reused["verified"] is False
    assert rel_reused["status"] == "PID_REUSED"


def test_injection_hook_revokes_allowlist_and_blocks_failsafe_through_collector(
    tmp_path: Path,
) -> None:
    collector = _make_collector(tmp_path)
    tool_exe, tool_sha = _write_bin(tmp_path / "backup_agent.exe", b"verified-backup-bin")
    doc = tmp_path / "watch" / "archive.zip"
    doc.write_bytes(b"PK\x03\x04content")

    proc_id = ProcessIdentity(
        pid=6200,
        create_time=1700002000.0,
        name="backup_agent.exe",
        exe=str(tool_exe),
    )
    now = time.time()
    collector.os_adapter.ingest_os_event(str(doc), proc_id, event_time=now, source_confidence=0.95)
    collector._record("modified", str(doc))
    collector.step_window(previous_bytes=0, now=now + 0.1, include_processes=False)

    collector.identity_service._psutil = _FakePsutil(
        {
            6200: _FakeProcess(
                pid=6200,
                create_time=1700002000.0,
                name="backup_agent.exe",
                exe=str(tool_exe),
            )
        }
    )
    collector.identity_service._signer_resolver = lambda path: "TrustedBackupInc"
    collector.identity_service.add_allowlisted_tool(
        label="CorpBackupAgent",
        exe=str(tool_exe),
        sha256=tool_sha,
        signer="TrustedBackupInc",
    )

    # Before injection: allow-list blocks containment
    before = collector.verify_containment_target(proc_id.process_instance_id, action="suspend")
    assert before["verified"] is False
    assert before["status"] == "ALLOWLISTED_TOOL"
    assert before["is_allowlisted"] is True

    # Injection signal via LiveCollector automatically revokes allow-list,
    # blocks fail-safe auto-suspension, and leaves approved containment enabled
    alert = collector.report_module_load(
        proc_id.process_instance_id,
        r"C:\Users\alice\AppData\Local\Temp\inject.dll",
        signed=False,
        process_name="backup_agent.exe",
    )
    assert alert is not None

    after = collector.verify_containment_target(proc_id.process_instance_id, action="suspend")
    assert after["verified"] is True
    assert after["is_allowlisted"] is False
    assert after["injection_suspected"] is True
    assert after["attribution_class"] == "INJECTION_SUSPECTED"
    assert after["can_authorize_fail_safe"] is False
    assert after["can_authorize_approved_containment"] is True


def test_tree_resolution_volatile_evidence_and_status_exposure(tmp_path: Path) -> None:
    root_exe, root_sha = _write_bin(tmp_path / "dropper.exe", b"dropper-bin")
    child_exe, _ = _write_bin(tmp_path / "worker_enc.exe", b"worker-bin")
    prot_exe, _ = _write_bin(tmp_path / "critical_svc.exe", b"critical-bin")

    collector = _make_collector(tmp_path, protected_exe_paths=[str(prot_exe)])
    target_file = tmp_path / "watch" / "payroll.docx"
    target_file.write_text("payroll", encoding="utf-8")

    proc_id = ProcessIdentity(
        pid=7300,
        create_time=1700003000.0,
        name="dropper.exe",
        exe=str(root_exe),
    )
    now = time.time()
    collector.os_adapter.ingest_os_event(str(target_file), proc_id, event_time=now, source_confidence=0.95)
    collector._record("modified", str(target_file))
    collector.step_window(previous_bytes=0, now=now + 0.1, include_processes=False)

    child_bad = _FakeProcess(
        pid=7301,
        create_time=1700003001.0,
        name="worker_enc.exe",
        exe=str(child_exe),
        ppid=7300,
    )
    child_prot = _FakeProcess(
        pid=7302,
        create_time=1700003002.0,
        name="critical_svc.exe",
        exe=str(prot_exe),
        ppid=7300,
    )
    root_proc = _FakeProcess(
        pid=7300,
        create_time=1700003000.0,
        name="dropper.exe",
        exe=str(root_exe),
        cmdline=[str(root_exe), "--run"],
        cwd=str(tmp_path),
        open_files=[str(target_file)],
        children=[child_bad, child_prot],
    )
    collector.identity_service._psutil = _FakePsutil(
        {7300: root_proc, 7301: child_bad, 7302: child_prot}
    )

    tree = collector.resolve_containment_tree(proc_id.process_instance_id)
    assert tree["verified"] is True
    assert [t["pid"] for t in tree["targets"]] == [7300, 7301]
    assert [p["pid"] for p in tree["skipped_protected"]] == [7302]

    volatile = collector.capture_target_volatile_evidence(proc_id.process_instance_id)
    assert volatile is not None
    assert volatile["exe_sha256"] == root_sha
    assert volatile["open_files"] == [str(target_file)]
    assert len(volatile["children"]) == 2

    status = collector.status()
    inv = collector.investigation_snapshot()
    assert status["process_identity_service"]["volatile_captures_total"] == 1
    assert inv["process_identity_service"]["protected_exe_paths_count"] >= 1