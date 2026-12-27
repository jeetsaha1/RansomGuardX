"""Tests for the Phase 3 verified process-identity service (P-11, RGX-R1, RGX-R2)."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from src.runtime.evasion_detectors import InjectionDetector
from src.runtime.process_identity_service import (
    ProcessIdentityService,
    ProcessIdentityToken,
)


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
        parent: "_FakeProcess | None" = None,
        username: str | None = "alice",
        status: str = "running",
        cmdline: list[str] | None = None,
        cwd: str | None = None,
        open_files: list[str] | None = None,
        children: list["_FakeProcess"] | None = None,
        rss: int = 10_485_760,
        vms: int = 20_971_520,
        num_threads: int = 4,
        deny_all: bool = False,
        deny_open_files: bool = False,
    ) -> None:
        self.pid = pid
        self._create_time = create_time
        self._name = name
        self._exe = exe
        self._ppid = ppid
        self._parent = parent
        self._username = username
        self._status = status
        self._cmdline = cmdline if cmdline is not None else [exe or name, "--run"]
        self._cwd = cwd
        self._open_files = open_files or []
        self._children = children or []
        self._rss = rss
        self._vms = vms
        self._num_threads = num_threads
        self._deny_all = deny_all
        self._deny_open_files = deny_open_files

    def create_time(self) -> float:
        if self._deny_all:
            raise _FakeAccessDenied("access denied")
        return self._create_time

    def name(self) -> str:
        if self._deny_all:
            raise _FakeAccessDenied("access denied")
        return self._name

    def exe(self) -> str | None:
        return self._exe

    def ppid(self) -> int | None:
        return self._ppid

    def parent(self) -> "_FakeProcess | None":
        return self._parent

    def username(self) -> str | None:
        return self._username

    def status(self) -> str:
        return self._status

    def cmdline(self) -> list[str]:
        return list(self._cmdline)

    def cwd(self) -> str | None:
        return self._cwd

    def open_files(self) -> list[SimpleNamespace]:
        if self._deny_open_files:
            raise _FakeAccessDenied("cannot read open files")
        return [SimpleNamespace(path=p) for p in self._open_files]

    def children(self, recursive: bool = True) -> list["_FakeProcess"]:
        return list(self._children)

    def memory_info(self) -> SimpleNamespace:
        return SimpleNamespace(rss=self._rss, vms=self._vms)

    def num_threads(self) -> int:
        return self._num_threads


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


def _write_binary(path: Path, payload: bytes) -> tuple[Path, str]:
    path.write_bytes(payload)
    return path, hashlib.sha256(payload).hexdigest()


def test_pid_reuse_and_metadata_mismatch_rejected(tmp_path: Path) -> None:
    bin_a, sha_a = _write_binary(tmp_path / "sim_a.exe", b"binary-a-payload")
    bin_b, sha_b = _write_binary(tmp_path / "sim_b.exe", b"binary-b-payload")

    signers = {os.path.normcase(os.path.realpath(str(bin_a))): "LabSigner"}
    parent = _FakeProcess(pid=1000, create_time=1700000001.0, name="explorer.exe")
    proc = _FakeProcess(
        pid=4100,
        create_time=1700000500.0,
        name="sim_a.exe",
        exe=str(bin_a),
        ppid=1000,
        parent=parent,
    )
    service = ProcessIdentityService(
        psutil_module=_FakePsutil({1000: parent, 4100: proc}),
        signer_resolver=lambda p: signers.get(os.path.normcase(os.path.realpath(p))),
    )

    # 1. Exact live match with DIRECT_OS + reversible suspend authorizes fail-safe
    ok = service.verify_process_for_containment(
        pid=4100,
        expected_create_time=1700000500.0,
        expected_exe=str(bin_a),
        expected_sha256=sha_a,
        expected_signer="LabSigner",
        attribution_class="DIRECT_OS",
        action="suspend",
    )
    assert ok.verified is True
    assert ok.status == "VERIFIED"
    assert ok.can_authorize_fail_safe is True
    assert ok.can_authorize_approved_containment is True
    assert ok.token is not None

    # 2. PID reuse (different create_time) is refused
    reused = service.verify_process_for_containment(
        pid=4100,
        expected_create_time=1700000100.0,
        attribution_class="DIRECT_OS",
        action="suspend",
    )
    assert reused.verified is False
    assert reused.status == "PID_REUSED"
    assert reused.can_authorize_fail_safe is False

    # 3. Executable path mismatch is refused
    exe_mismatch = service.verify_process_for_containment(
        pid=4100,
        expected_create_time=1700000500.0,
        expected_exe=str(bin_b),
        attribution_class="DIRECT_OS",
        action="suspend",
    )
    assert exe_mismatch.verified is False
    assert exe_mismatch.status == "EXE_MISMATCH"

    # 4. SHA-256 mismatch is refused
    hash_mismatch = service.verify_process_for_containment(
        pid=4100,
        expected_create_time=1700000500.0,
        expected_sha256=sha_b,
        attribution_class="DIRECT_OS",
        action="suspend",
    )
    assert hash_mismatch.verified is False
    assert hash_mismatch.status == "HASH_MISMATCH"

    # 5. Signer mismatch is refused
    signer_mismatch = service.verify_process_for_containment(
        pid=4100,
        expected_create_time=1700000500.0,
        expected_signer="OtherSigner",
        attribution_class="DIRECT_OS",
        action="suspend",
    )
    assert signer_mismatch.verified is False
    assert signer_mismatch.status == "SIGNER_MISMATCH"

    # 6. Missing PID and AccessDenied return explicit refusal statuses
    missing = service.verify_process_for_containment(
        pid=99999,
        expected_create_time=1700000500.0,
        attribution_class="DIRECT_OS",
    )
    assert missing.verified is False
    assert missing.status == "PID_NOT_FOUND"

    denied_proc = _FakeProcess(pid=4200, create_time=1700000500.0, name="locked.exe", deny_all=True)
    denied_service = ProcessIdentityService(psutil_module=_FakePsutil({4200: denied_proc}))
    denied = denied_service.verify_process_for_containment(
        pid=4200,
        expected_create_time=1700000500.0,
        attribution_class="DIRECT_OS",
    )
    assert denied.verified is False
    assert denied.status == "ACCESS_DENIED"


def test_symlink_exe_rejected_and_protected_checks_ignore_name_spoofing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real_protected, _ = _write_binary(tmp_path / "sys_critical.exe", b"critical-os")
    spoof_svchost, _ = _write_binary(tmp_path / "svchost.exe", b"fake-svchost-in-temp")

    procs = {
        os.getpid(): _FakeProcess(
            pid=os.getpid(),
            create_time=1700000001.0,
            name="python.exe",
            exe=str(spoof_svchost),
        ),
        5001: _FakeProcess(
            pid=5001,
            create_time=1700000501.0,
            name="sys_critical.exe",
            exe=str(real_protected),
        ),
        5002: _FakeProcess(
            pid=5002,
            create_time=1700000502.0,
            name="svchost.exe",
            exe=str(spoof_svchost),
        ),
    }
    service = ProcessIdentityService(
        psutil_module=_FakePsutil(procs),
        protected_exe_paths={str(real_protected)},
    )

    # 1. Agent's own PID is always protected
    self_res = service.verify_process_for_containment(
        pid=os.getpid(),
        expected_create_time=1700000001.0,
        attribution_class="DIRECT_OS",
        action="suspend",
    )
    assert self_res.verified is False
    assert self_res.status == "PROTECTED_PROCESS"
    assert self_res.is_protected is True

    # 2. Canonical protected executable path is protected
    prot_res = service.verify_process_for_containment(
        pid=5001,
        expected_create_time=1700000501.0,
        attribution_class="DIRECT_OS",
        action="suspend",
    )
    assert prot_res.verified is False
    assert prot_res.status == "PROTECTED_PROCESS"

    # 3. Spoofed binary named "svchost.exe" outside System32 is NOT protected (no name-only allow-list)
    spoof_res = service.verify_process_for_containment(
        pid=5002,
        expected_create_time=1700000502.0,
        attribution_class="DIRECT_OS",
        action="suspend",
    )
    assert spoof_res.verified is True
    assert spoof_res.is_protected is False
    assert spoof_res.can_authorize_fail_safe is True

    # 4. Symlink / reparse-point executable is rejected (RGX-R2)
    monkeypatch.setattr(service, "_is_symlink_or_reparse", lambda path: True)
    sym_res = service.verify_process_for_containment(
        pid=5002,
        expected_create_time=1700000502.0,
        attribution_class="DIRECT_OS",
        action="suspend",
    )
    assert sym_res.verified is False
    assert sym_res.status == "SYMLINK_EXE_REJECTED"


def test_verified_allowlist_and_injection_revocation_and_failsafe_gating(
    tmp_path: Path,
) -> None:
    tool_exe, tool_sha = _write_binary(tmp_path / "backup_tool.exe", b"legit-backup-tool")
    proc = _FakeProcess(
        pid=6100,
        create_time=1700000600.0,
        name="backup_tool.exe",
        exe=str(tool_exe),
    )
    injection = InjectionDetector()
    service = ProcessIdentityService(
        psutil_module=_FakePsutil({6100: proc}),
        injection_detector=injection,
        signer_resolver=lambda p: "TrustedBackupCorp",
    )
    service.add_allowlisted_tool(
        label="CorpBackup",
        exe=str(tool_exe),
        sha256=tool_sha,
        signer="TrustedBackupCorp",
    )

    # 1. Verified allow-listed tool blocks containment while uncompromised
    blocked = service.verify_process_for_containment(
        pid=6100,
        expected_create_time=1700000600.0,
        attribution_class="DIRECT_OS",
        action="suspend",
    )
    assert blocked.verified is False
    assert blocked.status == "ALLOWLISTED_TOOL"
    assert blocked.is_allowlisted is True
    assert blocked.allowlist_label == "CorpBackup"

    # 2. Once injection is detected, allow-list is bypassed (RGX-E2),
    #    fail-safe auto-suspension stays False, and approved containment is enabled (RGX-A1)
    injection.inspect_remote_thread(
        target_process_instance_id="6100:1700000600.000000",
        source_process_instance_id="9999:1700000999.000000",
        source_name="loader.exe",
        target_name="backup_tool.exe",
    )
    after_inj = service.verify_process_for_containment(
        pid=6100,
        expected_create_time=1700000600.0,
        attribution_class="DIRECT_OS",
        action="suspend",
    )
    assert after_inj.verified is True
    assert after_inj.is_allowlisted is False
    assert after_inj.injection_suspected is True
    assert after_inj.attribution_class == "INJECTION_SUSPECTED"
    assert after_inj.can_authorize_fail_safe is False
    assert after_inj.can_authorize_approved_containment is True

    # 3. Terminate is NEVER eligible for fail-safe, and TEMPORAL/REMOTE_SHARE cannot authorize containment
    other_exe, _ = _write_binary(tmp_path / "enc.exe", b"enc-payload")
    enc_proc = _FakeProcess(pid=6200, create_time=1700000620.0, name="enc.exe", exe=str(other_exe))
    svc2 = ProcessIdentityService(psutil_module=_FakePsutil({6200: enc_proc}))

    term_res = svc2.verify_process_for_containment(
        pid=6200,
        expected_create_time=1700000620.0,
        attribution_class="DIRECT_OS",
        action="terminate",
    )
    assert term_res.verified is True
    assert term_res.can_authorize_fail_safe is False
    assert term_res.can_authorize_approved_containment is True

    temp_res = svc2.verify_process_for_containment(
        pid=6200,
        expected_create_time=1700000620.0,
        attribution_class="TEMPORAL",
        action="suspend",
    )
    assert temp_res.verified is True
    assert temp_res.can_authorize_fail_safe is False
    assert temp_res.can_authorize_approved_containment is False


def test_restart_safe_token_verification_detects_tamper_and_pid_reuse(
    tmp_path: Path,
) -> None:
    target_exe, _ = _write_binary(tmp_path / "worker.exe", b"worker-bin-v1")
    proc_map = {
        7100: _FakeProcess(
            pid=7100,
            create_time=1700000700.0,
            name="worker.exe",
            exe=str(target_exe),
        )
    }
    service = ProcessIdentityService(psutil_module=_FakePsutil(proc_map))

    token = service.issue_token(7100)
    assert token is not None
    persisted = token.to_dict()

    # Simulated agent restart: fresh service instance verifies persisted token
    restarted = ProcessIdentityService(psutil_module=_FakePsutil(proc_map))
    rel_ok = restarted.verify_token_for_release(persisted)
    assert rel_ok.verified is True
    assert rel_ok.action == "resume"

    # Tampered token digest is rejected
    tampered = dict(persisted)
    tampered["pid"] = 7101
    rel_tampered = restarted.verify_token_for_release(tampered)
    assert rel_tampered.verified is False
    assert rel_tampered.status == "TOKEN_TAMPERED"

    # Malformed token is rejected
    rel_bad = restarted.verify_token_for_release({"bad": "payload"})
    assert rel_bad.verified is False
    assert rel_bad.status == "INVALID_TOKEN"

    # PID reused by a newer process after restart is rejected
    proc_map[7100] = _FakeProcess(
        pid=7100,
        create_time=1700009999.0,
        name="other.exe",
        exe=str(target_exe),
    )
    rel_reused = restarted.verify_token_for_release(persisted)
    assert rel_reused.verified is False
    assert rel_reused.status == "PID_REUSED"


def test_process_tree_filtering_and_volatile_evidence_capture(tmp_path: Path) -> None:
    root_exe, root_sha = _write_binary(tmp_path / "dropper.exe", b"dropper")
    child_exe, _ = _write_binary(tmp_path / "child_enc.exe", b"child-enc")
    prot_exe, _ = _write_binary(tmp_path / "protected_helper.exe", b"protected")

    child_bad = _FakeProcess(
        pid=8101,
        create_time=1700000801.0,
        name="child_enc.exe",
        exe=str(child_exe),
        ppid=8100,
    )
    child_prot = _FakeProcess(
        pid=8102,
        create_time=1700000802.0,
        name="protected_helper.exe",
        exe=str(prot_exe),
        ppid=8100,
    )
    root = _FakeProcess(
        pid=8100,
        create_time=1700000800.0,
        name="dropper.exe",
        exe=str(root_exe),
        cmdline=[str(root_exe), "--encrypt", str(tmp_path)],
        cwd=str(tmp_path),
        open_files=[str(tmp_path / "victim1.docx"), str(tmp_path / "victim2.xlsx")],
        children=[child_bad, child_prot],
        deny_open_files=False,
    )
    service = ProcessIdentityService(
        psutil_module=_FakePsutil({8100: root, 8101: child_bad, 8102: child_prot}),
        protected_exe_paths={str(prot_exe)},
    )

    tree = service.resolve_verified_process_tree(pid=8100, expected_create_time=1700000800.0)
    assert tree["verified"] is True
    target_pids = [t["pid"] for t in tree["targets"]]
    assert target_pids == [8100, 8101]
    assert [p["pid"] for p in tree["skipped_protected"]] == [8102]

    snapshot = service.capture_volatile_evidence(pid=8100, expected_create_time=1700000800.0)
    assert snapshot is not None
    assert snapshot.process_instance_id == "8100:1700000800.000000"
    assert snapshot.exe_sha256 == root_sha
    assert len(snapshot.open_files) == 2
    assert len(snapshot.children) == 2
    assert snapshot.memory_info["rss_bytes"] == 10_485_760
    assert snapshot.num_threads == 4
    assert snapshot.capture_errors == []

    # PID reuse returns None instead of capturing the wrong process
    assert (
        service.capture_volatile_evidence(pid=8100, expected_create_time=1700000000.0)
        is None
    )

    # AccessDenied on open_files degrades gracefully and records capture_errors
    root._deny_open_files = True
    partial_snap = service.capture_volatile_evidence(pid=8100, expected_create_time=1700000800.0)
    assert partial_snap is not None
    assert partial_snap.open_files == []
    assert any(err.startswith("open_files_unavailable:") for err in partial_snap.capture_errors)