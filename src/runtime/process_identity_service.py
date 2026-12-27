"""Verified process-identity service for safe containment and recovery (Phase 3: P-11, RGX-R1, RGX-R2)."""
from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable

from src.runtime.evasion_detectors import InjectionDetector


def _norm_case_abs(path: str) -> str:
    return os.path.normcase(os.path.abspath(path))


def _canonical_path(path: str) -> str:
    return os.path.normcase(os.path.realpath(path))


def _compute_token_digest(payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


@dataclass(frozen=True)
class ProcessIdentityToken:
    """Restart-safe, tamper-evident process-instance identity token for manifests and release (P-11)."""

    process_instance_id: str
    pid: int
    create_time: float
    name: str
    exe: str | None
    canonical_exe: str | None
    exe_sha256: str | None
    signer: str | None
    ppid: int | None
    parent_instance_id: str | None
    username: str | None
    issued_ts: float
    schema_version: str = "1.0"
    token_digest: str = ""

    @classmethod
    def create(
        cls,
        *,
        pid: int,
        create_time: float,
        name: str,
        exe: str | None = None,
        canonical_exe: str | None = None,
        exe_sha256: str | None = None,
        signer: str | None = None,
        ppid: int | None = None,
        parent_instance_id: str | None = None,
        username: str | None = None,
        issued_ts: float | None = None,
    ) -> "ProcessIdentityToken":
        ts = time.time() if issued_ts is None else float(issued_ts)
        instance_id = f"{int(pid)}:{float(create_time):.6f}"
        norm_sha = exe_sha256.lower() if exe_sha256 else None
        core = {
            "schema_version": "1.0",
            "process_instance_id": instance_id,
            "pid": int(pid),
            "create_time": round(float(create_time), 6),
            "name": str(name or ""),
            "exe": exe,
            "canonical_exe": canonical_exe,
            "exe_sha256": norm_sha,
            "signer": signer,
            "ppid": ppid,
            "parent_instance_id": parent_instance_id,
            "username": username,
            "issued_ts": round(ts, 6),
        }
        return cls(
            process_instance_id=instance_id,
            pid=int(pid),
            create_time=round(float(create_time), 6),
            name=str(name or ""),
            exe=exe,
            canonical_exe=canonical_exe,
            exe_sha256=norm_sha,
            signer=signer,
            ppid=ppid,
            parent_instance_id=parent_instance_id,
            username=username,
            issued_ts=round(ts, 6),
            schema_version="1.0",
            token_digest=_compute_token_digest(core),
        )

    def verify_digest(self) -> bool:
        core = {
            "schema_version": self.schema_version,
            "process_instance_id": self.process_instance_id,
            "pid": self.pid,
            "create_time": round(float(self.create_time), 6),
            "name": self.name,
            "exe": self.exe,
            "canonical_exe": self.canonical_exe,
            "exe_sha256": self.exe_sha256,
            "signer": self.signer,
            "ppid": self.ppid,
            "parent_instance_id": self.parent_instance_id,
            "username": self.username,
            "issued_ts": round(float(self.issued_ts), 6),
        }
        return self.token_digest == _compute_token_digest(core)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ProcessIdentityToken":
        return cls(
            process_instance_id=str(data["process_instance_id"]),
            pid=int(data["pid"]),
            create_time=float(data["create_time"]),
            name=str(data.get("name") or ""),
            exe=data.get("exe"),
            canonical_exe=data.get("canonical_exe"),
            exe_sha256=data.get("exe_sha256"),
            signer=data.get("signer"),
            ppid=data.get("ppid"),
            parent_instance_id=data.get("parent_instance_id"),
            username=data.get("username"),
            issued_ts=float(data.get("issued_ts", 0.0)),
            schema_version=str(data.get("schema_version", "1.0")),
            token_digest=str(data.get("token_digest", "")),
        )


@dataclass(frozen=True)
class IdentityVerificationResult:
    """Outcome of live pre-containment or post-restart process verification."""

    verified: bool
    status: str
    reason: str
    action: str
    attribution_class: str
    is_protected: bool
    is_allowlisted: bool
    allowlist_label: str | None
    injection_suspected: bool
    can_authorize_fail_safe: bool
    can_authorize_approved_containment: bool
    live_identity: dict[str, Any] | None
    token: dict[str, Any] | None
    verified_ts: float

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class VolatileEvidenceSnapshot:
    """Bounded pre-containment volatile evidence capture (RGX-R2)."""

    captured_ts: float
    process_instance_id: str
    pid: int
    create_time: float
    name: str
    exe: str | None
    canonical_exe: str | None
    exe_sha256: str | None
    username: str | None
    status: str | None
    cwd: str | None
    ppid: int | None
    parent_instance_id: str | None
    cmdline: list[str] = field(default_factory=list)
    open_files: list[str] = field(default_factory=list)
    children: list[dict[str, Any]] = field(default_factory=list)
    memory_info: dict[str, int] = field(default_factory=dict)
    num_threads: int | None = None
    capture_errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class ProcessIdentityService:
    """Verifies live process identities before containment and before release (Phase 3).

    Provides Member 3's response and recovery engine with:
    1. PID + create_time + canonical exe + SHA-256 + signer re-verification right
       before action (prevents PID reuse and TOCTOU swaps, P-11 / RGX-R2).
    2. Canonical-path critical OS & self-agent protection (never a naive name-only
       allow-list like python.exe or explorer.exe, P-11).
    3. Identity-verified allow-listing (exe + sha256 + signer), automatically
       revoked when InjectionDetector flags INJECTION_SUSPECTED (RGX-E2).
    4. Strict RGX-R1 / RGX-A1 eligibility gating: fail-safe suspension is only
       allowed for reversible suspension of a verified DIRECT_OS, non-protected,
       non-allowlisted, non-injected target.
    5. Restart-safe ProcessIdentityToken verification for post-restart resume (P-11).
    6. Bounded pre-containment volatile evidence capture (RGX-R2).
    """

    _FAIL_SAFE_ACTIONS = frozenset({"suspend", "suspend_tree"})
    _ALLOWED_ACTIONS = frozenset(
        {"suspend", "suspend_tree", "terminate", "terminate_tree", "resume"}
    )

    _WINDOWS_CRITICAL_SYSTEM_BINARIES = frozenset({
        "smss.exe",
        "csrss.exe",
        "wininit.exe",
        "winlogon.exe",
        "services.exe",
        "lsass.exe",
        "lsaiso.exe",
        "ntoskrnl.exe",
        "svchost.exe",
    })

    _POSIX_CRITICAL_PATHS = frozenset({
        "/sbin/init",
        "/usr/sbin/init",
        "/lib/systemd/systemd",
        "/usr/lib/systemd/systemd",
    })

    def __init__(
        self,
        psutil_module: Any | None = None,
        *,
        injection_detector: InjectionDetector | None = None,
        signer_resolver: Callable[[str], str | None] | None = None,
        protected_pids: set[int] | None = None,
        protected_exe_paths: set[str] | None = None,
        create_time_tolerance_s: float = 0.05,
        reject_symlink_exe: bool = True,
        hash_chunk_bytes: int = 65536,
        max_hash_file_bytes: int = 128 * 1024 * 1024,
    ) -> None:
        if psutil_module is None:
            import psutil as _psutil

            psutil_module = _psutil
        self._psutil = psutil_module
        self._injection_detector = injection_detector
        self._signer_resolver = signer_resolver
        self.create_time_tolerance_s = max(0.001, float(create_time_tolerance_s))
        self.reject_symlink_exe = bool(reject_symlink_exe)
        self._hash_chunk_bytes = max(4096, int(hash_chunk_bytes))
        self._max_hash_file_bytes = max(1024 * 1024, int(max_hash_file_bytes))

        self._lock = threading.Lock()
        self._protected_pids: set[int] = {0, 4, os.getpid()}
        if protected_pids:
            self._protected_pids.update(int(p) for p in protected_pids)
        if os.name != "nt":
            self._protected_pids.add(1)

        self._protected_exe_paths: set[str] = self._build_default_protected_paths()
        if protected_exe_paths:
            for p in protected_exe_paths:
                if p:
                    self._protected_exe_paths.add(_canonical_path(p))

        self._allowlist: dict[tuple[str, str, str], str] = {}
        self._hash_cache: dict[tuple[str, int, int], str] = {}
        self._verifications_total: int = 0
        self._verifications_denied: int = 0
        self._volatile_captures_total: int = 0

    def _build_default_protected_paths(self) -> set[str]:
        paths: set[str] = set()
        if os.name == "nt":
            system_root = os.environ.get("SystemRoot") or r"C:\Windows"
            sys32 = Path(system_root) / "System32"
            for name in self._WINDOWS_CRITICAL_SYSTEM_BINARIES:
                paths.add(_norm_case_abs(str(sys32 / name)))
        else:
            for p in self._POSIX_CRITICAL_PATHS:
                paths.add(_norm_case_abs(p))
        return paths

    def add_protected_pid(self, pid: int) -> None:
        with self._lock:
            self._protected_pids.add(int(pid))

    def add_protected_executable(self, exe_path: str) -> None:
        if not exe_path:
            raise ValueError("exe_path is required")
        with self._lock:
            self._protected_exe_paths.add(_canonical_path(exe_path))

    def add_allowlisted_tool(
        self,
        *,
        label: str,
        exe: str,
        sha256: str,
        signer: str,
    ) -> None:
        """Register a containment allow-list entry by verified exe + sha256 + signer (P-11)."""
        if not (label and exe and sha256 and signer):
            raise ValueError(
                "Allow-list entry requires label, exe, sha256, and signer (name-only allow-lists are prohibited)"
            )
        key = (_canonical_path(exe), sha256.strip().lower(), signer.strip())
        with self._lock:
            self._allowlist[key] = label.strip()

    def _is_symlink_or_reparse(self, path: str) -> bool:
        try:
            p = Path(path)
            if p.is_symlink():
                return True
            if os.name == "nt":
                st = os.lstat(path)
                file_attrs = getattr(st, "st_file_attributes", 0)
                if file_attrs & 0x0400:  # FILE_ATTRIBUTE_REPARSE_POINT
                    return True
        except OSError:
            return False
        return False

    def _hash_file_sha256(self, canonical_exe: str) -> str | None:
        try:
            st = os.stat(canonical_exe)
            if st.st_size > self._max_hash_file_bytes:
                return None
            cache_key = (canonical_exe, int(st.st_mtime_ns), int(st.st_size))
        except OSError:
            return None

        with self._lock:
            cached = self._hash_cache.get(cache_key)
            if cached is not None:
                return cached

        digest = hashlib.sha256()
        try:
            with open(canonical_exe, "rb") as fh:
                while True:
                    chunk = fh.read(self._hash_chunk_bytes)
                    if not chunk:
                        break
                    digest.update(chunk)
        except OSError:
            return None

        hex_digest = digest.hexdigest()
        with self._lock:
            if len(self._hash_cache) >= 512:
                self._hash_cache.pop(next(iter(self._hash_cache)))
            self._hash_cache[cache_key] = hex_digest
        return hex_digest

    def _resolve_signer(self, canonical_exe: str | None) -> str | None:
        if not canonical_exe or self._signer_resolver is None:
            return None
        try:
            signer = self._signer_resolver(canonical_exe)
            return str(signer).strip() if signer else None
        except Exception:
            return None

    def _resolve_parent_instance_id(self, proc: Any, ppid: int | None) -> str | None:
        if ppid is None or ppid < 0:
            return None
        try:
            parent = proc.parent() if hasattr(proc, "parent") else self._psutil.Process(ppid)
            if parent is None:
                return None
            p_ct = float(parent.create_time())
            return f"{int(parent.pid)}:{p_ct:.6f}"
        except Exception:
            return None

    def resolve_live_identity(self, pid: int) -> dict[str, Any] | None:
        """Inspect a currently running PID and return its verified live metadata."""
        try:
            proc = self._psutil.Process(int(pid))
            create_time = float(proc.create_time())
            name = str(proc.name() or "")
        except (self._psutil.NoSuchProcess, ProcessLookupError, ValueError):
            return None
        except (self._psutil.AccessDenied, PermissionError):
            return {"pid": int(pid), "access_denied": True}
        except Exception:
            return None

        exe: str | None = None
        canonical_exe: str | None = None
        is_symlink_exe = False
        exe_sha256: str | None = None
        signer: str | None = None
        ppid: int | None = None
        parent_instance_id: str | None = None
        username: str | None = None
        status_str: str | None = None

        try:
            raw_exe = proc.exe()
            if raw_exe:
                exe = str(raw_exe)
                is_symlink_exe = self._is_symlink_or_reparse(exe)
                canonical_exe = _canonical_path(exe)
                if os.path.isfile(canonical_exe):
                    exe_sha256 = self._hash_file_sha256(canonical_exe)
                    signer = self._resolve_signer(canonical_exe)
        except Exception:
            pass

        try:
            raw_ppid = proc.ppid()
            if raw_ppid is not None:
                ppid = int(raw_ppid)
                parent_instance_id = self._resolve_parent_instance_id(proc, ppid)
        except Exception:
            pass

        try:
            raw_user = proc.username()
            username = str(raw_user) if raw_user else None
        except Exception:
            pass

        try:
            raw_status = proc.status()
            status_str = str(raw_status) if raw_status else None
        except Exception:
            pass

        return {
            "pid": int(pid),
            "create_time": round(create_time, 6),
            "process_instance_id": f"{int(pid)}:{create_time:.6f}",
            "name": name,
            "exe": exe,
            "canonical_exe": canonical_exe,
            "is_symlink_exe": is_symlink_exe,
            "exe_sha256": exe_sha256,
            "signer": signer,
            "ppid": ppid,
            "parent_instance_id": parent_instance_id,
            "username": username,
            "status": status_str,
            "access_denied": False,
        }

    def is_protected_process(
        self,
        pid: int,
        canonical_exe: str | None = None,
    ) -> tuple[bool, str | None]:
        """Check whether a process is protected by PID or canonical critical OS path."""
        with self._lock:
            if int(pid) in self._protected_pids:
                return True, f"protected_pid:{int(pid)}"
            if canonical_exe:
                norm_canon = _norm_case_abs(canonical_exe)
                if norm_canon in self._protected_exe_paths:
                    return True, f"protected_system_executable:{norm_canon}"
        return False, None

    def _check_allowlist(
        self,
        canonical_exe: str | None,
        exe_sha256: str | None,
        signer: str | None,
        *,
        injection_suspected: bool,
    ) -> tuple[bool, str | None]:
        if injection_suspected:
            return False, None
        if not (canonical_exe and exe_sha256 and signer):
            return False, None
        key = (_norm_case_abs(canonical_exe), exe_sha256.lower(), signer.strip())
        with self._lock:
            label = self._allowlist.get(key)
        return (label is not None), label

    def issue_token(self, pid: int) -> ProcessIdentityToken | None:
        """Issue a restart-safe ProcessIdentityToken for a currently live process."""
        live = self.resolve_live_identity(pid)
        if live is None or live.get("access_denied"):
            return None
        return ProcessIdentityToken.create(
            pid=live["pid"],
            create_time=live["create_time"],
            name=live["name"],
            exe=live["exe"],
            canonical_exe=live["canonical_exe"],
            exe_sha256=live["exe_sha256"],
            signer=live["signer"],
            ppid=live["ppid"],
            parent_instance_id=live["parent_instance_id"],
            username=live["username"],
        )

    def _record_result(self, result: IdentityVerificationResult) -> IdentityVerificationResult:
        with self._lock:
            self._verifications_total += 1
            if not result.verified:
                self._verifications_denied += 1
        return result

    def verify_process_for_containment(
        self,
        *,
        pid: int,
        expected_create_time: float,
        expected_exe: str | None = None,
        expected_sha256: str | None = None,
        expected_signer: str | None = None,
        attribution_class: str = "UNKNOWN",
        action: str = "suspend",
        now: float | None = None,
    ) -> IdentityVerificationResult:
        """Re-verify live process identity immediately before containment (P-11, RGX-R1, RGX-R2)."""
        ts = time.time() if now is None else float(now)
        act = str(action or "suspend").strip().lower()
        attr = str(attribution_class or "UNKNOWN").strip().upper()
        if act not in self._ALLOWED_ACTIONS:
            return self._record_result(
                IdentityVerificationResult(
                    verified=False,
                    status="INVALID_ACTION",
                    reason=f"unsupported containment action: {act}",
                    action=act,
                    attribution_class=attr,
                    is_protected=False,
                    is_allowlisted=False,
                    allowlist_label=None,
                    injection_suspected=False,
                    can_authorize_fail_safe=False,
                    can_authorize_approved_containment=False,
                    live_identity=None,
                    token=None,
                    verified_ts=ts,
                )
            )

        live = self.resolve_live_identity(pid)
        if live is None:
            return self._record_result(
                IdentityVerificationResult(
                    verified=False,
                    status="PID_NOT_FOUND",
                    reason=f"process pid={int(pid)} no longer exists",
                    action=act,
                    attribution_class=attr,
                    is_protected=False,
                    is_allowlisted=False,
                    allowlist_label=None,
                    injection_suspected=False,
                    can_authorize_fail_safe=False,
                    can_authorize_approved_containment=False,
                    live_identity=None,
                    token=None,
                    verified_ts=ts,
                )
            )

        if live.get("access_denied"):
            return self._record_result(
                IdentityVerificationResult(
                    verified=False,
                    status="ACCESS_DENIED",
                    reason=f"cannot verify identity of pid={int(pid)} due to OS permissions",
                    action=act,
                    attribution_class=attr,
                    is_protected=False,
                    is_allowlisted=False,
                    allowlist_label=None,
                    injection_suspected=False,
                    can_authorize_fail_safe=False,
                    can_authorize_approved_containment=False,
                    live_identity=live,
                    token=None,
                    verified_ts=ts,
                )
            )

        # 1. PID-reuse guard: creation time must match within tolerance.
        if abs(float(live["create_time"]) - float(expected_create_time)) > self.create_time_tolerance_s:
            return self._record_result(
                IdentityVerificationResult(
                    verified=False,
                    status="PID_REUSED",
                    reason=(
                        f"PID {int(pid)} create_time mismatch "
                        f"(expected {float(expected_create_time):.6f}, live {float(live['create_time']):.6f})"
                    ),
                    action=act,
                    attribution_class=attr,
                    is_protected=False,
                    is_allowlisted=False,
                    allowlist_label=None,
                    injection_suspected=False,
                    can_authorize_fail_safe=False,
                    can_authorize_approved_containment=False,
                    live_identity=live,
                    token=None,
                    verified_ts=ts,
                )
            )

        # 2. Reject symlink / reparse-point executable paths (RGX-R2).
        if self.reject_symlink_exe and live.get("is_symlink_exe"):
            return self._record_result(
                IdentityVerificationResult(
                    verified=False,
                    status="SYMLINK_EXE_REJECTED",
                    reason=f"executable path for pid={int(pid)} is a symlink or reparse point",
                    action=act,
                    attribution_class=attr,
                    is_protected=False,
                    is_allowlisted=False,
                    allowlist_label=None,
                    injection_suspected=False,
                    can_authorize_fail_safe=False,
                    can_authorize_approved_containment=False,
                    live_identity=live,
                    token=None,
                    verified_ts=ts,
                )
            )

        # 3. Canonical executable path match (when expected).
        if expected_exe:
            exp_canon = _canonical_path(expected_exe)
            live_canon = live.get("canonical_exe")
            if not live_canon or _norm_case_abs(live_canon) != _norm_case_abs(exp_canon):
                return self._record_result(
                    IdentityVerificationResult(
                        verified=False,
                        status="EXE_MISMATCH",
                        reason=f"executable mismatch (expected {exp_canon}, live {live_canon})",
                        action=act,
                        attribution_class=attr,
                        is_protected=False,
                        is_allowlisted=False,
                        allowlist_label=None,
                        injection_suspected=False,
                        can_authorize_fail_safe=False,
                        can_authorize_approved_containment=False,
                        live_identity=live,
                        token=None,
                        verified_ts=ts,
                    )
                )

        # 4. SHA-256 hash match (when expected).
        if expected_sha256:
            live_sha = (live.get("exe_sha256") or "").lower()
            if not live_sha or live_sha != expected_sha256.strip().lower():
                return self._record_result(
                    IdentityVerificationResult(
                        verified=False,
                        status="HASH_MISMATCH",
                        reason="live executable SHA-256 does not match expected identity",
                        action=act,
                        attribution_class=attr,
                        is_protected=False,
                        is_allowlisted=False,
                        allowlist_label=None,
                        injection_suspected=False,
                        can_authorize_fail_safe=False,
                        can_authorize_approved_containment=False,
                        live_identity=live,
                        token=None,
                        verified_ts=ts,
                    )
                )

        # 5. Signer match (when expected).
        if expected_signer:
            live_signer = (live.get("signer") or "").strip()
            if not live_signer or live_signer != expected_signer.strip():
                return self._record_result(
                    IdentityVerificationResult(
                        verified=False,
                        status="SIGNER_MISMATCH",
                        reason=f"signer mismatch (expected {expected_signer}, live {live_signer or 'unsigned'})",
                        action=act,
                        attribution_class=attr,
                        is_protected=False,
                        is_allowlisted=False,
                        allowlist_label=None,
                        injection_suspected=False,
                        can_authorize_fail_safe=False,
                        can_authorize_approved_containment=False,
                        live_identity=live,
                        token=None,
                        verified_ts=ts,
                    )
                )

        proc_instance_id = live["process_instance_id"]
        injection_suspected = (
            attr == "INJECTION_SUSPECTED"
            or (
                self._injection_detector is not None
                and self._injection_detector.is_injection_suspected(proc_instance_id)
            )
        )
        effective_attr = "INJECTION_SUSPECTED" if injection_suspected else attr

        token = ProcessIdentityToken.create(
            pid=live["pid"],
            create_time=live["create_time"],
            name=live["name"],
            exe=live["exe"],
            canonical_exe=live["canonical_exe"],
            exe_sha256=live["exe_sha256"],
            signer=live["signer"],
            ppid=live["ppid"],
            parent_instance_id=live["parent_instance_id"],
            username=live["username"],
            issued_ts=ts,
        )

        # 6. Critical OS & agent self-protection check (always refuses containment).
        protected, protected_reason = self.is_protected_process(
            live["pid"], live.get("canonical_exe")
        )
        if protected:
            return self._record_result(
                IdentityVerificationResult(
                    verified=False,
                    status="PROTECTED_PROCESS",
                    reason=f"containment refused: {protected_reason}",
                    action=act,
                    attribution_class=effective_attr,
                    is_protected=True,
                    is_allowlisted=False,
                    allowlist_label=None,
                    injection_suspected=injection_suspected,
                    can_authorize_fail_safe=False,
                    can_authorize_approved_containment=False,
                    live_identity=live,
                    token=token.to_dict(),
                    verified_ts=ts,
                )
            )

        # 7. Identity-verified allow-list check (bypassed if injection is suspected, RGX-E2).
        allowlisted, allow_label = self._check_allowlist(
            live.get("canonical_exe"),
            live.get("exe_sha256"),
            live.get("signer"),
            injection_suspected=injection_suspected,
        )
        if allowlisted:
            return self._record_result(
                IdentityVerificationResult(
                    verified=False,
                    status="ALLOWLISTED_TOOL",
                    reason=f"containment blocked by verified allow-list ({allow_label})",
                    action=act,
                    attribution_class=effective_attr,
                    is_protected=False,
                    is_allowlisted=True,
                    allowlist_label=allow_label,
                    injection_suspected=False,
                    can_authorize_fail_safe=False,
                    can_authorize_approved_containment=False,
                    live_identity=live,
                    token=token.to_dict(),
                    verified_ts=ts,
                )
            )

        # 8. Containment eligibility under RGX-A1 and RGX-R1.
        can_fail_safe = (
            act in self._FAIL_SAFE_ACTIONS
            and effective_attr == "DIRECT_OS"
            and not injection_suspected
        )
        can_approved = effective_attr in {"DIRECT_OS", "INJECTION_SUSPECTED"}

        return self._record_result(
            IdentityVerificationResult(
                verified=True,
                status="VERIFIED",
                reason="live process identity verified against PID, creation time, and executable metadata",
                action=act,
                attribution_class=effective_attr,
                is_protected=False,
                is_allowlisted=False,
                allowlist_label=None,
                injection_suspected=injection_suspected,
                can_authorize_fail_safe=can_fail_safe,
                can_authorize_approved_containment=can_approved,
                live_identity=live,
                token=token.to_dict(),
                verified_ts=ts,
            )
        )

    def verify_token_for_release(
        self,
        token: ProcessIdentityToken | dict[str, Any],
        *,
        now: float | None = None,
    ) -> IdentityVerificationResult:
        """Verify a persisted ProcessIdentityToken before resuming a suspended process after restart (P-11)."""
        ts = time.time() if now is None else float(now)
        try:
            tok = (
                token
                if isinstance(token, ProcessIdentityToken)
                else ProcessIdentityToken.from_dict(token)
            )
        except (KeyError, TypeError, ValueError) as exc:
            return self._record_result(
                IdentityVerificationResult(
                    verified=False,
                    status="INVALID_TOKEN",
                    reason=f"malformed process identity token: {exc}",
                    action="resume",
                    attribution_class="DIRECT_OS",
                    is_protected=False,
                    is_allowlisted=False,
                    allowlist_label=None,
                    injection_suspected=False,
                    can_authorize_fail_safe=False,
                    can_authorize_approved_containment=False,
                    live_identity=None,
                    token=None,
                    verified_ts=ts,
                )
            )

        if not tok.verify_digest():
            return self._record_result(
                IdentityVerificationResult(
                    verified=False,
                    status="TOKEN_TAMPERED",
                    reason="process identity token digest verification failed",
                    action="resume",
                    attribution_class="DIRECT_OS",
                    is_protected=False,
                    is_allowlisted=False,
                    allowlist_label=None,
                    injection_suspected=False,
                    can_authorize_fail_safe=False,
                    can_authorize_approved_containment=False,
                    live_identity=None,
                    token=tok.to_dict(),
                    verified_ts=ts,
                )
            )

        return self.verify_process_for_containment(
            pid=tok.pid,
            expected_create_time=tok.create_time,
            expected_exe=tok.canonical_exe or tok.exe,
            expected_sha256=tok.exe_sha256,
            expected_signer=tok.signer,
            attribution_class="DIRECT_OS",
            action="resume",
            now=ts,
        )

    def resolve_verified_process_tree(
        self,
        *,
        pid: int,
        expected_create_time: float,
        max_descendants: int = 32,
    ) -> dict[str, Any]:
        """Resolve a verified root process and its non-protected descendants for tree suspension."""
        live_root = self.resolve_live_identity(pid)
        if live_root is None or live_root.get("access_denied"):
            return {"verified": False, "reason": "root process unavailable", "targets": [], "skipped_protected": []}

        if abs(float(live_root["create_time"]) - float(expected_create_time)) > self.create_time_tolerance_s:
            return {"verified": False, "reason": "root PID reused", "targets": [], "skipped_protected": []}

        targets: list[dict[str, Any]] = []
        skipped_protected: list[dict[str, Any]] = []

        root_protected, root_prot_reason = self.is_protected_process(
            live_root["pid"], live_root.get("canonical_exe")
        )
        if root_protected:
            return {
                "verified": False,
                "reason": f"root is protected ({root_prot_reason})",
                "targets": [],
                "skipped_protected": [live_root],
            }

        root_token = ProcessIdentityToken.create(
            pid=live_root["pid"],
            create_time=live_root["create_time"],
            name=live_root["name"],
            exe=live_root["exe"],
            canonical_exe=live_root["canonical_exe"],
            exe_sha256=live_root["exe_sha256"],
            signer=live_root["signer"],
            ppid=live_root["ppid"],
            parent_instance_id=live_root["parent_instance_id"],
            username=live_root["username"],
        )
        targets.append(root_token.to_dict())

        try:
            root_proc = self._psutil.Process(int(pid))
            children = root_proc.children(recursive=True)[: max(0, int(max_descendants))]
        except Exception:
            children = []

        for child in children:
            child_live = self.resolve_live_identity(int(child.pid))
            if child_live is None or child_live.get("access_denied"):
                continue
            prot, _ = self.is_protected_process(
                child_live["pid"], child_live.get("canonical_exe")
            )
            if prot:
                skipped_protected.append(child_live)
                continue
            child_tok = ProcessIdentityToken.create(
                pid=child_live["pid"],
                create_time=child_live["create_time"],
                name=child_live["name"],
                exe=child_live["exe"],
                canonical_exe=child_live["canonical_exe"],
                exe_sha256=child_live["exe_sha256"],
                signer=child_live["signer"],
                ppid=child_live["ppid"],
                parent_instance_id=child_live["parent_instance_id"],
                username=child_live["username"],
            )
            targets.append(child_tok.to_dict())

        return {
            "verified": True,
            "reason": "verified root and descendants",
            "targets": targets,
            "skipped_protected": skipped_protected,
        }

    def capture_volatile_evidence(
        self,
        *,
        pid: int,
        expected_create_time: float,
        max_open_files: int = 64,
        max_children: int = 32,
        max_cmdline_args: int = 32,
        now: float | None = None,
    ) -> VolatileEvidenceSnapshot | None:
        """Capture bounded volatile metadata before suspension or termination (RGX-R2)."""
        ts = time.time() if now is None else float(now)
        live = self.resolve_live_identity(pid)
        if live is None or live.get("access_denied"):
            return None
        if abs(float(live["create_time"]) - float(expected_create_time)) > self.create_time_tolerance_s:
            return None

        errors: list[str] = []
        cmdline: list[str] = []
        open_files: list[str] = []
        children_info: list[dict[str, Any]] = []
        memory_info: dict[str, int] = {}
        cwd: str | None = None
        num_threads: int | None = None

        try:
            proc = self._psutil.Process(int(pid))
        except Exception:
            return None

        try:
            raw_cmd = proc.cmdline() or []
            cmdline = [str(arg)[:256] for arg in raw_cmd[: max(1, int(max_cmdline_args))]]
        except Exception as exc:
            errors.append(f"cmdline_unavailable:{type(exc).__name__}")

        try:
            raw_cwd = proc.cwd()
            cwd = str(raw_cwd) if raw_cwd else None
        except Exception as exc:
            errors.append(f"cwd_unavailable:{type(exc).__name__}")

        try:
            for item in (proc.open_files() or [])[: max(1, int(max_open_files))]:
                if getattr(item, "path", None):
                    open_files.append(str(item.path))
        except Exception as exc:
            errors.append(f"open_files_unavailable:{type(exc).__name__}")

        try:
            for child in (proc.children(recursive=True) or [])[: max(1, int(max_children))]:
                try:
                    c_ct = float(child.create_time())
                    children_info.append(
                        {
                            "pid": int(child.pid),
                            "create_time": round(c_ct, 6),
                            "process_instance_id": f"{int(child.pid)}:{c_ct:.6f}",
                            "name": str(child.name() or ""),
                        }
                    )
                except Exception:
                    continue
        except Exception as exc:
            errors.append(f"children_unavailable:{type(exc).__name__}")

        try:
            mem = proc.memory_info()
            memory_info = {
                "rss_bytes": int(getattr(mem, "rss", 0)),
                "vms_bytes": int(getattr(mem, "vms", 0)),
            }
        except Exception as exc:
            errors.append(f"memory_info_unavailable:{type(exc).__name__}")

        try:
            num_threads = int(proc.num_threads())
        except Exception as exc:
            errors.append(f"num_threads_unavailable:{type(exc).__name__}")

        with self._lock:
            self._volatile_captures_total += 1

        return VolatileEvidenceSnapshot(
            captured_ts=ts,
            process_instance_id=live["process_instance_id"],
            pid=live["pid"],
            create_time=live["create_time"],
            name=live["name"],
            exe=live["exe"],
            canonical_exe=live["canonical_exe"],
            exe_sha256=live["exe_sha256"],
            username=live["username"],
            status=live["status"],
            cwd=cwd,
            ppid=live["ppid"],
            parent_instance_id=live["parent_instance_id"],
            cmdline=cmdline,
            open_files=open_files,
            children=children_info,
            memory_info=memory_info,
            num_threads=num_threads,
            capture_errors=errors,
        )

    def status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "protected_pids_count": len(self._protected_pids),
                "protected_exe_paths_count": len(self._protected_exe_paths),
                "verified_allowlist_entries": len(self._allowlist),
                "verifications_total": self._verifications_total,
                "verifications_denied": self._verifications_denied,
                "volatile_captures_total": self._volatile_captures_total,
            }