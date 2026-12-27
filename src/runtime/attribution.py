"""OS telemetry adapter and process attribution engine (P-04, RGX-A1, P-03)."""
from __future__ import annotations

import ctypes
import os
import sys
import threading
import time
from collections import Counter, deque
from dataclasses import asdict, dataclass, field
from typing import Any

from src.common.event_schema import ALLOWED_ATTRIBUTION_CLASSES


def make_process_instance_id(pid: int, create_time: float) -> str:
    """Build a stable process-instance key combining PID and creation time."""
    return f"{int(pid)}:{float(create_time):.6f}"


def is_remote_share_path(path: str, remote_roots: tuple[str, ...] = ()) -> bool:
    """Return True if path targets a UNC share or configured network mount."""
    raw = str(path or "").strip()
    if raw.startswith("\\\\") or raw.startswith("//"):
        return True
    norm = os.path.normcase(os.path.abspath(raw)) if raw else ""
    for root in remote_roots:
        norm_root = os.path.normcase(os.path.abspath(root))
        if norm == norm_root or norm.startswith(norm_root + os.sep):
            return True
    return False


@dataclass(frozen=True)
class ProcessIdentity:
    """Stable process-instance identity resilient to PID reuse."""

    pid: int
    create_time: float
    name: str = ""
    exe: str | None = None
    ppid: int | None = None
    parent_instance_id: str | None = None
    username: str | None = None
    signer: str | None = None
    sha256: str | None = None
    process_instance_id: str = field(default="")

    def __post_init__(self) -> None:
        if not self.process_instance_id:
            object.__setattr__(
                self,
                "process_instance_id",
                make_process_instance_id(self.pid, self.create_time),
            )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class AttributionResult:
    """Result of attributing a file operation to a process instance."""

    attribution_class: str
    confidence: float
    source: str
    process: ProcessIdentity | None
    reason: str
    can_authorize_containment: bool
    display_label: str

    def __post_init__(self) -> None:
        if self.attribution_class not in ALLOWED_ATTRIBUTION_CLASSES:
            raise ValueError(f"Invalid attribution_class: {self.attribution_class!r}")
        if not (0.0 <= self.confidence <= 1.0):
            raise ValueError("confidence must be between 0.0 and 1.0")

    def to_dict(self) -> dict[str, Any]:
        return {
            "attribution_class": self.attribution_class,
            "confidence": self.confidence,
            "source": self.source,
            "process": self.process.to_dict() if self.process else None,
            "reason": self.reason,
            "can_authorize_containment": self.can_authorize_containment,
            "display_label": self.display_label,
        }


class OSTelemetryAdapter:
    """Base adapter for direct OS file-to-process telemetry (e.g., Windows ETW)."""

    adapter_name = "os_telemetry_base"

    def __init__(self, max_records: int = 2048, match_window_s: float = 2.0) -> None:
        self.match_window_s = float(match_window_s)
        self._lock = threading.Lock()
        self._records: deque[dict[str, Any]] = deque(maxlen=max(1, int(max_records)))
        self._elevated = self._check_elevated()
        self._active = False
        self._last_error: str | None = None

    @staticmethod
    def _check_elevated() -> bool:
        if sys.platform == "win32":
            try:
                return bool(ctypes.windll.shell32.IsUserAnAdmin())
            except Exception:
                return False
        return hasattr(os, "geteuid") and os.geteuid() == 0

    def ingest_os_event(
        self,
        path: str,
        process: ProcessIdentity,
        event_time: float | None = None,
        source_confidence: float = 0.95,
    ) -> None:
        """Record a direct OS file-operation event (from ETW or test harness)."""
        norm_path = os.path.normcase(os.path.abspath(path))
        record = {
            "path": norm_path,
            "process": process,
            "event_time": time.time() if event_time is None else float(event_time),
            "confidence": max(0.0, min(1.0, float(source_confidence))),
        }
        with self._lock:
            self._records.append(record)
            self._active = True

    def lookup(
        self, path: str, event_time: float
    ) -> tuple[ProcessIdentity, float, str] | None:
        """Find the most recent direct OS file event matching path within match_window_s."""
        norm_path = os.path.normcase(os.path.abspath(path))
        with self._lock:
            for record in reversed(self._records):
                if record["path"] != norm_path:
                    continue
                if abs(event_time - record["event_time"]) <= self.match_window_s:
                    return (
                        record["process"],
                        record["confidence"],
                        self.adapter_name,
                    )
        return None

    def health(self) -> dict[str, Any]:
        with self._lock:
            buffered = len(self._records)
            active = self._active
            last_error = self._last_error
        return {
            "adapter": self.adapter_name,
            "active": active,
            "elevated_privileges": self._elevated,
            "privilege_gap": not self._elevated and not active,
            "buffered_records": buffered,
            "last_error": last_error,
        }


class WindowsETWTelemetryAdapter(OSTelemetryAdapter):
    """Windows ETW File-IO telemetry hook with explicit privilege-gap reporting."""

    adapter_name = "windows_etw_file_io"

    def __init__(self, max_records: int = 2048, match_window_s: float = 2.0) -> None:
        super().__init__(max_records=max_records, match_window_s=match_window_s)
        if sys.platform == "win32" and not self._elevated:
            self._last_error = (
                "ETW kernel file-IO session requires elevated privileges; "
                "falling back to bounded open-handle / temporal attribution"
            )


class ProcessAttributor:
    """Attributes file events to verified process instances with bounded sampling."""

    _REMOTE_SERVER_NAMES = {"system", "ntoskrnl.exe", "smbd", "nfsd"}

    def __init__(
        self,
        psutil_module: Any,
        os_adapter: OSTelemetryAdapter | None = None,
        max_processes_per_sample: int = 64,
        remote_roots: tuple[str, ...] = (),
        inspect_open_files: bool = True,
    ) -> None:
        self.psutil = psutil_module
        self.os_adapter = os_adapter or WindowsETWTelemetryAdapter()
        self.max_processes_per_sample = max(1, int(max_processes_per_sample))
        self.remote_roots = tuple(remote_roots)
        self.inspect_open_files = bool(inspect_open_files)

        self._lock = threading.Lock()
        self._last_write_bytes: dict[str, int] = {}
        self._pid_to_create_time: dict[int, float] = {}
        self._pid_reuse_events: int = 0
        self._permission_gaps: int = 0
        self._scan_cursor: int = 0
        self._recent_writers: list[dict[str, Any]] = []
        self._suspected_injected: set[str] = set()
        self._class_counts: Counter[str] = Counter()

    def mark_injection_suspected(self, process_instance_id: str) -> None:
        """Flag a process instance as showing injection/anomalous module signals."""
        with self._lock:
            self._suspected_injected.add(process_instance_id)

    def clear_injection_suspected(self, process_instance_id: str) -> None:
        with self._lock:
            self._suspected_injected.discard(process_instance_id)

    def _build_identity(self, proc: Any) -> ProcessIdentity | None:
        try:
            info = getattr(proc, "info", None) or {}
            pid = int(info["pid"]) if "pid" in info else int(proc.pid)
            raw_ct = info.get("create_time")
            create_time = float(raw_ct) if raw_ct is not None else float(proc.create_time())
            name = str(info.get("name") or "")
            exe = info.get("exe")
            ppid = info.get("ppid")
            username = info.get("username")
        except (OSError, AttributeError, ValueError, TypeError, self.psutil.Error):
            self._permission_gaps += 1
            return None

        parent_instance_id: str | None = None
        if ppid is not None and int(ppid) > 0:
            parent_ct = self._pid_to_create_time.get(int(ppid))
            if parent_ct is not None:
                parent_instance_id = make_process_instance_id(int(ppid), parent_ct)

        prev_ct = self._pid_to_create_time.get(pid)
        if prev_ct is not None and abs(prev_ct - create_time) > 1e-3:
            self._pid_reuse_events += 1
        self._pid_to_create_time[pid] = create_time

        return ProcessIdentity(
            pid=pid,
            create_time=create_time,
            name=name,
            exe=str(exe) if exe else None,
            ppid=int(ppid) if ppid is not None else None,
            parent_instance_id=parent_instance_id,
            username=str(username) if username else None,
        )

    def sample_process_writers(
        self, elapsed: float = 1.0, top_n: int = 5
    ) -> list[dict[str, Any]]:
        """Sample a bounded slice of processes keyed by (pid, create_time) (P-03, P-04)."""
        dt = max(float(elapsed), 1e-3)
        attrs = ["pid", "name", "create_time", "exe", "ppid", "username"]
        try:
            all_procs = list(self.psutil.process_iter(attrs))
        except (OSError, AttributeError, self.psutil.Error):
            with self._lock:
                self._permission_gaps += 1
            return []

        total_procs = len(all_procs)
        if total_procs == 0:
            return []

        with self._lock:
            start = self._scan_cursor % total_procs
            count = min(total_procs, self.max_processes_per_sample)
            sampled = [all_procs[(start + i) % total_procs] for i in range(count)]
            self._scan_cursor = (start + count) % total_procs

        rates: list[dict[str, Any]] = []
        seen_instances: set[str] = set()

        for proc in sampled:
            identity = self._build_identity(proc)
            if identity is None:
                continue
            try:
                counters = proc.io_counters()
                write_total = int(getattr(counters, "write_bytes", 0))
            except (OSError, AttributeError, self.psutil.Error):
                with self._lock:
                    self._permission_gaps += 1
                continue

            key = identity.process_instance_id
            seen_instances.add(key)
            with self._lock:
                previous = self._last_write_bytes.get(key, write_total)
                self._last_write_bytes[key] = write_total

            delta = max(0, write_total - previous)
            rates.append(
                {
                    "pid": identity.pid,
                    "create_time": identity.create_time,
                    "process_instance_id": identity.process_instance_id,
                    "name": identity.name,
                    "exe": identity.exe,
                    "ppid": identity.ppid,
                    "parent_instance_id": identity.parent_instance_id,
                    "username": identity.username,
                    "write_bytes": delta,
                    "write_rate_bytes_per_s": delta / dt,
                    "_identity": identity,
                }
            )

        # Keep the write-bytes cache bounded if many short-lived processes exit.
        with self._lock:
            if len(self._last_write_bytes) > max(256, self.max_processes_per_sample * 8):
                stale_keys = [
                    k for k in self._last_write_bytes if k not in seen_instances
                ]
                for k in stale_keys[: len(stale_keys) // 2]:
                    self._last_write_bytes.pop(k, None)

        ranked = sorted(rates, key=lambda item: item["write_bytes"], reverse=True)[:top_n]
        with self._lock:
            self._recent_writers = ranked
        return [
            {k: v for k, v in item.items() if k != "_identity"} for item in ranked
        ]

    def _find_open_file_holder(self, target_path: str) -> ProcessIdentity | None:
        if not self.inspect_open_files:
            return None
        norm_target = os.path.normcase(os.path.abspath(target_path))
        with self._lock:
            candidates = list(self._recent_writers)

        for item in candidates:
            identity: ProcessIdentity | None = item.get("_identity")
            if identity is None:
                continue
            try:
                proc = self.psutil.Process(identity.pid)
                if abs(float(proc.create_time()) - identity.create_time) > 1e-3:
                    with self._lock:
                        self._pid_reuse_events += 1
                    continue
                for opened in proc.open_files():
                    opened_path = getattr(opened, "path", "")
                    if opened_path and os.path.normcase(os.path.abspath(opened_path)) == norm_target:
                        return identity
            except (OSError, AttributeError, self.psutil.Error):
                with self._lock:
                    self._permission_gaps += 1
                continue
        return None

    def _classify_process(
        self,
        process: ProcessIdentity,
        path: str,
        base_class: str,
        confidence: float,
        source: str,
        reason: str,
    ) -> AttributionResult:
        with self._lock:
            injected = process.process_instance_id in self._suspected_injected

        if is_remote_share_path(path, self.remote_roots) or (
            process.pid == 4 and process.name.lower() in self._REMOTE_SERVER_NAMES
        ):
            return AttributionResult(
                attribution_class="REMOTE_SHARE",
                confidence=min(confidence, 0.85),
                source=source,
                process=process,
                reason="file operation targets a remote share or file-server session",
                can_authorize_containment=False,
                display_label=f"REMOTE_SHARE ({process.name or 'smb'})",
            )

        if injected:
            return AttributionResult(
                attribution_class="INJECTION_SUSPECTED",
                confidence=min(confidence, 0.75),
                source=source,
                process=process,
                reason="host process flagged for suspected injection; trusted status withdrawn",
                can_authorize_containment=False,
                display_label=f"INJECTION_SUSPECTED ({process.name} #{process.pid})",
            )

        if base_class == "DIRECT_OS":
            return AttributionResult(
                attribution_class="DIRECT_OS",
                confidence=confidence,
                source=source,
                process=process,
                reason=reason,
                can_authorize_containment=True,
                display_label=f"{process.name} ({process.process_instance_id})",
            )

        return AttributionResult(
            attribution_class="TEMPORAL",
            confidence=min(confidence, 0.4),
            source=source,
            process=process,
            reason=reason,
            can_authorize_containment=False,
            display_label="attribution unavailable",
        )

    def attribute_file_event(
        self, path: str, event_time: float | None = None
    ) -> AttributionResult:
        """Attribute a file event and record per-class coverage metrics."""
        ts = time.time() if event_time is None else float(event_time)

        if is_remote_share_path(path, self.remote_roots):
            result = AttributionResult(
                attribution_class="REMOTE_SHARE",
                confidence=0.8,
                source="remote_share_detector",
                process=None,
                reason="operation targets a UNC or configured network share",
                can_authorize_containment=False,
                display_label="REMOTE_SHARE (source-host investigation required)",
            )
            with self._lock:
                self._class_counts[result.attribution_class] += 1
            return result

        # 1. Direct OS telemetry (Windows ETW / injected OS adapter).
        direct = self.os_adapter.lookup(path, ts)
        if direct is not None:
            proc_identity, conf, source = direct
            result = self._classify_process(
                proc_identity,
                path,
                base_class="DIRECT_OS",
                confidence=conf,
                source=source,
                reason="linked directly by OS file-IO telemetry",
            )
            with self._lock:
                self._class_counts[result.attribution_class] += 1
            return result

        # 2. Direct open-file handle check across bounded active writers.
        holder = self._find_open_file_holder(path)
        if holder is not None:
            result = self._classify_process(
                holder,
                path,
                base_class="DIRECT_OS",
                confidence=0.85,
                source="os_open_file_handle",
                reason="process instance holds an open handle to the modified file",
            )
            with self._lock:
                self._class_counts[result.attribution_class] += 1
            return result

        # 3. Honest temporal fallback: never claim causal attribution.
        with self._lock:
            writers = list(self._recent_writers)
        active_writers = [w for w in writers if w.get("write_bytes", 0) > 0]
        if active_writers:
            top = active_writers[0]
            proc_identity = top.get("_identity")
            if proc_identity is not None:
                result = self._classify_process(
                    proc_identity,
                    path,
                    base_class="TEMPORAL",
                    confidence=0.35,
                    source="psutil_temporal_overlap",
                    reason="top active writer overlapped in time; causal link unverified",
                )
                with self._lock:
                    self._class_counts[result.attribution_class] += 1
                return result

        # 4. Telemetry gap or no observable writer.
        result = AttributionResult(
            attribution_class="UNKNOWN",
            confidence=0.0,
            source="none",
            process=None,
            reason="no OS telemetry match or active writer observed",
            can_authorize_containment=False,
            display_label="attribution unavailable",
        )
        with self._lock:
            self._class_counts[result.attribution_class] += 1
        return result

    def coverage_report(self) -> dict[str, Any]:
        """Return per-class attribution coverage and telemetry-gap counters."""
        with self._lock:
            counts = {cls: int(self._class_counts.get(cls, 0)) for cls in sorted(ALLOWED_ATTRIBUTION_CLASSES)}
            total = sum(counts.values())
            rates = {
                cls: round(count / total, 4) if total else 0.0
                for cls, count in counts.items()
            }
            return {
                "total_attributed_events": total,
                "counts_by_class": counts,
                "share_by_class": rates,
                "pid_reuse_events": self._pid_reuse_events,
                "permission_gaps": self._permission_gaps,
                "max_processes_per_sample": self.max_processes_per_sample,
                "os_adapter_health": self.os_adapter.health(),
            }