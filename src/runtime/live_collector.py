from __future__ import annotations

import math
import os
import socket
import threading
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from src.common.db import Database
from src.common.event_schema import CanonicalEvent
from src.runtime.attribution import ProcessAttributor, WindowsETWTelemetryAdapter
from src.runtime.coverage import build_coverage_inventory
from src.runtime.evasion_detectors import (
    InjectionDetector,
    LongWindowEvasionDetector,
    VerifiedCanaryAllowlist,
)
from src.runtime.event_queue import PriorityEventQueue
from src.runtime.evidence_graph import EvidenceGraphBuilder
from src.runtime.honeypots import HoneypotManager
from src.runtime.process_identity_service import (
    ProcessIdentityService,
    ProcessIdentityToken,
)
from src.runtime.process_profiles import ProcessProfileTracker
from src.runtime.risk_engine import RiskEngine


class LiveCollectorError(RuntimeError):
    pass


def _sat(value: float) -> float:
    return max(0.0, min(1.0, value))


def calculate_live_risk(
    files_modified_per_s: float,
    files_renamed_per_s: float,
    encrypted_looking_per_s: float,
    new_extensions_per_s: float,
    write_mb_per_s: float,
    honeypot_touched: bool = False,
) -> float:
    risk = (
        40.0 * _sat(files_modified_per_s / 20.0)
        + 25.0 * _sat(files_renamed_per_s / 10.0)
        + 20.0 * _sat(encrypted_looking_per_s / 3.0)
        + 10.0 * _sat(new_extensions_per_s / 5.0)
        + 5.0 * _sat(write_mb_per_s / 50.0)
    )
    return min(100.0, max(risk, 85.0) if honeypot_touched else risk)


class LiveCollector:
    """Watchdog fallback + OS telemetry live channel with Phase 2/3 intelligence & identity services."""

    _MAGIC: dict[str, tuple[bytes, ...]] = {
        ".zip": (b"PK\x03\x04", b"PK\x05\x06"),
        ".docx": (b"PK\x03\x04",),
        ".xlsx": (b"PK\x03\x04",),
        ".pptx": (b"PK\x03\x04",),
        ".pdf": (b"%PDF",),
        ".png": (b"\x89PNG\r\n\x1a\n",),
        ".jpg": (b"\xff\xd8\xff",),
        ".jpeg": (b"\xff\xd8\xff",),
        ".gif": (b"GIF8",),
        ".bmp": (b"BM",),
        ".gz": (b"\x1f\x8b",),
        ".7z": (b"7z\xbc\xaf\x27\x1c",),
        ".rar": (b"Rar!",),
    }

    _EVENT_TYPE_MAP: dict[str, str] = {
        "created": "file_created",
        "modified": "file_modified",
        "deleted": "file_deleted",
        "renamed": "file_renamed",
    }

    def __init__(self, cfg: dict[str, Any], db: Database, engine: RiskEngine) -> None:
        try:
            from watchdog.events import FileSystemEventHandler
            from watchdog.observers import Observer
            import psutil
        except ImportError as exc:
            raise LiveCollectorError("watchdog and psutil are required for the live collector") from exc

        self.cfg, self.db, self.engine = cfg, db, engine
        self.Observer, self.FileSystemEventHandler, self.psutil = Observer, FileSystemEventHandler, psutil
        live_cfg = cfg.get("live", {})
        self.paths = [Path(path).expanduser() for path in live_cfg["watch_paths"]]

        hostname = socket.gethostname() or "localhost"
        self.host_id = str(live_cfg.get("host_id") or hostname)
        self.endpoint_id = str(live_cfg.get("endpoint_id") or f"ep-{self.host_id}")
        self.user_id = os.environ.get("USERNAME") or os.environ.get("USER")

        # Phase 1 bounded sampling limits (P-03)
        self._sample_bytes = max(1024, int(live_cfg.get("entropy_sample_bytes", 65536)))
        self._max_files_inspected_per_window = max(
            1, int(live_cfg.get("max_files_inspected_per_window", 5))
        )
        self._max_modified_buffer = max(
            self._max_files_inspected_per_window,
            int(live_cfg.get("max_modified_buffer", 64)),
        )

        # Phase 1 bounded priority queue (RGX-O1, P-03)
        spill_dir = live_cfg.get("p0_spill_dir")
        self.queue = PriorityEventQueue(
            p0_capacity=int(live_cfg.get("p0_capacity", 256)),
            p1_capacity=int(live_cfg.get("p1_capacity", 512)),
            p2_capacity=int(live_cfg.get("p2_capacity", 512)),
            spill_dir=Path(spill_dir) if spill_dir else None,
            p0_spill_max_bytes=int(live_cfg.get("p0_spill_max_bytes", 1_048_576)),
            p0_spill_max_events=int(live_cfg.get("p0_spill_max_events", 2048)),
        )

        # Phase 1 OS telemetry adapter & process attribution (P-04, RGX-A1)
        self.os_adapter = WindowsETWTelemetryAdapter(
            max_records=int(live_cfg.get("os_telemetry_buffer", 2048)),
            match_window_s=float(live_cfg.get("attribution_match_window_s", 2.0)),
        )
        remote_roots = tuple(str(p) for p in live_cfg.get("remote_share_roots", ()))
        self.attributor = ProcessAttributor(
            psutil_module=self.psutil,
            os_adapter=self.os_adapter,
            max_processes_per_sample=int(live_cfg.get("max_processes_per_sample", 64)),
            remote_roots=remote_roots,
            inspect_open_files=bool(live_cfg.get("inspect_open_files", True)),
        )

        # Phase 1 hardened honeypot manager (P-05)
        self.honeypots = HoneypotManager()

        # Phase 2 AI-EDR intelligence components (profiles, evasion, evidence graph)
        self.process_profiles = ProcessProfileTracker(
            max_profiles=int(live_cfg.get("max_process_profiles", 256)),
            max_files_per_profile=int(live_cfg.get("max_files_per_profile", 2048)),
            recent_window_s=float(live_cfg.get("profile_recent_window_s", 60.0)),
        )
        self.injection_detector = InjectionDetector(
            on_injection_detected=self._on_injection_detected,
            max_alerts=int(live_cfg.get("max_evasion_alerts", 512)),
        )
        self.canary_allowlist = VerifiedCanaryAllowlist(
            injection_detector=self.injection_detector
        )
        self.long_window = LongWindowEvasionDetector(
            window_s=float(live_cfg.get("long_window_s", 14400.0)),
            process_unique_file_threshold=int(live_cfg.get("long_window_process_files", 25)),
            directory_unique_file_threshold=int(live_cfg.get("long_window_directory_files", 30)),
            user_unique_file_threshold=int(live_cfg.get("long_window_user_files", 40)),
            min_directory_spread=int(live_cfg.get("long_window_min_dirs", 2)),
            min_corroborating_signals=int(live_cfg.get("long_window_min_corroborators", 3)),
            watch_roots=tuple(str(p) for p in self.paths),
            max_alerts=int(live_cfg.get("max_evasion_alerts", 512)),
        )
        self.evidence_graph = EvidenceGraphBuilder(
            max_nodes=int(live_cfg.get("evidence_graph_max_nodes", 2048)),
            max_edges=int(live_cfg.get("evidence_graph_max_edges", 4096)),
            max_timeline=int(live_cfg.get("evidence_graph_max_timeline", 2048)),
        )

        # Phase 3 verified process-identity service for Member 3 containment/recovery (P-11, RGX-R1, RGX-R2)
        protected_pids = {int(p) for p in live_cfg.get("protected_pids", ())}
        protected_exe_paths = {str(p) for p in live_cfg.get("protected_exe_paths", ())}
        self.identity_service = ProcessIdentityService(
            psutil_module=self.psutil,
            injection_detector=self.injection_detector,
            protected_pids=protected_pids or None,
            protected_exe_paths=protected_exe_paths or None,
        )

        self._events: dict[str, int] = defaultdict(int)
        self._folder_events: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
        self._modified: list[Path] = []
        self._seen_extensions: set[str] = set()
        self._honeypots: set[str] = set()
        self._last_file_entropy: dict[str, float] = {}
        self._pending_evasion_alerts: list[dict[str, Any]] = []
        self._allowlisted_canary_hits: int = 0
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._observer = None
        self.last_process_rates: list[dict[str, Any]] = []
        self._incident_id: int | None = None
        self._agent_paths = {os.path.normcase(os.path.abspath(__file__))}
        self._last_process_bytes: dict[int, int] = {}
        self._started_ts: float | None = None
        self._last_event_ts: float | None = None
        self._last_window_ts: float | None = None
        self._windows_processed: int = 0
        self._events_received: int = 0
        self._events_dropped: int = 0
        self._read_errors: int = 0
        self._disk_io_errors: int = 0
        self._seq_id: int = 0
        self._last_coverage_inventory: dict[str, Any] | None = None

    @staticmethod
    def _key(path: str | Path) -> str:
        return os.path.normcase(os.path.abspath(os.fspath(path)))

    def _on_injection_detected(self, process_instance_id: str) -> None:
        marker = getattr(self.attributor, "mark_injection_suspected", None)
        if callable(marker):
            marker(process_instance_id)

    @staticmethod
    def _parse_instance_proc(
        process_instance_id: str, name: str = ""
    ) -> dict[str, Any]:
        pid = 0
        create_time = 0.0
        if ":" in process_instance_id:
            parts = process_instance_id.split(":", 1)
            try:
                pid = int(parts[0])
                create_time = float(parts[1])
            except ValueError:
                pass
        return {
            "pid": pid,
            "create_time": create_time,
            "process_instance_id": process_instance_id,
            "name": name or process_instance_id,
        }

    def _record_injection_alert(
        self, alert_dict: dict[str, Any], process_name: str = ""
    ) -> dict[str, Any]:
        with self._lock:
            self._pending_evasion_alerts.append(alert_dict)

        proc_id = str(alert_dict.get("entity_id") or "")
        proc_meta = self._parse_instance_proc(proc_id, name=process_name) if proc_id else None
        ev = CanonicalEvent(
            event_type="process_activity",
            source_adapter="injection_detector",
            endpoint_id=self.endpoint_id,
            host_id=self.host_id,
            event_time=float(alert_dict.get("detected_ts") or time.time()),
            ingestion_time=time.time(),
            user_id=self.user_id,
            source_confidence=0.9,
            collector_health=self._current_health_label(),
            sequence_id=self._next_sequence_id(),
            priority_class="P0",
            attribution_class="INJECTION_SUSPECTED",
            attribution_confidence=0.85,
            coverage_scope="host_process_telemetry",
            process=proc_meta,
            provenance={
                "evasion_alert": alert_dict,
                "can_authorize_containment": False,
            },
        )
        self.queue.push(ev)
        self.evidence_graph.ingest_evasion_alert(
            alert_dict,
            incident_id=self._active_incident_id(),
            host_id=self.host_id,
        )
        return alert_dict

    def report_module_load(
        self,
        process_instance_id: str,
        module_path: str,
        *,
        signed: bool = False,
        expected_signer: str | None = None,
        actual_signer: str | None = None,
        process_name: str = "",
        ts: float | None = None,
    ) -> dict[str, Any] | None:
        """Inspect a module load for trusted-process injection (RGX-E2)."""
        alert = self.injection_detector.inspect_module_load(
            process_instance_id,
            module_path,
            signed=signed,
            expected_signer=expected_signer,
            actual_signer=actual_signer,
            ts=ts,
        )
        if alert is None:
            return None
        return self._record_injection_alert(alert.to_dict(), process_name=process_name)

    def report_remote_thread(
        self,
        target_process_instance_id: str,
        source_process_instance_id: str,
        *,
        source_name: str = "",
        target_name: str = "",
        ts: float | None = None,
    ) -> dict[str, Any] | None:
        """Inspect a cross-process remote thread creation signal (RGX-E2)."""
        alert = self.injection_detector.inspect_remote_thread(
            target_process_instance_id,
            source_process_instance_id,
            source_name=source_name,
            target_name=target_name,
            ts=ts,
        )
        if alert is None:
            return None
        return self._record_injection_alert(alert.to_dict(), process_name=target_name)

    def report_parent_child(
        self,
        process_instance_id: str,
        child_name: str,
        parent_name: str,
        *,
        parent_instance_id: str | None = None,
        ts: float | None = None,
    ) -> dict[str, Any] | None:
        """Inspect a parent -> child spawn chain for anomalous abuse (RGX-E2)."""
        alert = self.injection_detector.inspect_parent_child(
            process_instance_id,
            child_name,
            parent_name,
            parent_instance_id=parent_instance_id,
            ts=ts,
        )
        if alert is None:
            return None
        return self._record_injection_alert(alert.to_dict(), process_name=child_name)

    def verify_containment_target(
        self,
        process_instance_id: str,
        *,
        action: str = "suspend",
        expected_exe: str | None = None,
        expected_sha256: str | None = None,
        expected_signer: str | None = None,
        attribution_class: str | None = None,
    ) -> dict[str, Any]:
        """Server-resolved pre-containment verification for Member 3 (P-11, RGX-R1, RGX-R2)."""
        profile = self.process_profiles.get_profile(process_instance_id)
        if profile is None:
            return {
                "verified": False,
                "status": "UNOBSERVED_TARGET",
                "reason": f"process_instance_id {process_instance_id} not observed in collector telemetry",
                "action": str(action or "suspend").strip().lower(),
                "attribution_class": str(attribution_class or "UNKNOWN").strip().upper(),
                "is_protected": False,
                "is_allowlisted": False,
                "allowlist_label": None,
                "injection_suspected": False,
                "can_authorize_fail_safe": False,
                "can_authorize_approved_containment": False,
                "live_identity": None,
                "token": None,
                "verified_ts": time.time(),
            }

        result = self.identity_service.verify_process_for_containment(
            pid=int(profile["pid"]),
            expected_create_time=float(profile["create_time"]),
            expected_exe=expected_exe if expected_exe is not None else profile.get("exe"),
            expected_sha256=expected_sha256 if expected_sha256 is not None else profile.get("sha256"),
            expected_signer=expected_signer if expected_signer is not None else profile.get("signer"),
            attribution_class=attribution_class or str(profile.get("primary_attribution_class") or "UNKNOWN"),
            action=action,
        )
        return result.to_dict()

    def verify_release_token(
        self, token: ProcessIdentityToken | dict[str, Any]
    ) -> dict[str, Any]:
        """Verify a persisted ProcessIdentityToken before resuming a suspended process (P-11)."""
        return self.identity_service.verify_token_for_release(token).to_dict()

    def resolve_containment_tree(
        self, process_instance_id: str, *, max_descendants: int = 32
    ) -> dict[str, Any]:
        """Resolve a verified process and non-protected descendants from observed telemetry."""
        profile = self.process_profiles.get_profile(process_instance_id)
        if profile is None:
            return {
                "verified": False,
                "reason": f"process_instance_id {process_instance_id} not observed in collector telemetry",
                "targets": [],
                "skipped_protected": [],
            }
        return self.identity_service.resolve_verified_process_tree(
            pid=int(profile["pid"]),
            expected_create_time=float(profile["create_time"]),
            max_descendants=max_descendants,
        )

    def capture_target_volatile_evidence(
        self, process_instance_id: str
    ) -> dict[str, Any] | None:
        """Capture bounded volatile evidence for a collector-observed process before containment (RGX-R2)."""
        profile = self.process_profiles.get_profile(process_instance_id)
        if profile is None:
            return None
        snapshot = self.identity_service.capture_volatile_evidence(
            pid=int(profile["pid"]),
            expected_create_time=float(profile["create_time"]),
        )
        return snapshot.to_dict() if snapshot is not None else None

    def coverage_inventory(self) -> dict[str, Any]:
        """Compute and cache the endpoint monitored vs. unmonitored coverage inventory (RGX-T4)."""
        live_cfg = self.cfg.get("live", {})
        inventory = build_coverage_inventory(
            watch_paths=self.paths,
            psutil_module=self.psutil,
            extra_cloud_sync_paths=live_cfg.get("cloud_sync_paths"),
            extra_network_shares=live_cfg.get("remote_share_roots"),
        )
        self._last_coverage_inventory = inventory
        return inventory

    def investigation_snapshot(
        self, incident_id: int | str | None = None
    ) -> dict[str, Any]:
        """Return Phase 2/3 AI-EDR investigation payload and table-ready records."""
        target_inc = self._active_incident_id() if incident_id is None else incident_id
        return {
            "incident_id": target_inc,
            "evidence_graph": self.evidence_graph.snapshot(incident_id=target_inc),
            "process_profiles": self.process_profiles.summary(),
            "injection": {
                **self.injection_detector.status(),
                "alerts": self.injection_detector.alerts(),
            },
            "long_window": self.long_window.summary(),
            "canary_allowlist_touches": self.canary_allowlist.recorded_touches(),
            "process_identity_service": self.identity_service.status(),
            "table_records": self.evidence_graph.export_table_records(
                incident_id=target_inc
            ),
        }

    def start_observer(self) -> None:
        if self._observer is not None:
            return
        self._started_ts = time.time()
        for path in self.paths:
            path.mkdir(parents=True, exist_ok=True)
            self._create_honeypots(path)
        self.coverage_inventory()
        handler = self._make_handler()
        self._observer = self.Observer()
        for path in self.paths:
            self._observer.schedule(handler, str(path), recursive=True)
        self._observer.start()

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._incident_id = None
        try:
            self.start_observer()
            self._thread = threading.Thread(target=self._run, name="ransomguard-live", daemon=True)
            self._thread.start()
        except Exception:
            self._stop.set()
            if self._observer is not None:
                self._observer.stop()
                self._observer.join(timeout=3)
                self._observer = None
            self._thread = None
            raise

    def stop(self) -> None:
        self._stop.set()
        observer, thread = self._observer, self._thread
        self._observer = None
        self._thread = None
        if observer is not None:
            observer.stop()
            observer.join(timeout=3)
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=3)

    def health(self) -> dict[str, Any]:
        thread_alive = self._thread is not None and self._thread.is_alive()
        observer_alive = self._observer is not None and self._observer.is_alive()
        missing_paths = [str(path) for path in self.paths if not path.exists()]
        queue_metrics = self.queue.metrics()
        reasons: list[str] = []

        if queue_metrics["blind"]:
            state = "BLIND"
            reasons.extend(queue_metrics["alerts"])
        elif not thread_alive and not observer_alive:
            state = "STOPPED"
            if queue_metrics["degraded_mode"]:
                reasons.extend(queue_metrics["alerts"])
        elif not observer_alive:
            state = "BLIND"
            reasons.append("observer_not_running")
        elif self.paths and len(missing_paths) == len(self.paths):
            state = "BLIND"
            reasons.append("all_watch_paths_unavailable")
        else:
            if missing_paths:
                reasons.append("watch_path_unavailable")
            if queue_metrics["degraded_mode"]:
                reasons.extend(queue_metrics["alerts"])
            if self._events_dropped > 0:
                reasons.append("file_inspection_capped")
            if self._read_errors > 0:
                reasons.append("file_read_errors")
            if self._disk_io_errors > 0:
                reasons.append("disk_io_unavailable")
            state = "DEGRADED" if reasons else "HEALTHY"

        degraded_mode = (
            state in {"DEGRADED", "BLIND"}
            or bool(queue_metrics["degraded_mode"])
            or bool(queue_metrics["blind"])
        )

        return {
            "state": state,
            "degraded_mode": degraded_mode,
            "reasons": list(dict.fromkeys(reasons)),
            "observer_alive": observer_alive,
            "thread_alive": thread_alive,
            "started_ts": self._started_ts,
            "last_event_ts": self._last_event_ts,
            "last_window_ts": self._last_window_ts,
            "windows_processed": self._windows_processed,
            "events_received": self._events_received,
            "events_dropped": self._events_dropped,
            "read_errors": self._read_errors,
            "disk_io_errors": self._disk_io_errors,
            "watch_paths_total": len(self.paths),
            "watch_paths_missing": missing_paths,
            "queue": queue_metrics,
            "attribution": self.attributor.coverage_report(),
            "honeypots": self.honeypots.status(),
            "allowlisted_canary_hits": self._allowlisted_canary_hits,
        }

    def status(self) -> dict[str, Any]:
        running = self._thread is not None and self._thread.is_alive()
        inventory = self._last_coverage_inventory or self.coverage_inventory()
        active_inc = self._active_incident_id()
        return {
            "status": "running" if running else "stopped",
            "watch_paths": [str(path) for path in self.paths],
            "top_processes": self.last_process_rates,
            "incident_id": active_inc,
            "health": self.health(),
            "queue": self.queue.metrics(),
            "attribution_coverage": self.attributor.coverage_report(),
            "honeypots": self.honeypots.status(),
            "coverage_inventory": inventory,
            "process_profiles": self.process_profiles.summary(),
            "evasion_detectors": {
                "injection": self.injection_detector.status(),
                "long_window": self.long_window.summary(),
                "allowlisted_canary_hits": self._allowlisted_canary_hits,
            },
            "evidence_graph_summary": self.evidence_graph.snapshot(
                incident_id=active_inc
            )["summary"],
            "process_identity_service": self.identity_service.status(),
        }

    def _active_incident_id(self) -> int | None:
        if self._incident_id is None:
            return None
        incident = self.db.incident(self._incident_id)
        if incident is None or incident.get("status") != "OPEN":
            self._incident_id = None
        return self._incident_id

    def _sync_incident(self, result: dict[str, Any]) -> None:
        active_id = self._active_incident_id()
        if result["state"] not in {"High", "Critical"}:
            return
        if active_id is None:
            self._incident_id = self.db.open_incident(
                result["ts"], "LIVE", None, result["risk"],
                result["state"], result["stage"],
            )
        else:
            self.db.update_incident(
                active_id, result["ts"], result["risk"],
                result["state"], result["stage"],
            )

    def _create_honeypots(self, folder: Path) -> None:
        count = max(0, int(self.cfg["live"].get("honeypots_per_folder", 0)))
        if not count:
            return
        deployed = self.honeypots.deploy(folder, count)
        for rec in deployed:
            self._honeypots.add(rec.norm_key)
            self._agent_paths.add(rec.norm_key)

    def _make_handler(self):
        collector = self

        class Handler(collector.FileSystemEventHandler):
            def on_modified(self, event):
                if not event.is_directory:
                    collector._record("modified", event.src_path)

            def on_created(self, event):
                if not event.is_directory:
                    collector._record("created", event.src_path)

            def on_deleted(self, event):
                if not event.is_directory:
                    collector._record("deleted", event.src_path)

            def on_moved(self, event):
                if not event.is_directory:
                    collector._record("renamed", event.dest_path, event.src_path)

        return Handler()

    def _next_sequence_id(self) -> int:
        with self._lock:
            self._seq_id += 1
            return self._seq_id

    def _current_health_label(self) -> str:
        qm = self.queue.metrics()
        if qm["blind"]:
            return "BLIND"
        if qm["degraded_mode"]:
            return "DEGRADED"
        return "HEALTHY"

    def _resolve_attribution_fields(
        self, attribution: Any
    ) -> tuple[str, bool, str, dict[str, Any] | None]:
        proc_dict = attribution.process.to_dict() if attribution.process else None
        attr_class = attribution.attribution_class
        can_authorize = attribution.can_authorize_containment
        display_label = attribution.display_label

        if (
            attribution.process is not None
            and self.injection_detector.is_injection_suspected(
                attribution.process.process_instance_id
            )
        ):
            attr_class = "INJECTION_SUSPECTED"
            can_authorize = False
            display_label = (
                f"INJECTION_SUSPECTED ({attribution.process.name} #{attribution.process.pid})"
            )

        return attr_class, can_authorize, display_label, proc_dict

    def _record(self, name: str, path: str, old_path: str | None = None) -> None:
        now = time.time()
        key = self._key(path)
        old_key = self._key(old_path) if old_path else None
        is_honeypot = (
            self.honeypots.is_honeypot(path)
            or key in self._honeypots
            or (old_path is not None and (self.honeypots.is_honeypot(old_path) or old_key in self._honeypots))
        )

        # Attribute outside self._lock so OS lookups do not block watchdog ingestion.
        attribution = self.attributor.attribute_file_event(path, event_time=now)
        attr_class, can_authorize, display_label, proc_dict = (
            self._resolve_attribution_fields(attribution)
        )

        canary_allowlisted = False
        canary_allowlist_label: str | None = None
        if is_honeypot:
            canary_allowlisted, canary_allowlist_label = (
                self.canary_allowlist.check_canary_touch(proc_dict, path, ts=now)
            )

        with self._lock:
            self._events_received += 1
            self._last_event_ts = now
            self._events[name] += 1
            folder = str(Path(path).parent)
            self._folder_events[folder][name] += 1
            if name == "modified":
                if len(self._modified) < self._max_modified_buffer:
                    self._modified.append(Path(path))
                else:
                    self._events_dropped += 1
            if name in {"created", "renamed"}:
                old_ext, new_ext = Path(old_path or "").suffix.lower(), Path(path).suffix.lower()
                if new_ext and (name == "created" or old_ext != new_ext) and new_ext not in self._seen_extensions:
                    self._events["new_extensions"] += 1
                    self._folder_events[folder]["new_extensions"] += 1
                    self._seen_extensions.add(new_ext)
            if is_honeypot and not canary_allowlisted:
                self._events["honeypot"] += 1
                self._folder_events[folder]["honeypot"] += 1
            elif is_honeypot and canary_allowlisted:
                self._allowlisted_canary_hits += 1
            self._seq_id += 1
            seq_id = self._seq_id

        if is_honeypot and not canary_allowlisted:
            event_type = "honeypot_touched"
            priority_class = "P0"
        else:
            event_type = self._EVENT_TYPE_MAP.get(name, "file_modified")
            priority_class = "P1"

        source_adapter = (
            self.os_adapter.adapter_name
            if attribution.source == self.os_adapter.adapter_name
            else "watchdog_fallback"
        )
        source_confidence = 0.95 if source_adapter == self.os_adapter.adapter_name else 0.75
        file_meta: dict[str, Any] = {
            "path": os.path.abspath(path),
            "extension": Path(path).suffix.lower(),
            "is_honeypot": is_honeypot,
        }
        if old_path:
            file_meta["old_path"] = os.path.abspath(old_path)

        canonical = CanonicalEvent(
            event_type=event_type,
            source_adapter=source_adapter,
            endpoint_id=self.endpoint_id,
            host_id=self.host_id,
            event_time=now,
            ingestion_time=now,
            user_id=self.user_id,
            source_confidence=source_confidence,
            collector_health=self._current_health_label(),
            sequence_id=seq_id,
            priority_class=priority_class,
            attribution_class=attr_class,
            attribution_confidence=attribution.confidence,
            coverage_scope="configured_watch_paths",
            file=file_meta,
            process=proc_dict,
            provenance={
                "watchdog_event": name,
                "attribution_source": attribution.source,
                "attribution_reason": attribution.reason,
                "can_authorize_containment": can_authorize,
                "display_label": display_label,
                "canary_allowlisted": canary_allowlisted,
                "canary_allowlist_label": canary_allowlist_label,
            },
        )
        self.queue.push(canonical)

    def _check_honeypot_integrity(
        self, ts: float, events: dict[str, int], folders: dict[str, dict[str, int]]
    ) -> list[dict[str, Any]]:
        findings = self.honeypots.verify_integrity()
        for finding in findings:
            canary_path = finding["path"]
            folder = str(Path(canary_path).parent)
            events["honeypot"] = events.get("honeypot", 0) + 1
            folders.setdefault(folder, {}).setdefault("honeypot", 0)
            folders[folder]["honeypot"] += 1

            attribution = self.attributor.attribute_file_event(canary_path, event_time=ts)
            attr_class, can_authorize, display_label, proc_dict = (
                self._resolve_attribution_fields(attribution)
            )
            canary_event = CanonicalEvent(
                event_type="honeypot_touched",
                source_adapter="honeypot_integrity_monitor",
                endpoint_id=self.endpoint_id,
                host_id=self.host_id,
                event_time=ts,
                ingestion_time=ts,
                user_id=self.user_id,
                source_confidence=0.98,
                collector_health=self._current_health_label(),
                sequence_id=self._next_sequence_id(),
                priority_class="P0",
                attribution_class=attr_class,
                attribution_confidence=attribution.confidence,
                coverage_scope="configured_watch_paths",
                file={
                    "path": os.path.abspath(canary_path),
                    "extension": Path(canary_path).suffix.lower(),
                    "is_honeypot": True,
                    "integrity_status": finding["status"],
                    "expected_sha256": finding.get("expected_sha256"),
                    "actual_sha256": finding.get("actual_sha256"),
                },
                process=proc_dict,
                provenance={
                    "integrity_finding": finding,
                    "attribution_source": attribution.source,
                    "can_authorize_containment": can_authorize,
                    "display_label": display_label,
                },
            )
            self.queue.push(canary_event)
        return findings

    def step_window(
        self,
        previous_bytes: int,
        now: float | None = None,
        persist: bool = True,
        dt: float = 1.0,
        include_processes: bool = True,
    ) -> tuple[dict[str, Any], int]:
        elapsed = max(float(dt), 1e-3)
        ts = time.time() if now is None else now
        queue_before = self.queue.metrics()
        degraded_inspection = bool(queue_before["degraded_mode"] or queue_before["blind"])
        inspect_limit = 1 if degraded_inspection else self._max_files_inspected_per_window

        with self._lock:
            events = dict(self._events)
            folders = {name: dict(values) for name, values in self._folder_events.items()}
            self._events_dropped += max(0, len(self._modified) - inspect_limit)
            modified = self._modified[:inspect_limit]
            window_evasion_alerts = list(self._pending_evasion_alerts)
            self._pending_evasion_alerts.clear()
            self._events.clear()
            self._folder_events.clear()
            self._modified.clear()

        # Verify canary integrity every window (P-05 -> P0 event on tamper).
        tamper_findings = self._check_honeypot_integrity(ts, events, folders)

        # Sample a bounded set of processes keyed by (pid, create_time) (P-03, P-04).
        top_processes = self._process_write_rates(elapsed=elapsed) if include_processes else []
        for proc in top_processes:
            if proc.get("write_bytes", 0) > 0:
                self.queue.push(
                    CanonicalEvent(
                        event_type="process_activity",
                        source_adapter="psutil_bounded_sampler",
                        endpoint_id=self.endpoint_id,
                        host_id=self.host_id,
                        event_time=ts,
                        ingestion_time=ts,
                        user_id=proc.get("username") or self.user_id,
                        source_confidence=0.6,
                        collector_health=self._current_health_label(),
                        sequence_id=self._next_sequence_id(),
                        priority_class="P2",
                        attribution_class="TEMPORAL",
                        attribution_confidence=0.35,
                        coverage_scope="host_process_sample",
                        process=proc,
                        provenance={
                            "write_bytes": proc["write_bytes"],
                            "write_rate_bytes_per_s": proc["write_rate_bytes_per_s"],
                        },
                    )
                )

        # Drain bounded priority queue in strict P0 -> P1 -> P2 order.
        drained_events = self.queue.drain()
        overflow_summaries = self.queue.consume_overflow_summaries()

        current = self._write_bytes()
        write_mb = (max(0.0, current - previous_bytes) / 1_000_000.0) / elapsed

        # Bounded entropy sampling with real before/after tracking (Section 5.4).
        encrypted_flags: list[int] = []
        inspected_entropy: dict[str, tuple[bool, float | None, float | None]] = {}
        for path in modified:
            flagged, ent_before, ent_after = self._inspect_file_entropy(path)
            encrypted_flags.append(flagged)
            inspected_entropy[self._key(path)] = (bool(flagged), ent_before, ent_after)

        encrypted = sum(encrypted_flags)
        events["encrypted_looking"] = encrypted
        for path, is_encrypted in zip(modified, encrypted_flags):
            if is_encrypted:
                folders.setdefault(str(path.parent), {}).setdefault("encrypted_looking", 0)
                folders[str(path.parent)]["encrypted_looking"] += 1

        # Phase 2 behavioural profiling & long-window evasion correlation.
        for ev in drained_events:
            file_path = (ev.file or {}).get("path") if isinstance(ev.file, dict) else None
            enc_flag = False
            ent_before = None
            ent_after = None
            if file_path:
                inspected = inspected_entropy.get(self._key(file_path))
                if inspected is not None:
                    enc_flag, ent_before, ent_after = inspected

            self.process_profiles.ingest_event(
                ev,
                entropy_before=ent_before,
                entropy_after=ent_after,
                encrypted_looking=enc_flag if file_path else None,
            )
            lw_alerts = self.long_window.ingest_event(ev, encrypted_looking=enc_flag)
            if lw_alerts:
                window_evasion_alerts.extend(lw_alerts)

        honeypot_touched = events.get("honeypot", 0) > 0
        mod_rate = events.get("modified", 0) / elapsed
        ren_rate = events.get("renamed", 0) / elapsed
        del_rate = events.get("deleted", 0) / elapsed
        ext_rate = events.get("new_extensions", 0) / elapsed
        enc_rate = encrypted / elapsed
        risk = calculate_live_risk(
            mod_rate,
            ren_rate,
            enc_rate,
            ext_rate,
            write_mb,
            honeypot_touched,
        )
        features = {name: 0.0 for name in self.engine.models.features}
        feature_status = {name: "Missing" for name in self.engine.models.features}
        self._windows_processed += 1
        self._last_window_ts = ts
        result = self.engine.update(
            features,
            ts,
            "LIVE",
            raw_risk=risk,
            features_available=False,
            feature_status=feature_status,
        )
        if persist:
            self._sync_incident(result)
        active_inc = self._active_incident_id()

        # Phase 2 evidence graph & incident timeline correlation.
        for ev in drained_events:
            self.evidence_graph.ingest_event(ev, incident_id=active_inc)
        for alert_dict in window_evasion_alerts:
            if alert_dict.get("detector") != "injection_detector":
                self.evidence_graph.ingest_evasion_alert(
                    alert_dict,
                    incident_id=active_inc,
                    host_id=self.host_id,
                )

        health_snapshot = self.health()
        result.update({
            "source": "LIVE",
            "collector_health": health_snapshot,
            "degraded_mode": health_snapshot["degraded_mode"],
            "top_processes": top_processes,
            "canonical_events": [ev.to_dict() for ev in drained_events],
            "queue_metrics": health_snapshot["queue"],
            "overflow_summaries": overflow_summaries,
            "attribution_coverage": health_snapshot["attribution"],
            "honeypot_integrity_findings": tamper_findings,
            "process_profiles": self.process_profiles.top_profiles(limit=5, now=ts),
            "evasion_alerts": window_evasion_alerts,
            "long_window_summary": self.long_window.summary(),
            "evidence_graph_summary": self.evidence_graph.snapshot(
                incident_id=active_inc
            )["summary"],
            "signals": {
                "files_modified_per_s": mod_rate,
                "files_renamed_per_s": ren_rate,
                "files_deleted_per_s": del_rate,
                "new_extensions_per_s": ext_rate,
                "encrypted_looking_per_s": enc_rate,
                "encrypted_looking_count": encrypted,
                "write_mb_per_s": write_mb,
                "honeypot_touched": honeypot_touched,
            },
        })
        self.last_process_rates = result["top_processes"]
        if persist:
            self.db.add_window(result)
            for folder, values in folders.items():
                folder_risk = calculate_live_risk(
                    values.get("modified", 0) / elapsed,
                    values.get("renamed", 0) / elapsed,
                    values.get("encrypted_looking", 0) / elapsed,
                    values.get("new_extensions", 0) / elapsed,
                    write_mb,
                    values.get("honeypot", 0) > 0,
                )
                self.db.add_asset(result["ts"], "LIVE", None, folder, folder_risk)
        return result, current

    def _run(self) -> None:
        previous = self._write_bytes()
        while not self._stop.wait(1.0):
            _, previous = self.step_window(previous)

    def _inspect_file_entropy(
        self, path: Path
    ) -> tuple[int, float | None, float | None]:
        try:
            with path.open("rb") as fh:
                data = fh.read(self._sample_bytes)
        except (OSError, ValueError):
            self._read_errors += 1
            return 0, None, None
        if not data:
            return 0, None, None
        counts = Counter(data)
        entropy = -sum(
            (count / len(data)) * math.log2(count / len(data))
            for count in counts.values() if count
        )
        suffix = path.suffix.lower()
        expected = self._MAGIC.get(suffix)
        magic_mismatch = bool(expected and not any(data.startswith(magic) for magic in expected))
        flagged = int(
            entropy >= float(self.cfg["features"].get("hi_entropy_threshold", 7.0))
            and (expected is None or magic_mismatch)
        )
        norm_key = self._key(path)
        with self._lock:
            prev_entropy = self._last_file_entropy.get(norm_key)
            if len(self._last_file_entropy) >= 4096 and norm_key not in self._last_file_entropy:
                self._last_file_entropy.pop(next(iter(self._last_file_entropy)))
            self._last_file_entropy[norm_key] = entropy
        return flagged, prev_entropy, entropy

    def _looks_encrypted(self, path: Path) -> int:
        flagged, _, _ = self._inspect_file_entropy(path)
        return flagged

    def _process_write_rates(self, elapsed: float = 1.0) -> list[dict[str, Any]]:
        return self.attributor.sample_process_writers(elapsed=elapsed, top_n=5)

    def _write_bytes(self) -> int:
        try:
            counters = self.psutil.disk_io_counters()
        except (OSError, AttributeError, self.psutil.Error):
            self._disk_io_errors += 1
            return 0
        if counters is None:
            self._disk_io_errors += 1
            return 0
        return int(counters.write_bytes)