"""Injection, trusted-process abuse, and long-window evasion detectors (Phase 2, RGX-E2)."""
from __future__ import annotations

import os
import threading
import time
from collections import deque
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Callable

from src.common.event_schema import CanonicalEvent


def _norm(path: str) -> str:
    return os.path.normcase(os.path.abspath(path))


@dataclass(frozen=True)
class EvasionAlert:
    """Structured corroborating alert emitted by Phase 2 evasion detectors."""

    alert_id: str
    detector: str
    evidence_family: str
    severity: str
    entity_type: str
    entity_id: str
    reason: str
    detected_ts: float
    details: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class InjectionDetector:
    """Detects injection into trusted processes and withdraws trusted status (RGX-E2).

    Monitors:
    - Unexpected or unsigned module loads (e.g., from temp/appdata paths).
    - Remote-thread creation into another process instance.
    - Unusual parent -> child spawn chains (e.g., Office/browser -> scripting host,
      or system service binaries spawned by unexpected parents).
    """

    _SUSPICIOUS_MODULE_MARKERS = (
        "\\temp\\",
        "/temp/",
        "\\tmp\\",
        "/tmp/",
        "\\appdata\\local\\temp\\",
        "\\users\\public\\",
        "/dev/shm/",
    )

    _UNUSUAL_PARENT_CHILDREN: dict[str, set[str]] = {
        "winword.exe": {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe"},
        "excel.exe": {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe"},
        "powerpnt.exe": {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe"},
        "acrord32.exe": {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "mshta.exe"},
        "chrome.exe": {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "mshta.exe"},
        "msedge.exe": {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "mshta.exe"},
        "explorer.exe": {"mshta.exe", "regsvr32.exe"},
    }

    _EXPECTED_SYSTEM_PARENTS: dict[str, set[str]] = {
        "svchost.exe": {"services.exe"},
        "lsass.exe": {"wininit.exe"},
        "csrss.exe": {"smss.exe"},
        "taskhostw.exe": {"svchost.exe", "services.exe"},
    }

    def __init__(
        self,
        on_injection_detected: Callable[[str], None] | None = None,
        max_alerts: int = 512,
    ) -> None:
        self._on_injection_detected = on_injection_detected
        self._lock = threading.Lock()
        self._trusted_identities: dict[str, dict[str, str]] = {}
        self._revoked_trust: set[str] = set()
        self._suspected_instances: dict[str, list[dict[str, Any]]] = {}
        self._alerts: deque[EvasionAlert] = deque(maxlen=max(16, int(max_alerts)))
        self._alert_seq: int = 0

    def register_trusted_process(
        self,
        process_instance_id: str,
        *,
        exe: str,
        sha256: str,
        signer: str,
    ) -> None:
        """Record verified trust metadata; applies to behaviour continuity, not immunity."""
        if not (process_instance_id and exe and sha256 and signer):
            raise ValueError(
                "Trusted process registration requires process_instance_id, exe, sha256, and signer"
            )
        with self._lock:
            if process_instance_id in self._revoked_trust:
                return
            self._trusted_identities[process_instance_id] = {
                "exe": _norm(exe),
                "sha256": sha256.lower(),
                "signer": signer,
            }

    def is_trusted(self, process_instance_id: str) -> bool:
        with self._lock:
            return (
                process_instance_id in self._trusted_identities
                and process_instance_id not in self._revoked_trust
                and process_instance_id not in self._suspected_instances
            )

    def is_injection_suspected(self, process_instance_id: str) -> bool:
        with self._lock:
            return process_instance_id in self._suspected_instances

    def _flag_injection(
        self,
        process_instance_id: str,
        signal_type: str,
        reason: str,
        details: dict[str, Any],
        ts: float,
    ) -> EvasionAlert:
        with self._lock:
            was_trusted = process_instance_id in self._trusted_identities
            if was_trusted:
                self._trusted_identities.pop(process_instance_id, None)
                self._revoked_trust.add(process_instance_id)

            signal_record = {
                "signal_type": signal_type,
                "reason": reason,
                "ts": ts,
                "was_trusted": was_trusted,
                "details": dict(details),
            }
            self._suspected_instances.setdefault(process_instance_id, []).append(
                signal_record
            )
            self._alert_seq += 1
            alert = EvasionAlert(
                alert_id=f"inj-{self._alert_seq}",
                detector="injection_detector",
                evidence_family="process_identity",
                severity="High",
                entity_type="process",
                entity_id=process_instance_id,
                reason=reason,
                detected_ts=ts,
                details={
                    "signal_type": signal_type,
                    "trusted_status_withdrawn": was_trusted,
                    **details,
                },
            )
            self._alerts.append(alert)

        if self._on_injection_detected is not None:
            self._on_injection_detected(process_instance_id)
        return alert

    def inspect_module_load(
        self,
        process_instance_id: str,
        module_path: str,
        *,
        signed: bool = False,
        expected_signer: str | None = None,
        actual_signer: str | None = None,
        ts: float | None = None,
    ) -> EvasionAlert | None:
        """Flag unexpected or unsigned module loads into a monitored process."""
        now = time.time() if ts is None else float(ts)
        norm_mod = _norm(module_path)
        suspicious_path = any(marker in norm_mod for marker in self._SUSPICIOUS_MODULE_MARKERS)
        signer_mismatch = bool(expected_signer and actual_signer != expected_signer)

        if not signed or suspicious_path or signer_mismatch:
            reasons: list[str] = []
            if not signed:
                reasons.append("unsigned_module")
            if suspicious_path:
                reasons.append("suspicious_module_path")
            if signer_mismatch:
                reasons.append("module_signer_mismatch")
            return self._flag_injection(
                process_instance_id,
                signal_type="unexpected_module_load",
                reason="unexpected module load detected (" + ", ".join(reasons) + ")",
                details={
                    "module_path": module_path,
                    "signed": signed,
                    "expected_signer": expected_signer,
                    "actual_signer": actual_signer,
                    "indicators": reasons,
                },
                ts=now,
            )
        return None

    def inspect_remote_thread(
        self,
        target_process_instance_id: str,
        source_process_instance_id: str,
        *,
        source_name: str = "",
        target_name: str = "",
        ts: float | None = None,
    ) -> EvasionAlert | None:
        """Flag cross-process remote thread creation into target_process_instance_id."""
        if not target_process_instance_id or target_process_instance_id == source_process_instance_id:
            return None
        now = time.time() if ts is None else float(ts)
        return self._flag_injection(
            target_process_instance_id,
            signal_type="remote_thread_creation",
            reason=(
                f"remote thread created in {target_name or target_process_instance_id} "
                f"by {source_name or source_process_instance_id}"
            ),
            details={
                "source_process_instance_id": source_process_instance_id,
                "source_name": source_name,
                "target_name": target_name,
            },
            ts=now,
        )

    def inspect_parent_child(
        self,
        process_instance_id: str,
        child_name: str,
        parent_name: str,
        *,
        parent_instance_id: str | None = None,
        ts: float | None = None,
    ) -> EvasionAlert | None:
        """Flag unusual parent -> child chains indicative of abuse or masquerading."""
        now = time.time() if ts is None else float(ts)
        c_low = str(child_name or "").strip().lower()
        p_low = str(parent_name or "").strip().lower()
        if not c_low or not p_low:
            return None

        unusual_spawn = c_low in self._UNUSUAL_PARENT_CHILDREN.get(p_low, set())
        expected_parents = self._EXPECTED_SYSTEM_PARENTS.get(c_low)
        unexpected_system_parent = bool(expected_parents and p_low not in expected_parents)

        if unusual_spawn or unexpected_system_parent:
            kind = (
                "unexpected_system_parent"
                if unexpected_system_parent
                else "unusual_parent_child_chain"
            )
            return self._flag_injection(
                process_instance_id,
                signal_type=kind,
                reason=f"anomalous parent-child chain: {p_low} -> {c_low}",
                details={
                    "parent_name": parent_name,
                    "child_name": child_name,
                    "parent_instance_id": parent_instance_id,
                },
                ts=now,
            )
        return None

    def alerts(self) -> list[dict[str, Any]]:
        with self._lock:
            return [a.to_dict() for a in self._alerts]

    def status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "trusted_active_count": len(self._trusted_identities),
                "trust_revoked_count": len(self._revoked_trust),
                "suspected_injected_processes": sorted(self._suspected_instances.keys()),
                "alert_count": len(self._alerts),
            }


class VerifiedCanaryAllowlist:
    """Identity-verified canary allow-list (exe + sha256 + signer, never name alone)."""

    def __init__(self, injection_detector: InjectionDetector | None = None) -> None:
        self._injection_detector = injection_detector
        self._lock = threading.Lock()
        self._entries: dict[tuple[str, str, str], str] = {}
        self._allowlisted_touches: deque[dict[str, Any]] = deque(maxlen=256)

    def add_verified_tool(
        self,
        *,
        label: str,
        exe: str,
        sha256: str,
        signer: str,
    ) -> None:
        if not (label and exe and sha256 and signer):
            raise ValueError("Allow-list requires label, exe, sha256, and signer")
        key = (_norm(exe), sha256.lower(), signer.strip())
        with self._lock:
            self._entries[key] = label

    def check_canary_touch(
        self,
        process: dict[str, Any] | None,
        canary_path: str,
        *,
        ts: float | None = None,
    ) -> tuple[bool, str | None]:
        """Return (is_allowlisted, label). Never allow-lists injected or unverified processes."""
        if not isinstance(process, dict):
            return False, None

        proc_id = str(process.get("process_instance_id") or "")
        if (
            self._injection_detector is not None
            and proc_id
            and self._injection_detector.is_injection_suspected(proc_id)
        ):
            return False, None

        exe = process.get("exe")
        sha256 = process.get("sha256")
        signer = process.get("signer")
        if not (exe and sha256 and signer):
            return False, None

        key = (_norm(str(exe)), str(sha256).lower(), str(signer).strip())
        with self._lock:
            label = self._entries.get(key)
            if label is None:
                return False, None
            self._allowlisted_touches.append(
                {
                    "ts": time.time() if ts is None else float(ts),
                    "label": label,
                    "process_instance_id": proc_id,
                    "exe": str(exe),
                    "signer": str(signer),
                    "canary_path": canary_path,
                }
            )
            return True, label

    def recorded_touches(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._allowlisted_touches)


class _SlidingEntityWindow:
    """Bounded multi-hour sliding window for a single process, directory tree, or user."""

    def __init__(self, max_records: int = 4096) -> None:
        self.events: deque[tuple[float, str, str, str, bool, bool]] = deque(
            maxlen=max_records
        )
        # Tuple fields: (ts, norm_path, norm_dir, event_type, encrypted_looking, ext_changed)

    def add(
        self,
        ts: float,
        norm_path: str,
        norm_dir: str,
        event_type: str,
        encrypted_looking: bool,
        ext_changed: bool,
    ) -> None:
        self.events.append(
            (ts, norm_path, norm_dir, event_type, encrypted_looking, ext_changed)
        )

    def prune(self, cutoff: float) -> None:
        while self.events and self.events[0][0] < cutoff:
            self.events.popleft()

    def stats(self) -> dict[str, Any]:
        unique_files: set[str] = set()
        unique_dirs: set[str] = set()
        high_ent_files: set[str] = set()
        ext_changed_files: set[str] = set()
        created_high_ent_dirs: set[str] = set()
        deleted_after_create_count = 0

        for _, path, folder, ev_type, enc, ext_changed in self.events:
            unique_files.add(path)
            unique_dirs.add(folder)
            if enc:
                high_ent_files.add(path)
                if ev_type in {"file_created", "file_modified"}:
                    created_high_ent_dirs.add(folder)
            if ext_changed:
                ext_changed_files.add(path)
            if ev_type == "file_deleted" and folder in created_high_ent_dirs:
                deleted_after_create_count += 1

        return {
            "event_count": len(self.events),
            "unique_files": len(unique_files),
            "unique_directories": len(unique_dirs),
            "high_entropy_unique_files": len(high_ent_files),
            "extension_changed_files": len(ext_changed_files),
            "copy_encrypt_delete_cycles": deleted_after_create_count,
            "span_s": round(self.events[-1][0] - self.events[0][0], 2)
            if len(self.events) >= 2
            else 0.0,
        }


class LongWindowEvasionDetector:
    """Multi-hour cumulative tracker catching throttled and partial encryption (RGX-E2).

    Tracks cumulative unique files changed, directory spread, high-entropy files,
    extension shifts, and copy-encrypt-delete patterns across:
    - per process (process_instance_id)
    - per directory tree (watch root or top parent)
    - per user (user_id / username)
    """

    def __init__(
        self,
        window_s: float = 14400.0,
        process_unique_file_threshold: int = 25,
        directory_unique_file_threshold: int = 30,
        user_unique_file_threshold: int = 40,
        min_directory_spread: int = 2,
        min_corroborating_signals: int = 3,
        watch_roots: tuple[str, ...] = (),
        max_entities_per_scope: int = 256,
        max_alerts: int = 512,
    ) -> None:
        self.window_s = max(60.0, float(window_s))
        self.process_unique_file_threshold = max(2, int(process_unique_file_threshold))
        self.directory_unique_file_threshold = max(2, int(directory_unique_file_threshold))
        self.user_unique_file_threshold = max(2, int(user_unique_file_threshold))
        self.min_directory_spread = max(1, int(min_directory_spread))
        self.min_corroborating_signals = max(1, int(min_corroborating_signals))
        self._watch_roots = tuple(_norm(r) for r in watch_roots if r)
        self.max_entities_per_scope = max(16, int(max_entities_per_scope))

        self._lock = threading.Lock()
        self._by_process: dict[str, _SlidingEntityWindow] = {}
        self._by_tree: dict[str, _SlidingEntityWindow] = {}
        self._by_user: dict[str, _SlidingEntityWindow] = {}
        self._alerts: deque[EvasionAlert] = deque(maxlen=max(16, int(max_alerts)))
        self._active_alert_keys: set[tuple[str, str]] = set()
        self._alert_seq: int = 0

    def _directory_tree_key(self, norm_path: str) -> str:
        for root in self._watch_roots:
            if norm_path == root or norm_path.startswith(root + os.sep):
                return root
        parent = Path(norm_path).parent
        return str(parent.parent if parent.parent != parent else parent)

    def _get_window(
        self, store: dict[str, _SlidingEntityWindow], key: str
    ) -> _SlidingEntityWindow:
        win = store.get(key)
        if win is None:
            if len(store) >= self.max_entities_per_scope:
                oldest_key = min(
                    store.keys(),
                    key=lambda k: store[k].events[-1][0] if store[k].events else 0.0,
                )
                store.pop(oldest_key, None)
            win = _SlidingEntityWindow()
            store[key] = win
        return win

    def _evaluate_scope(
        self,
        scope: str,
        entity_id: str,
        win: _SlidingEntityWindow,
        file_threshold: int,
        ts: float,
    ) -> EvasionAlert | None:
        win.prune(ts - self.window_s)
        stats = win.stats()

        corroborators = (
            stats["high_entropy_unique_files"]
            + stats["extension_changed_files"]
            + stats["copy_encrypt_delete_cycles"]
        )
        slow_spread_hit = (
            stats["unique_files"] >= file_threshold
            and stats["unique_directories"] >= self.min_directory_spread
            and corroborators >= self.min_corroborating_signals
        )
        partial_ced_hit = (
            stats["copy_encrypt_delete_cycles"] >= max(3, self.min_corroborating_signals)
            and stats["high_entropy_unique_files"] >= max(3, self.min_corroborating_signals)
        )

        if not (slow_spread_hit or partial_ced_hit):
            self._active_alert_keys.discard((scope, entity_id))
            return None

        if (scope, entity_id) in self._active_alert_keys:
            return None

        self._active_alert_keys.add((scope, entity_id))
        self._alert_seq += 1
        pattern = "copy_encrypt_delete_pattern" if partial_ced_hit and not slow_spread_hit else "slow_throttled_spread"
        alert = EvasionAlert(
            alert_id=f"lw-{self._alert_seq}",
            detector="long_window_evasion_detector",
            evidence_family="rate_and_fanout_long_window",
            severity="High",
            entity_type=scope,
            entity_id=entity_id,
            reason=(
                f"long-window {pattern} over {self.window_s:.0f}s for {scope} {entity_id}: "
                f"{stats['unique_files']} unique files across {stats['unique_directories']} dirs"
            ),
            detected_ts=ts,
            details={
                "pattern": pattern,
                "window_s": self.window_s,
                **stats,
            },
        )
        self._alerts.append(alert)
        return alert

    def ingest_event(
        self,
        event: CanonicalEvent | dict[str, Any],
        *,
        encrypted_looking: bool = False,
    ) -> list[dict[str, Any]]:
        """Record a file event across process, directory-tree, and user long windows."""
        data = event.to_dict() if isinstance(event, CanonicalEvent) else dict(event)
        event_type = str(data.get("event_type") or "")
        if event_type not in {"file_created", "file_modified", "file_deleted", "file_renamed"}:
            return []

        file_meta = data.get("file") or {}
        raw_path = file_meta.get("path")
        if not raw_path:
            return []

        ts = float(data.get("event_time") or time.time())
        norm_path = _norm(str(raw_path))
        norm_dir = str(Path(norm_path).parent)
        old_path = file_meta.get("old_path")
        ext_changed = False
        if event_type == "file_renamed" and old_path:
            old_ext = Path(str(old_path)).suffix.lower()
            new_ext = str(file_meta.get("extension") or Path(norm_path).suffix).lower()
            ext_changed = bool(new_ext and old_ext != new_ext)

        provenance = data.get("provenance") or {}
        enc_flag = bool(
            encrypted_looking
            or file_meta.get("encrypted_looking")
            or provenance.get("encrypted_looking")
        )

        proc = data.get("process") if isinstance(data.get("process"), dict) else None
        attr_class = str(data.get("attribution_class") or "UNKNOWN")
        proc_id = (
            str(proc.get("process_instance_id") or "")
            if proc and attr_class != "UNKNOWN"
            else ""
        )
        user_id = str(
            (proc.get("username") if proc else None) or data.get("user_id") or ""
        ).strip()
        tree_key = self._directory_tree_key(norm_path)

        new_alerts: list[dict[str, Any]] = []
        with self._lock:
            tree_win = self._get_window(self._by_tree, tree_key)
            tree_win.add(ts, norm_path, norm_dir, event_type, enc_flag, ext_changed)
            a_tree = self._evaluate_scope(
                "directory_tree",
                tree_key,
                tree_win,
                self.directory_unique_file_threshold,
                ts,
            )
            if a_tree is not None:
                new_alerts.append(a_tree.to_dict())

            if proc_id:
                proc_win = self._get_window(self._by_process, proc_id)
                proc_win.add(ts, norm_path, norm_dir, event_type, enc_flag, ext_changed)
                a_proc = self._evaluate_scope(
                    "process",
                    proc_id,
                    proc_win,
                    self.process_unique_file_threshold,
                    ts,
                )
                if a_proc is not None:
                    new_alerts.append(a_proc.to_dict())

            if user_id:
                user_win = self._get_window(self._by_user, user_id)
                user_win.add(ts, norm_path, norm_dir, event_type, enc_flag, ext_changed)
                a_user = self._evaluate_scope(
                    "user",
                    user_id,
                    user_win,
                    self.user_unique_file_threshold,
                    ts,
                )
                if a_user is not None:
                    new_alerts.append(a_user.to_dict())

        return new_alerts

    def alerts(self) -> list[dict[str, Any]]:
        with self._lock:
            return [a.to_dict() for a in self._alerts]

    def summary(self) -> dict[str, Any]:
        with self._lock:
            return {
                "window_s": self.window_s,
                "tracked_processes": len(self._by_process),
                "tracked_directory_trees": len(self._by_tree),
                "tracked_users": len(self._by_user),
                "active_alerts": len(self._active_alert_keys),
                "total_alerts": len(self._alerts),
                "recent_alerts": [a.to_dict() for a in list(self._alerts)[-5:]],
            }
        