"""Per-process behavioural profiles for AI-EDR investigation (Phase 2, Section 3.2)."""
from __future__ import annotations

import os
import threading
import time
from collections import Counter, deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from src.common.event_schema import CanonicalEvent


def _norm_path(path: str) -> str:
    return os.path.normcase(os.path.abspath(path))


@dataclass
class _ProcessProfileState:
    process_instance_id: str
    pid: int
    create_time: float
    name: str = ""
    exe: str | None = None
    ppid: int | None = None
    parent_instance_id: str | None = None
    username: str | None = None
    signer: str | None = None
    sha256: str | None = None

    first_seen_ts: float = 0.0
    last_seen_ts: float = 0.0
    event_count: int = 0
    write_bytes_total: int = 0
    last_write_rate_bytes_per_s: float = 0.0
    peak_write_rate_bytes_per_s: float = 0.0

    created_count: int = 0
    modified_count: int = 0
    deleted_count: int = 0
    renamed_count: int = 0
    honeypot_hits: int = 0

    overwrite_events_count: int = 0
    extension_changes_count: int = 0
    high_entropy_events: int = 0
    entropy_samples: int = 0
    entropy_shift_sum: float = 0.0
    entropy_shift_count: int = 0
    max_entropy_shift: float | None = None

    attribution_classes: Counter[str] = field(default_factory=Counter)
    file_modify_counts: Counter[str] = field(default_factory=Counter)
    unique_files: set[str] = field(default_factory=set)
    unique_directories: set[str] = field(default_factory=set)
    extensions_seen: set[str] = field(default_factory=set)
    extension_transitions: Counter[str] = field(default_factory=Counter)
    recent_event_times: deque[float] = field(default_factory=lambda: deque(maxlen=512))
    recent_rename_times: deque[float] = field(default_factory=lambda: deque(maxlen=512))
    inter_event_intervals: deque[float] = field(default_factory=lambda: deque(maxlen=256))
    dir_created_high_ent: Counter[str] = field(default_factory=Counter)
    dir_deleted_after_create: Counter[str] = field(default_factory=Counter)
    copy_encrypt_delete_signals: int = 0


class ProcessProfileTracker:
    """Tracks bounded per-process behavioural profiles keyed by process_instance_id.

    Honors Blueprint Sections 3.2, 5.4, and 7.1:
    - Keyed by stable (pid, create_time) identity to prevent PID-reuse contamination.
    - Tracks write volume, file count, rename rate, entropy shifts (None when
      before-state is unavailable), extension changes, directory fan-out,
      overwrite behaviour, and temporal patterns.
    - Preserves attribution honesty: profiles backed only by TEMPORAL events
      never claim causal attribution.
    """

    def __init__(
        self,
        max_profiles: int = 256,
        max_files_per_profile: int = 2048,
        recent_window_s: float = 60.0,
    ) -> None:
        self.max_profiles = max(1, int(max_profiles))
        self.max_files_per_profile = max(16, int(max_files_per_profile))
        self.recent_window_s = max(1.0, float(recent_window_s))

        self._lock = threading.Lock()
        self._profiles: dict[str, _ProcessProfileState] = {}
        self._unattributed_events: int = 0
        self._evicted_profiles: int = 0

    @staticmethod
    def _extract_event_dict(event: CanonicalEvent | dict[str, Any]) -> dict[str, Any]:
        if isinstance(event, CanonicalEvent):
            return event.to_dict()
        return dict(event)

    def _evict_if_needed(self) -> None:
        while len(self._profiles) >= self.max_profiles:
            # Prefer evicting the stalest profile with no honeypot hits.
            victim_key = min(
                self._profiles.keys(),
                key=lambda key: (
                    self._profiles[key].honeypot_hits > 0,
                    self._profiles[key].last_seen_ts,
                ),
            )
            self._profiles.pop(victim_key, None)
            self._evicted_profiles += 1

    def _get_or_create(
        self, proc: dict[str, Any], ts: float
    ) -> _ProcessProfileState | None:
        instance_id = str(proc.get("process_instance_id") or "").strip()
        if not instance_id:
            pid = proc.get("pid")
            create_time = proc.get("create_time")
            if pid is None or create_time is None:
                return None
            instance_id = f"{int(pid)}:{float(create_time):.6f}"

        profile = self._profiles.get(instance_id)
        if profile is None:
            self._evict_if_needed()
            profile = _ProcessProfileState(
                process_instance_id=instance_id,
                pid=int(proc.get("pid", 0)),
                create_time=float(proc.get("create_time", 0.0)),
                name=str(proc.get("name") or ""),
                exe=proc.get("exe"),
                ppid=proc.get("ppid"),
                parent_instance_id=proc.get("parent_instance_id"),
                username=proc.get("username"),
                signer=proc.get("signer"),
                sha256=proc.get("sha256"),
                first_seen_ts=ts,
                last_seen_ts=ts,
            )
            self._profiles[instance_id] = profile
        else:
            # Enrich identity metadata if newer events supply missing fields.
            if not profile.name and proc.get("name"):
                profile.name = str(proc["name"])
            if not profile.exe and proc.get("exe"):
                profile.exe = str(proc["exe"])
            if profile.parent_instance_id is None and proc.get("parent_instance_id"):
                profile.parent_instance_id = str(proc["parent_instance_id"])
            if not profile.username and proc.get("username"):
                profile.username = str(proc["username"])
            if not profile.signer and proc.get("signer"):
                profile.signer = str(proc["signer"])
            if not profile.sha256 and proc.get("sha256"):
                profile.sha256 = str(proc["sha256"])

        return profile

    def ingest_event(
        self,
        event: CanonicalEvent | dict[str, Any],
        *,
        entropy_before: float | None = None,
        entropy_after: float | None = None,
        encrypted_looking: bool | None = None,
        write_bytes: int | None = None,
        write_rate_bytes_per_s: float | None = None,
    ) -> str | None:
        """Update the matching process profile from a CanonicalEvent.

        Returns the updated process_instance_id, or None if unattributed.
        """
        data = self._extract_event_dict(event)
        proc = data.get("process")
        ts = float(data.get("event_time") or time.time())
        attr_class = str(data.get("attribution_class") or "UNKNOWN")

        if not isinstance(proc, dict) or attr_class == "UNKNOWN":
            with self._lock:
                self._unattributed_events += 1
            return None

        with self._lock:
            profile = self._get_or_create(proc, ts)
            if profile is None:
                self._unattributed_events += 1
                return None

            if profile.event_count > 0 and ts >= profile.last_seen_ts:
                profile.inter_event_intervals.append(ts - profile.last_seen_ts)
            if profile.first_seen_ts == 0.0 or ts < profile.first_seen_ts:
                profile.first_seen_ts = ts
            if ts > profile.last_seen_ts:
                profile.last_seen_ts = ts

            profile.event_count += 1
            profile.attribution_classes[attr_class] += 1
            profile.recent_event_times.append(ts)

            provenance = data.get("provenance") or {}
            file_meta = data.get("file") or {}
            event_type = str(data.get("event_type") or "")

            # Write volume & rate
            wb = write_bytes
            if wb is None:
                wb = provenance.get("write_bytes", proc.get("write_bytes"))
            if wb is not None:
                wb_int = max(0, int(wb))
                profile.write_bytes_total += wb_int

            wr = write_rate_bytes_per_s
            if wr is None:
                wr = provenance.get(
                    "write_rate_bytes_per_s", proc.get("write_rate_bytes_per_s")
                )
            if wr is not None:
                wr_float = max(0.0, float(wr))
                profile.last_write_rate_bytes_per_s = wr_float
                if wr_float > profile.peak_write_rate_bytes_per_s:
                    profile.peak_write_rate_bytes_per_s = wr_float

            # File, directory, rename, overwrite, and extension tracking
            raw_path = file_meta.get("path")
            old_path = file_meta.get("old_path")
            norm_dir: str | None = None
            if raw_path:
                norm_p = _norm_path(str(raw_path))
                norm_dir = str(Path(norm_p).parent)
                if len(profile.unique_files) < self.max_files_per_profile:
                    profile.unique_files.add(norm_p)
                if len(profile.unique_directories) < self.max_files_per_profile:
                    profile.unique_directories.add(norm_dir)

                ext = str(file_meta.get("extension") or Path(raw_path).suffix).lower()
                if ext:
                    profile.extensions_seen.add(ext)

                if event_type == "file_created":
                    profile.created_count += 1
                elif event_type == "file_modified":
                    profile.modified_count += 1
                    if len(profile.file_modify_counts) < self.max_files_per_profile or norm_p in profile.file_modify_counts:
                        profile.file_modify_counts[norm_p] += 1
                        if profile.file_modify_counts[norm_p] >= 2:
                            profile.overwrite_events_count += 1
                elif event_type == "file_deleted":
                    profile.deleted_count += 1
                    if norm_dir and profile.dir_created_high_ent.get(norm_dir, 0) > 0:
                        profile.dir_deleted_after_create[norm_dir] += 1
                        profile.copy_encrypt_delete_signals += 1
                elif event_type == "file_renamed":
                    profile.renamed_count += 1
                    profile.recent_rename_times.append(ts)
                    if old_path:
                        old_ext = Path(str(old_path)).suffix.lower()
                        if ext and old_ext != ext:
                            profile.extension_changes_count += 1
                            profile.extension_transitions[f"{old_ext or '<none>'}->{ext}"] += 1

            if event_type == "honeypot_touched" or file_meta.get("is_honeypot"):
                profile.honeypot_hits += 1

            # Entropy shifts: only compute delta when both before and after are observed.
            ent_before = (
                entropy_before
                if entropy_before is not None
                else file_meta.get("entropy_before", provenance.get("entropy_before"))
            )
            ent_after = (
                entropy_after
                if entropy_after is not None
                else file_meta.get("entropy_after", provenance.get("entropy_after"))
            )
            enc_flag = (
                encrypted_looking
                if encrypted_looking is not None
                else file_meta.get("encrypted_looking", provenance.get("encrypted_looking"))
            )

            if ent_after is not None:
                profile.entropy_samples += 1
                if ent_before is not None:
                    delta = float(ent_after) - float(ent_before)
                    profile.entropy_shift_sum += delta
                    profile.entropy_shift_count += 1
                    if profile.max_entropy_shift is None or delta > profile.max_entropy_shift:
                        profile.max_entropy_shift = delta

            if enc_flag:
                profile.high_entropy_events += 1
                if norm_dir and event_type in {"file_created", "file_modified"}:
                    profile.dir_created_high_ent[norm_dir] += 1

            return profile.process_instance_id

    def _serialize(self, profile: _ProcessProfileState, now: float) -> dict[str, Any]:
        cutoff = now - self.recent_window_s
        recent_events = sum(1 for t in profile.recent_event_times if t >= cutoff)
        recent_renames = sum(1 for t in profile.recent_rename_times if t >= cutoff)
        span = max(0.0, profile.last_seen_ts - profile.first_seen_ts)
        effective_window = min(self.recent_window_s, max(1.0, span))

        has_direct = profile.attribution_classes.get("DIRECT_OS", 0) > 0
        has_injection = profile.attribution_classes.get("INJECTION_SUSPECTED", 0) > 0
        if has_injection:
            primary_class = "INJECTION_SUSPECTED"
            display_label = f"INJECTION_SUSPECTED ({profile.name} #{profile.pid})"
        elif has_direct:
            primary_class = "DIRECT_OS"
            display_label = f"{profile.name} ({profile.process_instance_id})"
        elif profile.attribution_classes.get("REMOTE_SHARE", 0) > 0:
            primary_class = "REMOTE_SHARE"
            display_label = f"REMOTE_SHARE ({profile.name or 'smb'})"
        else:
            primary_class = "TEMPORAL"
            display_label = "attribution unavailable"

        mean_entropy_shift = (
            round(profile.entropy_shift_sum / profile.entropy_shift_count, 4)
            if profile.entropy_shift_count > 0
            else None
        )
        mean_inter_event_s = (
            round(
                sum(profile.inter_event_intervals) / len(profile.inter_event_intervals),
                4,
            )
            if profile.inter_event_intervals
            else None
        )
        total_file_ops = (
            profile.created_count
            + profile.modified_count
            + profile.deleted_count
            + profile.renamed_count
        )
        overwritten_files = sum(
            1 for count in profile.file_modify_counts.values() if count >= 2
        )

        # Heuristic behavioural suspicion index (corroborating signal, never standalone verdict)
        behaviour_score = min(
            100.0,
            profile.honeypot_hits * 40.0
            + profile.high_entropy_events * 8.0
            + profile.extension_changes_count * 6.0
            + len(profile.unique_directories) * 3.0
            + profile.overwrite_events_count * 4.0
            + profile.copy_encrypt_delete_signals * 12.0
            + (25.0 if has_injection else 0.0),
        )

        return {
            "process_instance_id": profile.process_instance_id,
            "pid": profile.pid,
            "create_time": profile.create_time,
            "name": profile.name,
            "exe": profile.exe,
            "ppid": profile.ppid,
            "parent_instance_id": profile.parent_instance_id,
            "username": profile.username,
            "signer": profile.signer,
            "sha256": profile.sha256,
            "primary_attribution_class": primary_class,
            "has_direct_attribution": has_direct,
            "display_label": display_label,
            "attribution_classes": dict(profile.attribution_classes),
            "write_volume": {
                "write_bytes_total": profile.write_bytes_total,
                "last_write_rate_bytes_per_s": round(profile.last_write_rate_bytes_per_s, 2),
                "peak_write_rate_bytes_per_s": round(profile.peak_write_rate_bytes_per_s, 2),
            },
            "file_activity": {
                "unique_files_count": len(profile.unique_files),
                "total_file_ops": total_file_ops,
                "created": profile.created_count,
                "modified": profile.modified_count,
                "deleted": profile.deleted_count,
                "renamed": profile.renamed_count,
                "honeypot_hits": profile.honeypot_hits,
                "rename_rate_per_s": round(recent_renames / effective_window, 4),
                "rename_ratio": round(profile.renamed_count / total_file_ops, 4)
                if total_file_ops
                else 0.0,
            },
            "entropy_profile": {
                "samples": profile.entropy_samples,
                "high_entropy_events": profile.high_entropy_events,
                "shift_pairs_observed": profile.entropy_shift_count,
                "mean_entropy_shift": mean_entropy_shift,
                "max_entropy_shift": round(profile.max_entropy_shift, 4)
                if profile.max_entropy_shift is not None
                else None,
            },
            "extension_profile": {
                "unique_extensions": sorted(profile.extensions_seen),
                "extension_changes_count": profile.extension_changes_count,
                "top_transitions": dict(profile.extension_transitions.most_common(5)),
            },
            "directory_fan_out": {
                "unique_directories_count": len(profile.unique_directories),
                "directories_sample": sorted(profile.unique_directories)[:10],
            },
            "overwrite_behaviour": {
                "overwrite_events_count": profile.overwrite_events_count,
                "overwritten_files_count": overwritten_files,
                "copy_encrypt_delete_signals": profile.copy_encrypt_delete_signals,
            },
            "temporal_pattern": {
                "first_seen_ts": profile.first_seen_ts,
                "last_seen_ts": profile.last_seen_ts,
                "active_span_s": round(span, 3),
                "event_count": profile.event_count,
                "recent_events_per_s": round(recent_events / effective_window, 4),
                "mean_inter_event_s": mean_inter_event_s,
            },
            "behaviour_score": round(behaviour_score, 2),
        }

    def get_profile(
        self, process_instance_id: str, now: float | None = None
    ) -> dict[str, Any] | None:
        ts = time.time() if now is None else float(now)
        with self._lock:
            profile = self._profiles.get(process_instance_id)
            if profile is None:
                return None
            return self._serialize(profile, ts)

    def top_profiles(
        self, limit: int = 10, now: float | None = None
    ) -> list[dict[str, Any]]:
        ts = time.time() if now is None else float(now)
        with self._lock:
            serialized = [self._serialize(p, ts) for p in self._profiles.values()]
        serialized.sort(
            key=lambda item: (
                item["behaviour_score"],
                item["file_activity"]["unique_files_count"],
                item["write_volume"]["write_bytes_total"],
            ),
            reverse=True,
        )
        return serialized[: max(1, int(limit))]

    def summary(self, now: float | None = None) -> dict[str, Any]:
        ts = time.time() if now is None else float(now)
        with self._lock:
            count = len(self._profiles)
            unattributed = self._unattributed_events
            evicted = self._evicted_profiles
        return {
            "tracked_profiles": count,
            "max_profiles": self.max_profiles,
            "unattributed_events": unattributed,
            "evicted_profiles": evicted,
            "top_profiles": self.top_profiles(limit=5, now=ts),
        }