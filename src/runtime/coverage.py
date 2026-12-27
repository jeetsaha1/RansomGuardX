"""Per-endpoint coverage inventory of monitored vs. unmonitored locations (RGX-T4)."""
from __future__ import annotations

import os
import time
from pathlib import Path
from typing import Any

from src.runtime.attribution import is_remote_share_path

CLOUD_SYNC_DIR_NAMES = (
    "OneDrive",
    "OneDrive - Personal",
    "Dropbox",
    "Google Drive",
    "My Drive",
    "iCloudDrive",
    "Box",
)


def _norm(path: str | Path) -> str:
    return os.path.normcase(os.path.abspath(os.fspath(path)))


def _is_covered_by(candidate: str, monitored_roots: list[str]) -> bool:
    norm_cand = _norm(candidate)
    for root in monitored_roots:
        if norm_cand == root or norm_cand.startswith(root + os.sep):
            return True
    return False


def _classify_partition(part: Any) -> str:
    opts = str(getattr(part, "opts", "") or "").lower()
    fstype = str(getattr(part, "fstype", "") or "").lower()
    device = str(getattr(part, "device", "") or "")
    mountpoint = str(getattr(part, "mountpoint", "") or "")

    if (
        is_remote_share_path(device)
        or is_remote_share_path(mountpoint)
        or any(tok in opts for tok in ("remote", "network"))
        or fstype in {"cifs", "smb", "smbfs", "nfs", "nfs4", "webdav", "fuse.sshfs"}
    ):
        return "network_share"
    if "removable" in opts or "cdrom" in opts:
        return "removable_drive"
    return "local_path"


def _classify_watch_path(path: Path) -> str:
    if is_remote_share_path(str(path)):
        return "network_share"
    parts_lower = {p.lower() for p in path.parts}
    for name in CLOUD_SYNC_DIR_NAMES:
        if name.lower() in parts_lower:
            return "cloud_sync"
    return "local_path"


def build_coverage_inventory(
    watch_paths: list[str | Path],
    psutil_module: Any | None = None,
    home_dir: str | Path | None = None,
    extra_cloud_sync_paths: list[str | Path] | None = None,
    extra_network_shares: list[str | Path] | None = None,
) -> dict[str, Any]:
    """Build a per-endpoint coverage inventory (Blueprint Section 21.4 / RGX-T4)."""
    monitored: list[dict[str, Any]] = []
    unmonitored: list[dict[str, Any]] = []
    active_monitored_roots: list[str] = []
    seen_entries: set[tuple[str, str]] = set()

    # 1. Configured watch paths.
    for raw in watch_paths:
        path = Path(raw).expanduser()
        category = _classify_watch_path(path)
        norm_path = _norm(path)
        playbook_actions = ["sync_pause"] if category == "cloud_sync" else []

        if path.exists() and path.is_dir():
            active_monitored_roots.append(norm_path)
            seen_entries.add((norm_path, category))
            monitored.append(
                {
                    "path": str(path),
                    "category": category,
                    "monitored": True,
                    "reason": "configured_watch_path",
                    "playbook_actions": playbook_actions,
                }
            )
        else:
            seen_entries.add((norm_path, category))
            reason = (
                "configured_path_not_a_directory"
                if path.exists()
                else "configured_path_missing"
            )
            unmonitored.append(
                {
                    "path": str(path),
                    "category": category,
                    "monitored": False,
                    "reason": reason,
                    "risk": "visible_coverage_gap",
                    "playbook_actions": playbook_actions,
                }
            )

    # 2. Cloud-sync folders on the endpoint.
    base_home = Path(home_dir).expanduser() if home_dir is not None else Path.home()
    cloud_candidates: list[Path] = []
    if base_home.exists():
        for name in CLOUD_SYNC_DIR_NAMES:
            candidate = base_home / name
            if candidate.exists() and candidate.is_dir():
                cloud_candidates.append(candidate)
    for extra in extra_cloud_sync_paths or ():
        cand = Path(extra).expanduser()
        if cand.exists() and cand.is_dir():
            cloud_candidates.append(cand)

    for cloud_path in cloud_candidates:
        norm_cloud = _norm(cloud_path)
        if (norm_cloud, "cloud_sync") in seen_entries:
            continue
        seen_entries.add((norm_cloud, "cloud_sync"))
        if _is_covered_by(norm_cloud, active_monitored_roots):
            monitored.append(
                {
                    "path": str(cloud_path),
                    "category": "cloud_sync",
                    "monitored": True,
                    "reason": "covered_by_configured_watch_path",
                    "playbook_actions": ["sync_pause"],
                }
            )
        else:
            unmonitored.append(
                {
                    "path": str(cloud_path),
                    "category": "cloud_sync",
                    "monitored": False,
                    "reason": "cloud_sync_folder_not_in_watch_paths",
                    "risk": "visible_coverage_gap",
                    "playbook_actions": ["sync_pause"],
                }
            )

    # 3. Explicit network shares (if configured/known).
    for share in extra_network_shares or ():
        share_str = str(share)
        norm_share = _norm(share_str)
        if (norm_share, "network_share") in seen_entries:
            continue
        seen_entries.add((norm_share, "network_share"))
        if _is_covered_by(norm_share, active_monitored_roots):
            monitored.append(
                {
                    "path": share_str,
                    "category": "network_share",
                    "monitored": True,
                    "reason": "covered_by_configured_watch_path",
                    "playbook_actions": ["share_session_containment"],
                }
            )
        else:
            unmonitored.append(
                {
                    "path": share_str,
                    "category": "network_share",
                    "monitored": False,
                    "reason": "network_share_not_in_watch_paths",
                    "risk": "visible_coverage_gap",
                    "playbook_actions": ["share_session_containment"],
                }
            )

    # 4. Mounted local, removable, and network volumes from OS partitions.
    partition_error: str | None = None
    if psutil_module is not None:
        try:
            partitions = psutil_module.disk_partitions(all=True)
        except Exception as exc:
            partitions = []
            partition_error = str(exc)

        for part in partitions:
            mountpoint = str(getattr(part, "mountpoint", "") or "")
            if not mountpoint:
                continue
            category = _classify_partition(part)
            norm_mount = _norm(mountpoint)
            if (norm_mount, category) in seen_entries:
                continue
            seen_entries.add((norm_mount, category))

            # A volume is fully monitored only if the volume root itself is watched.
            if _is_covered_by(norm_mount, active_monitored_roots):
                monitored.append(
                    {
                        "path": mountpoint,
                        "category": category,
                        "monitored": True,
                        "reason": "volume_root_monitored",
                        "fstype": str(getattr(part, "fstype", "") or ""),
                        "playbook_actions": (
                            ["share_session_containment"]
                            if category == "network_share"
                            else []
                        ),
                    }
                )
            else:
                has_watched_subpath = any(
                    root.startswith(norm_mount.rstrip(os.sep) + os.sep)
                    for root in active_monitored_roots
                )
                reason = (
                    "only_configured_subpaths_monitored"
                    if has_watched_subpath
                    else f"{category}_not_in_watch_paths"
                )
                unmonitored.append(
                    {
                        "path": mountpoint,
                        "category": category,
                        "monitored": False,
                        "reason": reason,
                        "fstype": str(getattr(part, "fstype", "") or ""),
                        "risk": "visible_coverage_gap",
                        "playbook_actions": (
                            ["share_session_containment"]
                            if category == "network_share"
                            else []
                        ),
                    }
                )

    categories = ("local_path", "network_share", "removable_drive", "cloud_sync")
    by_category = {
        cat: {
            "monitored": sum(1 for item in monitored if item["category"] == cat),
            "unmonitored": sum(1 for item in unmonitored if item["category"] == cat),
        }
        for cat in categories
    }

    return {
        "schema_version": "1.0",
        "generated_ts": time.time(),
        "scope_statement": (
            "Detection claims apply only to monitored locations listed in this "
            "inventory; unmonitored locations represent visible blind spots."
        ),
        "has_unmonitored_risk": len(unmonitored) > 0,
        "summary": {
            "monitored_count": len(monitored),
            "unmonitored_count": len(unmonitored),
            "by_category": by_category,
            "partition_inspection_error": partition_error,
        },
        "monitored": monitored,
        "unmonitored": unmonitored,
    }