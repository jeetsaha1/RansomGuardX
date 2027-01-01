"""Cross-host fleet analytics feature extraction (Phase 5, Member 1)."""
from __future__ import annotations

from collections import Counter
from collections.abc import Mapping, Sequence
from typing import Any

import numpy as np


FLEET_FEATURE_SCHEMA_VERSION = "1.0.0"

FLEET_FEATURES: list[str] = [
    "active_hosts",
    "elevated_host_count",
    "elevated_host_fraction",
    "critical_host_count",
    "mean_host_risk",
    "max_host_risk",
    "fleet_entropy_surge_hosts",
    "rapid_trajectory_hosts",
    "shared_new_extension_hosts",
    "propagation_velocity_hosts_per_min",
    "coordinated_outbreak_score",
]


def compute_fleet_features(
    host_windows: Sequence[Mapping[str, Any]],
    min_window_s: float = 1.0,
) -> dict[str, float]:
    """
    Aggregate latest per-host risk & signal snapshots into fleet-wide outbreak features.
    Designed for Phase 5 multi-host ingestion without modifying per-host detection paths.
    """
    latest_by_host: dict[str, Mapping[str, Any]] = {}
    for idx, win in enumerate(host_windows):
        host = str(win.get("host_id") or win.get("endpoint_id") or win.get("entity") or f"host_{idx}")
        prev = latest_by_host.get(host)
        if prev is None or float(win.get("ts", 0.0)) >= float(prev.get("ts", 0.0)):
            latest_by_host[host] = win

    n_hosts = len(latest_by_host)
    if n_hosts == 0:
        return {name: 0.0 for name in FLEET_FEATURES}

    risks: list[float] = []
    elevated_ts: list[float] = []
    critical_count = 0
    entropy_surge_hosts = 0
    rapid_hosts = 0
    ext_counter: Counter[str] = Counter()

    for win in latest_by_host.values():
        risk = float(win.get("risk", 0.0))
        state = str(win.get("state", "Normal"))
        traj = str(win.get("trajectory", "Stable"))
        signals = win.get("signals") if isinstance(win.get("signals"), Mapping) else {}
        risks.append(risk)

        is_elevated = state in {"High", "Critical"} or risk >= 60.0
        if is_elevated:
            elevated_ts.append(float(win.get("ts", 0.0)))
        if state == "Critical" or risk >= 80.0:
            critical_count += 1
        if traj == "Rapid":
            rapid_hosts += 1

        hi_ent = float(win.get("hi_ent_frac_w", 0.0))
        enc_per_s = float(signals.get("encrypted_looking_per_s", 0.0))
        if hi_ent >= 0.5 or enc_per_s > 0.0:
            entropy_surge_hosts += 1

        seen_exts = win.get("observed_extensions") or signals.get("new_extensions") or []
        if isinstance(seen_exts, (list, tuple, set)):
            for ext in {str(e).lower() for e in seen_exts if e}:
                ext_counter[ext] += 1

    elevated_count = len(elevated_ts)
    elevated_fraction = elevated_count / float(n_hosts)
    shared_ext_hosts = max((cnt for cnt in ext_counter.values() if cnt >= 2), default=0)

    if elevated_count >= 2:
        span_s = max(float(min_window_s), max(elevated_ts) - min(elevated_ts))
        velocity = (elevated_count / span_s) * 60.0
    else:
        velocity = 0.0

    mean_risk = float(np.mean(risks))
    max_risk = float(np.max(risks))
    ext_fraction = shared_ext_hosts / float(n_hosts)
    entropy_fraction = entropy_surge_hosts / float(n_hosts)
    rapid_fraction = rapid_hosts / float(n_hosts)

    coordinated_score = min(
        100.0,
        100.0 * (
            0.40 * elevated_fraction
            + 0.25 * entropy_fraction
            + 0.20 * rapid_fraction
            + 0.15 * ext_fraction
        ),
    )

    return {
        "active_hosts": float(n_hosts),
        "elevated_host_count": float(elevated_count),
        "elevated_host_fraction": round(float(elevated_fraction), 4),
        "critical_host_count": float(critical_count),
        "mean_host_risk": round(mean_risk, 4),
        "max_host_risk": round(max_risk, 4),
        "fleet_entropy_surge_hosts": float(entropy_surge_hosts),
        "rapid_trajectory_hosts": float(rapid_hosts),
        "shared_new_extension_hosts": float(shared_ext_hosts),
        "propagation_velocity_hosts_per_min": round(float(velocity), 4),
        "coordinated_outbreak_score": round(float(coordinated_score), 4),
    }
