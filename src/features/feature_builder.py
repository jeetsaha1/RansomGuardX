"""Shared streaming feature builder used by both training/evaluation and runtime replay."""
from __future__ import annotations

from collections import deque
from collections.abc import Mapping
from typing import Any

import numpy as np


FEATURE_SCHEMA_VERSION = "1.0.0"

FEATURES: list[str] = [
    "n_r_sum",
    "n_w_sum",
    "bytes_w_sum",
    "w_r_ratio",
    "ent_mean_w",
    "ent_max_w",
    "hi_ent_frac_w",
    "overwrite_mean",
    "uniq_w_sum",
    "top_region_mean",
    "seq_mean",
    "d_nw_rate",
    "d_hi_ent",
    "d_overwrite",
]

ENTROPY_FEATURES: list[str] = [
    "ent_mean_w",
    "ent_max_w",
    "hi_ent_frac_w",
    "d_hi_ent",
]

SURVIVING_LIVE_FEATURES: list[str] = [
    "n_w_sum",
    "bytes_w_sum",
    "ent_mean_w",
    "ent_max_w",
    "hi_ent_frac_w",
    "d_nw_rate",
    "d_hi_ent",
]


def live_events_to_bin(
    write_events: list[Mapping[str, Any]],
    hi_entropy_threshold: float = 7.0,
) -> dict[str, float]:
    """Convert normalized live write events ({bytes, entropy}) into a FeatureBuilder bin."""
    if not write_events:
        return {
            "n_r": 0.0, "n_w": 0.0, "bytes_w": 0.0,
            "ent_mean": 0.0, "ent_max": 0.0, "hi_ent_frac": 0.0,
            "overwrite": 0.0, "uniq_w": 0.0, "top_region": 0.0, "seq": 0.0,
        }
    entropies = [float(ev.get("entropy", 0.0)) for ev in write_events]
    bytes_total = float(sum(int(ev.get("bytes", 0)) for ev in write_events))
    hi_frac = float(sum(1 for e in entropies if e >= float(hi_entropy_threshold)) / len(entropies))
    return {
        "n_r": 0.0,
        "n_w": float(len(write_events)),
        "bytes_w": bytes_total,
        "ent_mean": float(np.mean(entropies)),
        "ent_max": float(max(entropies)),
        "hi_ent_frac": hi_frac,
        "overwrite": 0.0,
        "uniq_w": 0.0,
        "top_region": 0.0,
        "seq": 0.0,
    }


def extract_surviving_features(feature_row: Mapping[str, float]) -> dict[str, float]:
    """Project a full feature row onto the surviving live-feasible subset (RGX-F1)."""
    return {name: float(feature_row[name]) for name in SURVIVING_LIVE_FEATURES}


class FeatureBuilder:
    """Rolling-window streaming feature extractor over 1-second I/O bins."""

    def __init__(self, window: int = 10) -> None:
        if window < 2 or window % 2 != 0:
            raise ValueError("window must be an even integer >= 2")
        self.window = int(window)
        self.buf: deque[dict[str, float]] = deque(maxlen=self.window)

    def reset(self) -> None:
        self.buf.clear()

    def push(self, bin_record: Mapping[str, Any]) -> dict[str, float] | None:
        """Append one 1-second bin and return the 14-feature dict once warm."""
        self.buf.append({
            "n_r": float(bin_record.get("n_r", 0.0)),
            "n_w": float(bin_record.get("n_w", 0.0)),
            "bytes_w": float(bin_record.get("bytes_w", 0.0)),
            "ent_mean": float(bin_record.get("ent_mean", 0.0)),
            "ent_max": float(bin_record.get("ent_max", 0.0)),
            "hi_ent_frac": float(bin_record.get("hi_ent_frac", 0.0)),
            "overwrite": float(bin_record.get("overwrite", 0.0)),
            "uniq_w": float(bin_record.get("uniq_w", 0.0)),
            "top_region": float(bin_record.get("top_region", 0.0)),
            "seq": float(bin_record.get("seq", 0.0)),
        })
        if len(self.buf) < self.window:
            return None

        items = list(self.buf)
        half = self.window // 2
        first, last = items[:half], items[half:]

        n_r_sum = float(sum(x["n_r"] for x in items))
        n_w_sum = float(sum(x["n_w"] for x in items))
        bytes_w_sum = float(sum(x["bytes_w"] for x in items))
        w_tot = max(n_w_sum, 1.0)

        # Weight write-derived metrics by per-bin write count so quiet bins do not dilute bursts.
        def weighted_mean(key: str) -> float:
            return float(sum(x[key] * x["n_w"] for x in items) / w_tot)

        return {
            "n_r_sum": n_r_sum,
            "n_w_sum": n_w_sum,
            "bytes_w_sum": bytes_w_sum,
            "w_r_ratio": float(n_w_sum / (n_r_sum + 1.0)),
            "ent_mean_w": weighted_mean("ent_mean"),
            "ent_max_w": float(max(x["ent_max"] for x in items)),
            "hi_ent_frac_w": weighted_mean("hi_ent_frac"),
            "overwrite_mean": weighted_mean("overwrite"),
            "uniq_w_sum": float(sum(x["uniq_w"] for x in items)),
            "top_region_mean": weighted_mean("top_region"),
            "seq_mean": weighted_mean("seq"),
            "d_nw_rate": float(np.mean([x["n_w"] for x in last]) - np.mean([x["n_w"] for x in first])),
            "d_hi_ent": float(np.mean([x["hi_ent_frac"] for x in last]) - np.mean([x["hi_ent_frac"] for x in first])),
            "d_overwrite": float(np.mean([x["overwrite"] for x in last]) - np.mean([x["overwrite"] for x in first])),
        }
