"""Canonical binary risk labels and weak stage labels (single source of truth for P-16)."""
from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

import numpy as np
import pandas as pd


STAGE_LABEL_RULE = "hi_ent_frac_w >= 0.5 AND n_w_sum >= P50; Stage 2 = 5 consecutive True bins"


def drop_idle_windows(df: pd.DataFrame) -> tuple[pd.DataFrame, int]:
    """Drop all-zero idle windows so silent startup periods are not mislabeled."""
    active_mask = ~((df["n_w_sum"] == 0) & (df["n_r_sum"] == 0))
    dropped = int((~active_mask).sum())
    return df.loc[active_mask].reset_index(drop=True), dropped


def _first_sustained_run(mask: np.ndarray, consecutive_bins: int) -> int | None:
    run = 0
    for idx, flag in enumerate(mask):
        run = run + 1 if flag else 0
        if run >= consecutive_bins:
            return idx - consecutive_bins + 1
    return None


def assign_labels(
    df: pd.DataFrame,
    consecutive_bins: int = 5,
    exclude_stage_families: Iterable[str] = ("sdelete",),
    p50_threshold: float | None = None,
) -> tuple[pd.DataFrame, float]:
    """Assign risk_label, enc_signal, and weak stage_label (0=Normal, 1=Pre-encryption, 2=Encryption)."""
    out = df.copy()
    excluded = {str(f).lower() for f in exclude_stage_families}
    out["risk_label"] = (out["label_trace"].astype(str).str.lower() == "ransomware").astype("int64")

    # Compute P50 on training ransomware windows when split is present to prevent leakage.
    if p50_threshold is None:
        rw_mask = out["risk_label"] == 1
        if "split" in out.columns:
            train_rw = rw_mask & (out["split"] == "train")
            if train_rw.any():
                rw_mask = train_rw
        p50 = float(out.loc[rw_mask, "n_w_sum"].median()) if rw_mask.any() else 0.0
    else:
        p50 = float(p50_threshold)

    out["enc_signal"] = (out["hi_ent_frac_w"] >= 0.5) & (out["n_w_sum"] >= p50)
    out["enc_signal_plan"] = out["enc_signal"]
    out["stage_label"] = 0
    out["stage_eligible"] = True

    for trace_id, group in out.groupby("trace_id", sort=False):
        idx = group.index
        if int(group["risk_label"].iloc[0]) == 0:
            out.loc[idx, "stage_label"] = 0
            continue
        family = str(group["family"].iloc[0]).lower()
        if family in excluded:
            out.loc[idx, "stage_label"] = -1
            out.loc[idx, "stage_eligible"] = False
            continue
        ordered = group.sort_values("bin")
        onset_pos = _first_sustained_run(ordered["enc_signal"].to_numpy(dtype=bool), consecutive_bins)
        if onset_pos is None:
            out.loc[idx, "stage_label"] = 1
        else:
            stage_vals = np.ones(len(ordered), dtype="int64")
            stage_vals[onset_pos:] = 2
            out.loc[ordered.index, "stage_label"] = stage_vals

    return out, p50


def apply_split_manifest(df: pd.DataFrame, split_manifest_path: Path) -> pd.DataFrame:
    """Attach trace-level train/val/test split labels from split_manifest.csv."""
    manifest = pd.read_csv(split_manifest_path)
    merged = df.drop(columns=["split"], errors="ignore").merge(
        manifest[["trace_id", "split"]].drop_duplicates("trace_id"),
        on="trace_id",
        how="inner",
    )
    return merged
