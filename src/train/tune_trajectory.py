"""Tune trajectory slope thresholds on validation traces."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd

from src.common.config import PROJECT_ROOT, load_config
from src.train.train_stage import _compute_ema_and_slope


def tune_trajectory_thresholds(
    df: pd.DataFrame,
    cfg: dict[str, Any],
    models_dir: Path,
) -> dict[str, float]:
    """Derive increasing_slope (95th pct benign val) and rapid_slope (first 30s High rw val)."""
    risk_bundle = joblib.load(models_dir / "risk_rf.joblib")
    feature_cols = list(risk_bundle["features"])
    cal_model = risk_bundle["cal"]

    val_df = df[df["split"] == "val"].copy()
    if val_df.empty:
        raise ValueError("Validation split is empty")

    alpha = float(cfg["risk"]["ema_alpha"])
    slope_window = int(cfg["trajectory"]["slope_window"])
    high_thr = float(cfg["risk"]["states"]["high"])

    enriched = _compute_ema_and_slope(val_df, cal_model, feature_cols, alpha, slope_window)
    benign_slopes = enriched[enriched["risk_label"] == 0]["risk_slope"].to_numpy()
    increasing = float(np.percentile(benign_slopes, 95)) if len(benign_slopes) else 1.0

    rw_high_slopes: list[float] = []
    for _, group in enriched[enriched["risk_label"] == 1].groupby("trace_id", sort=False):
        ordered = group.sort_values("bin")
        high_rows = ordered[ordered["risk_ema"] >= high_thr].head(30)
        if not high_rows.empty:
            rw_high_slopes.extend(high_rows["risk_slope"].tolist())
    rapid = float(np.median(rw_high_slopes)) if rw_high_slopes else 4.0

    return {
        "increasing_slope": round(max(increasing, 0.1), 4),
        "rapid_slope": round(max(rapid, increasing + 0.5), 4),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Tune trajectory thresholds on validation split.")
    parser.add_argument("--data", type=Path, default=PROJECT_ROOT / "data" / "processed" / "features_final.parquet")
    parser.add_argument("--models-dir", type=Path, default=PROJECT_ROOT / "models")
    parser.add_argument("--config", type=Path, default=None)
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args()

    cfg = load_config(args.config)
    df = pd.read_parquet(args.data)
    thresholds = tune_trajectory_thresholds(df, cfg, args.models_dir)
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(thresholds, indent=2), encoding="utf-8")
    print("Validation trajectory thresholds:", json.dumps(thresholds))


if __name__ == "__main__":
    main()
