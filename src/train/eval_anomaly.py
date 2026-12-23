"""Evaluate unsupervised anomaly and temporal lagged baselines against Risk RF (Phase 2)."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier, IsolationForest
from sklearn.metrics import average_precision_score, precision_recall_fscore_support, roc_auc_score

from src.common.config import PROJECT_ROOT
from src.features.feature_builder import FEATURES


def _build_lagged_frame(df: pd.DataFrame, feature_cols: list[str], lags: int = 2) -> pd.DataFrame:
    """Create trace-aligned lagged window features without crossing trace boundaries."""
    parts: list[pd.DataFrame] = []
    for _, grp in df.groupby("trace_id", sort=False):
        ordered = grp.sort_values("bin").copy()
        for lag in range(1, lags + 1):
            shifted = ordered[feature_cols].shift(lag).fillna(0.0)
            shifted.columns = [f"{c}_lag{lag}" for c in feature_cols]
            ordered = pd.concat([ordered, shifted], axis=1)
        parts.append(ordered)
    return pd.concat(parts, ignore_index=True)


def _eval_scores(y_true: np.ndarray, scores: np.ndarray, threshold: float) -> dict[str, Any]:
    preds = (scores >= threshold).astype(int)
    p, r, f1, _ = precision_recall_fscore_support(y_true, preds, average="binary", zero_division=0)
    neg_mask = y_true == 0
    fpr = float((preds[neg_mask] == 1).mean()) if neg_mask.any() else 0.0
    roc = float(roc_auc_score(y_true, scores)) if len(np.unique(y_true)) > 1 else 0.0
    pr = float(average_precision_score(y_true, scores)) if len(np.unique(y_true)) > 1 else 0.0
    return {
        "unit": "per_bin",
        "n_bins": int(len(y_true)),
        "roc_auc": round(roc, 4),
        "pr_auc": round(pr, 4),
        "precision": round(float(p), 4),
        "recall": round(float(r), 4),
        "f1": round(float(f1), 4),
        "fpr": round(fpr, 4),
    }


def evaluate_anomaly_and_temporal(
    ransap_path: Path,
    ransmap_path: Path | None = None,
) -> dict[str, Any]:
    """Compare IsolationForest (unsupervised) and lagged HGB (temporal) vs RF baseline."""
    df = pd.read_parquet(ransap_path)
    train_df = df[df["split"] == "train"]
    val_df = df[df["split"] == "val"]
    test_df = df[df["split"] == "test"]

    # 1. Unsupervised IsolationForest fit strictly on benign training windows.
    benign_train = train_df[train_df["risk_label"] == 0]
    iso = IsolationForest(n_estimators=200, contamination="auto", random_state=42, n_jobs=-1)
    iso.fit(benign_train[FEATURES])

    val_benign_scores = -iso.decision_function(val_df[val_df["risk_label"] == 0][FEATURES])
    iso_thr = float(np.percentile(val_benign_scores, 95))
    test_iso_scores = -iso.decision_function(test_df[FEATURES])

    # 2. Temporal lagged HistGradientBoosting over [t, t-1, t-2] windows.
    lag_df = _build_lagged_frame(df, FEATURES, lags=2)
    lag_cols = FEATURES + [f"{c}_lag{lag}" for lag in (1, 2) for c in FEATURES]
    lag_train = lag_df[lag_df["split"] == "train"]
    lag_test = lag_df[lag_df["split"] == "test"]

    temporal = HistGradientBoostingClassifier(max_iter=150, max_depth=6, random_state=42)
    temporal.fit(lag_train[lag_cols], lag_train["risk_label"].astype(int))
    test_temp_probs = temporal.predict_proba(lag_test[lag_cols])[:, 1]

    report: dict[str, Any] = {
        "ransap_test": {
            "isolation_forest_p95_val": _eval_scores(test_df["risk_label"].to_numpy(dtype=int), test_iso_scores, iso_thr),
            "temporal_lag2_hgb": _eval_scores(lag_test["risk_label"].to_numpy(dtype=int), test_temp_probs, 0.5),
        }
    }

    if ransmap_path is not None and ransmap_path.exists():
        rm_df = pd.read_parquet(ransmap_path)
        orig_rm = rm_df[rm_df["subset"] == "original"].copy()
        if not orig_rm.empty:
            rm_iso_scores = -iso.decision_function(orig_rm[FEATURES])
            rm_lag = _build_lagged_frame(orig_rm, FEATURES, lags=2)
            rm_temp_probs = temporal.predict_proba(rm_lag[lag_cols])[:, 1]
            report["ransmap_original"] = {
                "isolation_forest_p95_val": _eval_scores(orig_rm["risk_label"].to_numpy(dtype=int), rm_iso_scores, iso_thr),
                "temporal_lag2_hgb": _eval_scores(rm_lag["risk_label"].to_numpy(dtype=int), rm_temp_probs, 0.5),
            }

    return report


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate anomaly and temporal baselines.")
    parser.add_argument("--ransap", type=Path, default=PROJECT_ROOT / "data" / "processed" / "features_final.parquet")
    parser.add_argument("--ransmap", type=Path, default=PROJECT_ROOT / "data" / "processed" / "ransmap_features.parquet")
    parser.add_argument("--out", type=Path, default=PROJECT_ROOT / "docs" / "reports" / "eval_anomaly_temporal_report.json")
    args = parser.parse_args()

    report = evaluate_anomaly_and_temporal(args.ransap, args.ransmap)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
