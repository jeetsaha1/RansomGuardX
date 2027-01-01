"""Per-deployment prior-shift recalibration (RGX-M1) and controlled analyst-feedback evaluation (Phase 3)."""
from __future__ import annotations

import argparse
import json
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
from sklearn.metrics import brier_score_loss, confusion_matrix, precision_recall_fscore_support

from src.common.config import PROJECT_ROOT
from src.common.models import ModelBundle
from src.train.evaluate import prior_shift_precision


def adjust_prior_odds(
    probs: Sequence[float] | np.ndarray,
    source_prevalence: float = 0.5,
    target_prevalence: float = 0.001,
) -> np.ndarray:
    """Shift binary probabilities from corpus prevalence to deployment prevalence using Bayes odds."""
    if not (0.0 < source_prevalence < 1.0) or not (0.0 < target_prevalence < 1.0):
        raise ValueError("Prevalences must lie strictly in (0, 1)")
    p = np.clip(np.asarray(probs, dtype=float), 1e-6, 1.0 - 1e-6)
    src_odds = source_prevalence / (1.0 - source_prevalence)
    tgt_odds = target_prevalence / (1.0 - target_prevalence)
    ratio = tgt_odds / src_odds
    numerator = p * ratio
    return numerator / (numerator + (1.0 - p))


def recalibrate_for_deployment(
    probs: Sequence[float] | np.ndarray,
    y_true: Sequence[int] | np.ndarray,
    source_prevalence: float = 0.5,
    target_prevalences: Sequence[float] = (0.01, 0.001, 0.0001),
    bin_width_s: float = 1.0,
    candidate_thresholds: Sequence[float] = (0.5, 0.6, 0.7, 0.8, 0.9, 0.95),
) -> dict[str, Any]:
    """Recommend operating thresholds and projected PPV/FPR across deployment base rates."""
    arr_p = np.asarray(probs, dtype=float)
    arr_y = np.asarray(y_true, dtype=int)
    n_neg = max(int((arr_y == 0).sum()), 1)
    benign_hours = (n_neg * float(bin_width_s)) / 3600.0

    sweep: list[dict[str, Any]] = []
    for thr in candidate_thresholds:
        preds = (arr_p >= float(thr)).astype(int)
        cm = confusion_matrix(arr_y, preds, labels=[0, 1])
        tn, fp, fn, tp = (int(cm[0, 0]), int(cm[0, 1]), int(cm[1, 0]), int(cm[1, 1]))
        tpr = tp / max(tp + fn, 1)
        fpr = fp / max(fp + tn, 1)
        sweep.append({
            "threshold": round(float(thr), 4),
            "tpr": round(float(tpr), 4),
            "fpr": round(float(fpr), 4),
            "false_positives": fp,
            "benign_false_bins_per_endpoint_hour": round(fp / max(benign_hours, 1e-6), 4),
            "prior_shift_ppv": prior_shift_precision(tpr, fpr, list(target_prevalences)),
        })

    profiles: dict[str, Any] = {}
    for target_pi in target_prevalences:
        adjusted = adjust_prior_odds(arr_p, source_prevalence=source_prevalence, target_prevalence=float(target_pi))
        best = min(sweep, key=lambda row: row["fpr"] if row["tpr"] >= 0.85 else 1.0 + row["fpr"])
        profiles[f"prevalence_{target_pi:g}"] = {
            "source_prevalence": source_prevalence,
            "target_prevalence": float(target_pi),
            "recommended_raw_threshold": best["threshold"],
            "expected_tpr_at_rec": best["tpr"],
            "expected_fpr_at_rec": best["fpr"],
            "projected_ppv_at_rec": best["prior_shift_ppv"][f"prevalence_{target_pi:g}"],
            "adjusted_prob_mean": round(float(adjusted.mean()), 6),
        }

    return {
        "unit": "per_bin",
        "bin_width_s": float(bin_width_s),
        "n_bins": int(len(arr_y)),
        "benign_hours_evaluated": round(benign_hours, 4),
        "threshold_sweep": sweep,
        "deployment_profiles": profiles,
    }


def evaluate_analyst_feedback(
    feedback_records: Iterable[Mapping[str, Any]],
    threshold: float = 0.5,
) -> dict[str, Any]:
    """
    Controlled offline evaluation of analyst-reviewed alerts (Section 7).
    Does NOT mutate or retrain any deployed model weights.
    """
    rows = list(feedback_records)
    if not rows:
        return {
            "retrained": False,
            "n_records": 0,
            "reviewed_false_positives": 0,
            "reviewed_missed_detections": 0,
        }

    y_true = np.asarray([int(r["reviewer_label"]) for r in rows], dtype=int)
    p_before = np.asarray([float(r["predicted_prob"]) for r in rows], dtype=float)
    preds_before = (p_before >= float(threshold)).astype(int)
    p, r, f1, _ = precision_recall_fscore_support(y_true, preds_before, average="binary", zero_division=0)
    cm = confusion_matrix(y_true, preds_before, labels=[0, 1])
    tn, fp, fn, tp = (int(cm[0, 0]), int(cm[0, 1]), int(cm[1, 0]), int(cm[1, 1]))

    result: dict[str, Any] = {
        "retrained": False,
        "unit": "per_reviewed_event",
        "n_records": len(rows),
        "threshold": float(threshold),
        "reviewed_false_positives": fp,
        "reviewed_missed_detections": fn,
        "true_positives": tp,
        "true_negatives": tn,
        "precision": round(float(p), 4),
        "recall": round(float(r), 4),
        "f1": round(float(f1), 4),
        "brier": round(float(brier_score_loss(y_true, np.clip(p_before, 0.0, 1.0))), 4)
        if len(np.unique(y_true)) > 1
        else None,
    }

    if all("recalibrated_prob" in r for r in rows):
        p_after = np.asarray([float(r["recalibrated_prob"]) for r in rows], dtype=float)
        preds_after = (p_after >= float(threshold)).astype(int)
        cm_a = confusion_matrix(y_true, preds_after, labels=[0, 1])
        tn_a, fp_a, fn_a, tp_a = (int(cm_a[0, 0]), int(cm_a[0, 1]), int(cm_a[1, 0]), int(cm_a[1, 1]))
        result["after_recalibration"] = {
            "reviewed_false_positives": fp_a,
            "reviewed_missed_detections": fn_a,
            "fp_delta": fp_a - fp,
            "fn_delta": fn_a - fn,
            "tp": tp_a,
            "tn": tn_a,
        }
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description="Compute per-deployment RGX-M1 recalibration profile.")
    parser.add_argument("--data", type=Path, default=PROJECT_ROOT / "data" / "processed" / "features_final.parquet")
    parser.add_argument("--models-dir", type=Path, default=PROJECT_ROOT / "models")
    parser.add_argument("--out", type=Path, default=PROJECT_ROOT / "docs" / "reports" / "recalibration_report.json")
    args = parser.parse_args()

    df = pd.read_parquet(args.data)
    test_df = df[df["split"] == "test"]
    models = ModelBundle(args.models_dir)
    probs = models.cal.predict_proba(test_df[list(models.features)])[:, 1]
    report = recalibrate_for_deployment(probs, test_df["risk_label"].to_numpy(dtype=int))
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report["deployment_profiles"], indent=2))


if __name__ == "__main__":
    main()
