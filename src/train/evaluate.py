"""Honest evaluation suite: per-bin, per-trace state-machine, benign/hr, LOFO (P-15), prior-shift (RGX-M1), ablation (RGX-E1)."""
from __future__ import annotations

import argparse
import json
import math
import tempfile
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import (
    average_precision_score,
    brier_score_loss,
    confusion_matrix,
    precision_recall_fscore_support,
    roc_auc_score,
)

from src.common.config import PROJECT_ROOT, load_config
from src.common.models import ModelBundle
from src.features.feature_builder import ENTROPY_FEATURES, FEATURES
from src.runtime.risk_engine import RiskEngine
from src.train.train_risk import train_risk_models
from src.train.train_stage import _compute_ema_and_slope


def wilson_interval(successes: int, total: int, z: float = 1.96) -> list[float]:
    """Compute 95% Wilson confidence interval for small-count trace rates (RGX-M1)."""
    if total <= 0:
        return [0.0, 0.0]
    p = successes / total
    denom = 1.0 + (z * z) / total
    center = (p + (z * z) / (2.0 * total)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * total)) / total)) / denom
    return [round(max(0.0, center - half), 4), round(min(1.0, center + half), 4)]


def prior_shift_precision(tpr: float, fpr: float, prevalences: list[float]) -> dict[str, float]:
    """Project positive predictive value at realistic benign-heavy prevalence (RGX-M1)."""
    out: dict[str, float] = {}
    for prev in prevalences:
        denom = prev * tpr + (1.0 - prev) * fpr
        ppv = (prev * tpr / denom) if denom > 0 else 0.0
        out[f"prevalence_{prev:g}"] = round(float(ppv), 6)
    return out


def evaluate_binary_bins(y_true: np.ndarray, probs: np.ndarray, threshold: float = 0.5) -> dict[str, Any]:
    """Compute per-bin classification metrics."""
    preds = (probs >= threshold).astype(int)
    p, r, f1, _ = precision_recall_fscore_support(y_true, preds, average="binary", zero_division=0)
    cm = confusion_matrix(y_true, preds, labels=[0, 1])
    tn, fp, fn, tp = (int(cm[0, 0]), int(cm[0, 1]), int(cm[1, 0]), int(cm[1, 1]))
    fpr = fp / max(fp + tn, 1)
    roc = float(roc_auc_score(y_true, probs)) if len(np.unique(y_true)) > 1 else 0.0
    pr = float(average_precision_score(y_true, probs)) if len(np.unique(y_true)) > 1 else 0.0
    return {
        "unit": "per_bin",
        "n_bins": int(len(y_true)),
        "roc_auc": round(roc, 4),
        "pr_auc": round(pr, 4),
        "precision": round(float(p), 4),
        "recall": round(float(r), 4),
        "f1": round(float(f1), 4),
        "fpr": round(float(fpr), 4),
        "brier": round(float(brier_score_loss(y_true, probs)), 4),
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
    }


def _disable_parallel_inference(models: ModelBundle) -> None:
    """Avoid joblib per-row thread dispatch overhead during trace simulation."""
    if hasattr(models.rf, "n_jobs"):
        models.rf.n_jobs = 1
    if hasattr(models.stage, "n_jobs"):
        models.stage.n_jobs = 1
    for cc in getattr(models.cal, "calibrated_classifiers_", []):
        est = getattr(cc, "estimator", None)
        if hasattr(est, "n_jobs"):
            est.n_jobs = 1
        inner = getattr(est, "estimator", None)
        if hasattr(inner, "n_jobs"):
            inner.n_jobs = 1


def evaluate_state_machine(
    test_df: pd.DataFrame,
    cfg: dict[str, Any],
    models: ModelBundle,
) -> dict[str, Any]:
    """Run full RiskEngine (EMA + debounce) trace-by-trace for per-trace and benign/hr metrics."""
    _disable_parallel_inference(models)
    step_s = float(cfg["bins"]["step_s"])
    cols = list(models.features)
    rw_latencies: list[float] = []
    rw_total = 0
    rw_detected = 0
    benign_hours = 0.0
    benign_high_or_crit_alerts = 0
    band_counts = {"benign": {}, "ransomware": {}}

    for _, group in test_df.groupby("trace_id", sort=False):
        ordered = group.sort_values("bin")
        is_rw = int(ordered["risk_label"].iloc[0]) == 1
        t0 = float(ordered["bin"].iloc[0])
        engine = RiskEngine(cfg, models, use_shap=False)
        first_high_s: float | None = None
        prev_alert_state = False
        raw_probs = models.cal.predict_proba(ordered[cols])[:, 1] * 100.0

        for idx, row in enumerate(ordered.to_dict("records")):
            feats = {name: float(row[name]) for name in cols}
            res = engine.update(feats, float(row["bin"]), str(row["trace_id"]), raw_risk=float(raw_probs[idx]))
            st = res["state"]
            bucket = "ransomware" if is_rw else "benign"
            band_counts[bucket][st] = band_counts[bucket].get(st, 0) + 1
            in_alert = st in {"High", "Critical"}
            if in_alert and first_high_s is None:
                first_high_s = (float(row["bin"]) - t0) * step_s
            if not is_rw and in_alert and not prev_alert_state:
                benign_high_or_crit_alerts += 1
            prev_alert_state = in_alert

        if is_rw:
            rw_total += 1
            if first_high_s is not None:
                rw_detected += 1
                rw_latencies.append(first_high_s)
        else:
            benign_hours += (len(ordered) * step_s) / 3600.0

    return {
        "unit": "per_trace_and_endpoint_hour",
        "bin_width_s": step_s,
        "ransomware_traces_total": rw_total,
        "ransomware_traces_detected_high": rw_detected,
        "detection_rate_wilson_95ci": wilson_interval(rw_detected, rw_total),
        "median_time_to_high_s": round(float(np.median(rw_latencies)), 2) if rw_latencies else None,
        "p90_time_to_high_s": round(float(np.percentile(rw_latencies, 90)), 2) if rw_latencies else None,
        "benign_hours_evaluated": round(benign_hours, 4),
        "benign_false_high_critical_alerts": benign_high_or_crit_alerts,
        "benign_false_alerts_per_endpoint_hour": (
            round(benign_high_or_crit_alerts / benign_hours, 4) if benign_hours > 0 else 0.0
        ),
        "state_band_counts": band_counts,
    }


def evaluate_lofo(
    df: pd.DataFrame,
    cfg: dict[str, Any],
    tmp_dir: Path,
    feature_cols: list[str],
    n_estimators: int = 150,
) -> list[dict[str, Any]]:
    """Leave-One-Family-Out evaluation across every ransomware family (P-15)."""
    rw_families = sorted(df[df["risk_label"] == 1]["family"].astype(str).unique())
    results: list[dict[str, Any]] = []
    for held_out in rw_families:
        sub_dir = tmp_dir / f"lofo_{held_out}"
        train_sub = df[
            (df["split"] == "train") & ((df["risk_label"] == 0) | (df["family"] != held_out))
        ]
        val_sub = df[
            (df["split"] == "val") & ((df["risk_label"] == 0) | (df["family"] != held_out))
        ]
        bundle = train_risk_models(
            pd.concat([train_sub, val_sub], ignore_index=True),
            cfg,
            sub_dir,
            feature_cols=feature_cols,
            n_estimators=n_estimators,
        )
        held_rw = df[df["family"] == held_out]
        benign_test = df[(df["split"] == "test") & (df["risk_label"] == 0)]
        eval_df = pd.concat([held_rw, benign_test], ignore_index=True)

        probs = bundle["cal"].predict_proba(eval_df[feature_cols])[:, 1]
        bin_metrics = evaluate_binary_bins(eval_df["risk_label"].to_numpy(dtype=int), probs)

        # Trace-level detection on held-out family only (raw EMA without stage_rf dependency)
        alpha = float(cfg["risk"]["ema_alpha"])
        high_thr = float(cfg["risk"]["states"]["high"])
        esc = int(cfg["risk"]["escalate_after_bins"])
        step_s = float(cfg["bins"]["step_s"])
        detected, total_traces, latencies = 0, 0, []
        for _, grp in held_rw.groupby("trace_id", sort=False):
            total_traces += 1
            ordered = grp.sort_values("bin")
            p_trace = bundle["cal"].predict_proba(ordered[feature_cols])[:, 1] * 100.0
            ema, streak = 0.0, 0
            t0 = float(ordered["bin"].iloc[0])
            hit = None
            for b_val, raw in zip(ordered["bin"], p_trace):
                ema = alpha * float(raw) + (1.0 - alpha) * ema
                streak = streak + 1 if ema >= high_thr else 0
                if streak >= esc and hit is None:
                    hit = (float(b_val) - t0) * step_s
            if hit is not None:
                detected += 1
                latencies.append(hit)

        results.append({
            "held_out_family": held_out,
            "traces_detected": detected,
            "traces_total": total_traces,
            "trace_wilson_95ci": wilson_interval(detected, total_traces),
            "median_time_to_high_s": round(float(np.median(latencies)), 2) if latencies else None,
            **bin_metrics,
        })
    return results


def run_evaluation(
    df: pd.DataFrame,
    cfg: dict[str, Any],
    models_dir: Path,
    run_lofo: bool = True,
    ablate_entropy: bool = False,
) -> dict[str, Any]:
    """Run the complete evaluation report on test split and optional LOFO/ablation."""
    models = ModelBundle(models_dir)
    cols = list(models.features)
    test_df = df[df["split"] == "test"].copy()
    if test_df.empty:
        raise ValueError("Test split is empty")

    y_test = test_df["risk_label"].to_numpy(dtype=int)
    rf_probs = models.cal.predict_proba(test_df[cols])[:, 1]
    rf_metrics = evaluate_binary_bins(y_test, rf_probs)
    rf_metrics["prior_shift_ppv"] = prior_shift_precision(
        rf_metrics["recall"], rf_metrics["fpr"], [0.01, 0.001, 0.0001]
    )

    baselines: dict[str, Any] = {}
    for name, fname in (("logistic_regression", "baseline_lr.joblib"), ("decision_tree", "baseline_dt.joblib")):
        path = models_dir / fname
        if path.exists():
            clf = joblib.load(path)
            b_probs = clf.predict_proba(test_df[cols])[:, 1]
            baselines[name] = evaluate_binary_bins(y_test, b_probs)

    state_metrics = evaluate_state_machine(test_df, cfg, models)

    # Stage evaluation on eligible test ransomware rows
    stage_test = test_df[(test_df["risk_label"] == 1) & (test_df["stage_label"] >= 0)].copy()
    stage_report: dict[str, Any] = {}
    if not stage_test.empty:
        enriched_stage = _compute_ema_and_slope(
            stage_test,
            models.cal,
            cols,
            float(cfg["risk"]["ema_alpha"]),
            int(cfg["trajectory"]["slope_window"]),
        )
        stage_preds = models.stage.predict(enriched_stage[cols + ["risk_ema", "risk_slope"]])
        cm = confusion_matrix(enriched_stage["stage_label"].astype(int), stage_preds, labels=[0, 1, 2])
        stage_report = {"confusion_matrix_0_1_2": cm.tolist()}

    report: dict[str, Any] = {
        "bin_width_s": float(cfg["bins"]["step_s"]),
        "features_used": cols,
        "risk_rf_test": rf_metrics,
        "baselines_test": baselines,
        "state_machine_test": state_metrics,
        "stage_test": stage_report,
    }

    if ablate_entropy:
        no_ent_cols = [c for c in cols if c not in ENTROPY_FEATURES]
        with tempfile.TemporaryDirectory() as tmp_dir:
            ab_bundle = train_risk_models(
                df, cfg, Path(tmp_dir), feature_cols=no_ent_cols, n_estimators=150
            )
            ab_probs = ab_bundle["cal"].predict_proba(test_df[no_ent_cols])[:, 1]
            report["entropy_ablation_test"] = evaluate_binary_bins(y_test, ab_probs)

    if run_lofo:
        with tempfile.TemporaryDirectory() as tmp_dir:
            report["lofo"] = evaluate_lofo(df, cfg, Path(tmp_dir), cols)

    return report


def main() -> None:
    parser = argparse.ArgumentParser(description="Run full Member 1 evaluation suite.")
    parser.add_argument("--data", type=Path, default=PROJECT_ROOT / "data" / "processed" / "features_final.parquet")
    parser.add_argument("--models-dir", type=Path, default=PROJECT_ROOT / "models")
    parser.add_argument("--config", type=Path, default=None)
    parser.add_argument("--out", type=Path, default=PROJECT_ROOT / "docs" / "eval_report.json")
    parser.add_argument("--skip-lofo", action="store_true")
    parser.add_argument("--ablate-entropy", action="store_true")
    args = parser.parse_args()

    cfg = load_config(args.config)
    df = pd.read_parquet(args.data)
    report = run_evaluation(
        df,
        cfg,
        args.models_dir,
        run_lofo=not args.skip_lofo,
        ablate_entropy=args.ablate_entropy,
    )
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report["risk_rf_test"], indent=2))
    print(json.dumps(report["state_machine_test"], indent=2))


if __name__ == "__main__":
    main()
