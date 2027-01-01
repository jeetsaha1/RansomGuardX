"""Train stage RF using runtime EMA/slope signals and emit meta.json + SHA-256 checksums."""
from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import RandomForestClassifier

from src.common.config import PROJECT_ROOT, load_config
from src.data.labels import STAGE_LABEL_RULE
from src.features.feature_builder import FEATURES, FEATURE_SCHEMA_VERSION


def _compute_ema_and_slope(
    df: pd.DataFrame,
    cal_model: Any,
    feature_cols: list[str],
    alpha: float,
    slope_window: int,
) -> pd.DataFrame:
    """Replay calibrated risk probabilities per trace to compute risk_ema and risk_slope."""
    parts: list[pd.DataFrame] = []
    for _, group in df.groupby("trace_id", sort=False):
        ordered = group.sort_values("bin").copy()
        probs = cal_model.predict_proba(ordered[feature_cols])[:, 1] * 100.0
        ema = 0.0
        emas: list[float] = []
        slopes: list[float] = []
        for raw in probs:
            ema = alpha * float(raw) + (1.0 - alpha) * ema
            emas.append(ema)
            tail = emas[-slope_window:]
            if len(tail) < 2:
                slopes.append(0.0)
            else:
                x = np.arange(len(tail), dtype=float)
                slopes.append(float(np.polyfit(x, np.asarray(tail), 1)[0]))
        ordered["risk_ema"] = emas
        ordered["risk_slope"] = slopes
        parts.append(ordered)
    return pd.concat(parts, ignore_index=True)


def _median_lead_time_s(df: pd.DataFrame, step_s: float) -> float:
    leads: list[float] = []
    for _, group in df.groupby("trace_id", sort=False):
        if int(group["risk_label"].iloc[0]) != 1:
            continue
        ordered = group.sort_values("bin")
        s1 = ordered[ordered["stage_label"] == 1]["bin"]
        s2 = ordered[ordered["stage_label"] == 2]["bin"]
        if not s1.empty and not s2.empty:
            lead = (float(s2.iloc[0]) - float(s1.iloc[0])) * step_s
            if lead >= 0:
                leads.append(lead)
    return float(np.median(leads)) if leads else 0.0


def _git_commit() -> str:
    try:
        out = subprocess.check_output(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=PROJECT_ROOT,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        return out.strip()
    except Exception:
        return "unknown"


def _shap_version() -> str:
    try:
        import shap

        return str(getattr(shap, "__version__", "unknown"))
    except Exception:
        return "unavailable"


def write_checksums(models_dir: Path) -> dict[str, str]:
    """Compute SHA-256 checksums for all model and metadata artifacts (P-19 prep)."""
    hashes: dict[str, str] = {}
    lines: list[str] = []
    for path in sorted(models_dir.iterdir()):
        if path.is_file() and path.name != "checksums.sha256":
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            hashes[path.name] = digest
            lines.append(f"{digest}  {path.name}")
    (models_dir / "checksums.sha256").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return hashes


def train_stage_model(
    df: pd.DataFrame,
    cfg: dict[str, Any],
    models_dir: Path,
    n_estimators: int = 300,
) -> dict[str, Any]:
    """Train stage_rf on eligible train traces and persist meta.json + checksums."""
    risk_bundle = joblib.load(models_dir / "risk_rf.joblib")
    feature_cols = list(risk_bundle["features"])
    cal_model = risk_bundle["cal"]
    rf_model = risk_bundle["rf"]

    alpha = float(cfg["risk"]["ema_alpha"])
    slope_window = int(cfg["trajectory"]["slope_window"])
    step_s = float(cfg["bins"]["step_s"])

    train_df = df[df["split"] == "train"].copy()
    if "stage_eligible" in train_df.columns:
        train_stage_df = train_df[train_df["stage_eligible"] & (train_df["stage_label"] >= 0)].copy()
    else:
        train_stage_df = train_df[
            (train_df["family"].str.lower() != "sdelete") & (train_df["stage_label"] >= 0)
        ].copy()

    enriched = _compute_ema_and_slope(train_stage_df, cal_model, feature_cols, alpha, slope_window)
    stage_cols = feature_cols + ["risk_ema", "risk_slope"]

    stage_rf = RandomForestClassifier(
        n_estimators=n_estimators,
        min_samples_leaf=5,
        max_features="sqrt",
        class_weight="balanced_subsample",
        n_jobs=-1,
        random_state=42,
    )
    stage_rf.fit(enriched[stage_cols], enriched["stage_label"].astype(int))
    stage_rf.n_jobs = 1
    joblib.dump(stage_rf, models_dir / "stage_rf.joblib", compress=3)

    # Compute benign-only training stats for fallback local explanations.
    benign_train = train_df[train_df["risk_label"] == 0]
    stats_source = benign_train if not benign_train.empty else train_df
    means = {col: float(stats_source[col].mean()) for col in feature_cols}
    stds = {col: float(stats_source[col].std(ddof=0)) for col in feature_cols}
    importances = {
        col: float(imp)
        for col, imp in zip(feature_cols, rf_model.feature_importances_)
    }

    split_counts = {
        str(k): int(v)
        for k, v in df["split"].value_counts().to_dict().items()
    }
    meta = {
        "mean": means,
        "std": stds,
        "importances": importances,
        "feature_list": feature_cols,
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "bin_width_s": step_s,
        "trajectory_thresholds": {
            "increasing_slope": float(cfg["trajectory"]["increasing_slope"]),
            "rapid_slope": float(cfg["trajectory"]["rapid_slope"]),
        },
        "risk_thresholds": {
            "suspicious": float(cfg["risk"]["states"]["suspicious"]),
            "high": float(cfg["risk"]["states"]["high"]),
            "critical": float(cfg["risk"]["states"]["critical"]),
        },
        "median_lead_time_s": _median_lead_time_s(enriched, step_s),
        "dataset_info": "RanSAP (Hirano & Kobayashi, 2022) - trace-level split",
        "training_timestamp": datetime.now(timezone.utc).isoformat(),
        "python_version": f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
        "sklearn_version": sklearn.__version__,
        "calibration_method": "Isotonic (on validation set)",
        "stage_label_rule": STAGE_LABEL_RULE,
        "stage_labels_human_verified": False,
        "explanation_method": "shap.TreeExplainer",
        "explanation_method_version": _shap_version(),
        "split_counts": split_counts,
        "git_commit": _git_commit(),
    }
    (models_dir / "meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    write_checksums(models_dir)
    return meta


def main() -> None:
    parser = argparse.ArgumentParser(description="Train Stage RF and write meta.json + SHA-256 checksums.")
    parser.add_argument("--data", type=Path, default=PROJECT_ROOT / "data" / "processed" / "features_final.parquet")
    parser.add_argument("--models-dir", type=Path, default=PROJECT_ROOT / "models")
    parser.add_argument("--config", type=Path, default=None)
    parser.add_argument("--n-estimators", type=int, default=300)
    args = parser.parse_args()

    cfg = load_config(args.config)
    df = pd.read_parquet(args.data)
    meta = train_stage_model(df, cfg, args.models_dir, n_estimators=args.n_estimators)
    print(f"Saved stage_rf.joblib + meta.json (lead_time={meta['median_lead_time_s']}s) + checksums.sha256")


if __name__ == "__main__":
    main()
