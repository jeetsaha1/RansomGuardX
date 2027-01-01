"""Option A live-model training pipeline strictly over surviving live-observable features (RGX-F1)."""
from __future__ import annotations

import argparse
import hashlib
import json
from collections.abc import Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import pandas as pd
import sklearn
from sklearn.ensemble import RandomForestClassifier

from src.common.config import PROJECT_ROOT, load_config
from src.features.feature_builder import (
    FEATURE_SCHEMA_VERSION,
    SURVIVING_LIVE_FEATURES,
)
from src.train.evaluate import evaluate_binary_bins, prior_shift_precision
from src.train.train_risk import _fit_calibrator


def load_live_dataset(path: Path) -> pd.DataFrame:
    """Load labelled live telemetry windows from Parquet or JSONL."""
    if not path.exists():
        raise FileNotFoundError(f"Live dataset not found: {path}")
    if path.suffix.lower() == ".parquet":
        return pd.read_parquet(path)
    if path.suffix.lower() in {".jsonl", ".json"}:
        lines = [
            json.loads(line)
            for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        return pd.DataFrame(lines)
    raise ValueError(f"Unsupported live dataset format: {path.suffix}")


def _ensure_splits(df: pd.DataFrame) -> pd.DataFrame:
    """Ensure trace-level train/val/test splits exist without splitting a trace across sets."""
    out = df.copy()
    if "split" in out.columns and {"train", "val"}.issubset(set(out["split"].astype(str))):
        return out
    if "trace_id" not in out.columns:
        out["trace_id"] = [f"live_{i}" for i in range(len(out))]
    trace_labels = (
        out.groupby("trace_id", sort=False)["risk_label"]
        .first()
        .reset_index()
    )
    split_map: dict[str, str] = {}
    for _, grp in trace_labels.groupby("risk_label", sort=False):
        tids = list(grp["trace_id"].astype(str))
        for idx, tid in enumerate(tids):
            if idx % 5 == 4 and len(tids) >= 3:
                split_map[tid] = "test"
            elif idx % 5 == 3 and len(tids) >= 2:
                split_map[tid] = "val"
            else:
                split_map[tid] = "train"
        if "val" not in {split_map[t] for t in tids} and len(tids) >= 2:
            split_map[tids[-1]] = "val"
    out["split"] = out["trace_id"].astype(str).map(split_map)
    return out


def train_live_model(
    df: pd.DataFrame,
    cfg: Mapping[str, Any],
    models_dir: Path,
    n_estimators: int = 200,
    model_version: str = "live-0.1.0",
    domain_origin: str = "live_collector_verified",
) -> dict[str, Any]:
    """Train and calibrate Option A live Risk RF using only SURVIVING_LIVE_FEATURES."""
    missing_cols = [c for c in [*SURVIVING_LIVE_FEATURES, "risk_label"] if c not in df.columns]
    if missing_cols:
        raise ValueError(f"Dataset missing required Option A columns: {missing_cols}")

    work_df = _ensure_splits(df)
    train_df = work_df[work_df["split"] == "train"]
    val_df = work_df[work_df["split"] == "val"]
    test_df = work_df[work_df["split"] == "test"]
    if train_df.empty or val_df.empty:
        raise ValueError("Live dataset must provide non-empty 'train' and 'val' splits")

    cols = list(SURVIVING_LIVE_FEATURES)
    X_train, y_train = train_df[cols], train_df["risk_label"].astype(int)
    X_val, y_val = val_df[cols], val_df["risk_label"].astype(int)

    rf = RandomForestClassifier(
        n_estimators=n_estimators,
        min_samples_leaf=5,
        max_features="sqrt",
        class_weight="balanced_subsample",
        n_jobs=-1,
        random_state=42,
    )
    rf.fit(X_train, y_train)
    cal = _fit_calibrator(rf, X_val, y_val)
    rf.n_jobs = 1

    calibration_version = str(
        cfg.get("live_risk", {}).get("calibration_version", "0.2.0")
    )
    bin_width_s = float(cfg["bins"]["step_s"])

    eval_df = test_df if not test_df.empty else val_df
    eval_split_name = "test" if not test_df.empty else "val"
    eval_probs = cal.predict_proba(eval_df[cols])[:, 1]
    metrics = evaluate_binary_bins(eval_df["risk_label"].to_numpy(dtype=int), eval_probs)
    metrics["prior_shift_ppv"] = prior_shift_precision(
        metrics["recall"], metrics["fpr"], [0.01, 0.001, 0.0001]
    )

    models_dir.mkdir(parents=True, exist_ok=True)
    bundle = {
        "rf": rf,
        "cal": cal,
        "features": cols,
        "model_version": model_version,
        "schema_version": FEATURE_SCHEMA_VERSION,
        "calibration_version": calibration_version,
        "bin_width_s": bin_width_s,
        "domain_origin": domain_origin,
    }
    model_path = models_dir / "live_risk_rf.joblib"
    joblib.dump(bundle, model_path, compress=3)

    benign_train = train_df[train_df["risk_label"] == 0]
    stats_source = benign_train if not benign_train.empty else train_df
    live_meta = {
        "model_version": model_version,
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "calibration_version": calibration_version,
        "bin_width_s": bin_width_s,
        "domain_origin": domain_origin,
        "feature_list": cols,
        "mean": {col: float(stats_source[col].mean()) for col in cols},
        "std": {col: float(stats_source[col].std(ddof=0)) for col in cols},
        "importances": {col: float(imp) for col, imp in zip(cols, rf.feature_importances_)},
        "eval_split": eval_split_name,
        "eval_metrics": metrics,
        "sklearn_version": sklearn.__version__,
        "training_timestamp": datetime.now(timezone.utc).isoformat(),
    }
    meta_path = models_dir / "live_meta.json"
    meta_path.write_text(json.dumps(live_meta, indent=2) + "\n", encoding="utf-8")

    # Emit standalone live checksums without overwriting replay checksums.sha256 unless merged explicitly.
    live_hashes = [
        f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}"
        for p in (model_path, meta_path)
    ]
    (models_dir / "live_checksums.sha256").write_text(
        "\n".join(live_hashes) + "\n", encoding="utf-8"
    )
    return {"bundle": bundle, "meta": live_meta, "model_path": str(model_path), "meta_path": str(meta_path)}


def main() -> None:
    parser = argparse.ArgumentParser(description="Train Option A live Risk RF on surviving live features.")
    parser.add_argument("--data", type=Path, required=True, help="Parquet or JSONL labelled live windows.")
    parser.add_argument("--models-dir", type=Path, default=PROJECT_ROOT / "models")
    parser.add_argument("--config", type=Path, default=None)
    parser.add_argument("--n-estimators", type=int, default=200)
    parser.add_argument("--model-version", default="live-0.1.0")
    parser.add_argument("--domain-origin", default="live_collector_verified")
    args = parser.parse_args()

    cfg = load_config(args.config)
    df = load_live_dataset(args.data)
    res = train_live_model(
        df,
        cfg,
        args.models_dir,
        n_estimators=args.n_estimators,
        model_version=args.model_version,
        domain_origin=args.domain_origin,
    )
    print(json.dumps(res["meta"], indent=2))


if __name__ == "__main__":
    main()
