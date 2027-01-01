"""Train and calibrate the Random Forest risk model plus LR/DT baselines (P-18)."""
from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

import joblib
import pandas as pd
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.tree import DecisionTreeClassifier

try:
    from sklearn.frozen import FrozenEstimator
    _HAS_FROZEN = True
except ImportError:
    _HAS_FROZEN = False

from src.common.config import PROJECT_ROOT, load_config
from src.features.feature_builder import ENTROPY_FEATURES, FEATURES, FEATURE_SCHEMA_VERSION


def _fit_calibrator(estimator: Any, X_val: pd.DataFrame, y_val: pd.Series) -> Any:
    if y_val.nunique() < 2:
        return estimator
    min_class_count = int(y_val.value_counts().min())
    if _HAS_FROZEN and min_class_count >= 5:
        cal = CalibratedClassifierCV(FrozenEstimator(estimator), method="isotonic")
    else:
        cal = CalibratedClassifierCV(estimator=estimator, cv="prefit", method="isotonic")
    return cal.fit(X_val, y_val)


def train_risk_models(
    df: pd.DataFrame,
    cfg: dict[str, Any],
    models_dir: Path,
    feature_cols: list[str] | None = None,
    n_estimators: int = 300,
) -> dict[str, Any]:
    """Fit risk_rf (calibrated on val) and LR/DT baselines on train split."""
    cols = list(feature_cols or FEATURES)
    train_df = df[df["split"] == "train"]
    val_df = df[df["split"] == "val"]
    if train_df.empty or val_df.empty:
        raise ValueError("Both 'train' and 'val' splits must be non-empty")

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

    lr = Pipeline([
        ("scaler", StandardScaler()),
        ("clf", LogisticRegression(solver="liblinear", max_iter=1000, class_weight="balanced", random_state=42)),
    ])
    lr.fit(X_train, y_train)

    dt = DecisionTreeClassifier(max_depth=8, min_samples_leaf=10, class_weight="balanced", random_state=42)
    dt.fit(X_train, y_train)

    models_dir.mkdir(parents=True, exist_ok=True)
    bundle = {
        "rf": rf,
        "cal": cal,
        "features": cols,
        "schema_version": FEATURE_SCHEMA_VERSION,
        "bin_width_s": float(cfg["bins"]["step_s"]),
    }
    joblib.dump(bundle, models_dir / "risk_rf.joblib", compress=3)
    joblib.dump(lr, models_dir / "baseline_lr.joblib", compress=3)
    joblib.dump(dt, models_dir / "baseline_dt.joblib", compress=3)
    return bundle


def main() -> None:
    parser = argparse.ArgumentParser(description="Train calibrated Risk RF and baseline models.")
    parser.add_argument("--data", type=Path, default=PROJECT_ROOT / "data" / "processed" / "features_final.parquet")
    parser.add_argument("--models-dir", type=Path, default=PROJECT_ROOT / "models")
    parser.add_argument("--config", type=Path, default=None)
    parser.add_argument("--n-estimators", type=int, default=300)
    parser.add_argument("--ablate-entropy", action="store_true", help="Drop entropy features (RGX-E1).")
    args = parser.parse_args()

    cfg = load_config(args.config)
    df = pd.read_parquet(args.data)
    cols = [c for c in FEATURES if c not in ENTROPY_FEATURES] if args.ablate_entropy else list(FEATURES)
    bundle = train_risk_models(df, cfg, args.models_dir, feature_cols=cols, n_estimators=args.n_estimators)
    print(f"Saved risk_rf.joblib ({len(bundle['features'])} features) + baselines to {args.models_dir}")


if __name__ == "__main__":
    main()
