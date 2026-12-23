"""Build windowed feature tables and labeled splits from interim 1.0 s bin Parquets."""
from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

import pandas as pd

from src.common.config import PROJECT_ROOT, load_config
from src.data.labels import apply_split_manifest, assign_labels, drop_idle_windows
from src.features.feature_builder import FeatureBuilder


def build_features_table(
    interim_manifest_path: Path,
    cfg: dict[str, Any],
    split_manifest_path: Path | None = None,
    processed_dir: Path | None = None,
) -> tuple[pd.DataFrame, dict[str, Any]]:
    """Stream per-trace bin Parquets through FeatureBuilder and save raw/labeled/final tables."""
    window_bins = int(cfg["bins"]["window_bins"])
    manifest = pd.read_csv(interim_manifest_path)
    rows: list[dict[str, Any]] = []

    for rec in manifest.to_dict("records"):
        bins_df = pd.read_parquet(rec["parquet_path"]).sort_values("bin")
        fb = FeatureBuilder(window=window_bins)
        for b in bins_df.to_dict("records"):
            feats = fb.push(b)
            if feats is None:
                continue
            rows.append({
                **feats,
                "trace_id": rec["trace_id"],
                "label_trace": rec["label_trace"],
                "family": rec["family"],
                "bin": int(b["bin"]),
                "top_region_id": int(b["top_region_id"]),
            })

    raw_df = pd.DataFrame(rows)
    if split_manifest_path is not None and split_manifest_path.exists():
        raw_df = apply_split_manifest(raw_df, split_manifest_path)

    active_df, dropped_idle = drop_idle_windows(raw_df)
    final_df, p50 = assign_labels(active_df)

    stats = {
        "raw_rows": int(len(raw_df)),
        "dropped_idle_rows": int(dropped_idle),
        "final_rows": int(len(final_df)),
        "p50_n_w_sum": float(p50),
    }

    if processed_dir is not None:
        processed_dir.mkdir(parents=True, exist_ok=True)
        raw_df.to_parquet(processed_dir / "features_raw.parquet", index=False)
        final_df.to_parquet(processed_dir / "features_labeled.parquet", index=False)
        final_df.to_parquet(processed_dir / "features_final.parquet", index=False)

    return final_df, stats


def main() -> None:
    parser = argparse.ArgumentParser(description="Build feature tables from interim bins.")
    parser.add_argument("--interim-manifest", type=Path, default=PROJECT_ROOT / "data" / "interim" / "interim_manifest.csv")
    parser.add_argument("--split-manifest", type=Path, default=PROJECT_ROOT / "data" / "processed" / "split_manifest.csv")
    parser.add_argument("--processed-dir", type=Path, default=PROJECT_ROOT / "data" / "processed")
    parser.add_argument("--config", type=Path, default=None)
    args = parser.parse_args()

    cfg = load_config(args.config)
    _, stats = build_features_table(
        args.interim_manifest,
        cfg,
        split_manifest_path=args.split_manifest,
        processed_dir=args.processed_dir,
    )
    print("Feature build complete:", stats)


if __name__ == "__main__":
    main()
