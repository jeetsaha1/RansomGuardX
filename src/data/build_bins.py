"""Aggregate raw canonical storage events into fixed 1.0-second bins (RGX-D1)."""
from __future__ import annotations

import argparse
from collections import deque
from pathlib import Path
from typing import Any

import pandas as pd

from src.common.config import PROJECT_ROOT, load_config
from src.data.load_ransap import discover_trace_dirs, load_trace_pair


def trace_to_bins(
    df: pd.DataFrame,
    step_s: float = 1.0,
    carry_read_bins: int = 3,
    granule_sectors: int = 8,
    region_sectors: int = 2_097_152,
    hi_entropy_threshold: float = 7.0,
) -> pd.DataFrame:
    """Convert a canonical trace DataFrame into dense 1.0-second bins."""
    columns = [
        "bin", "n_r", "n_w", "bytes_r", "bytes_w",
        "ent_mean", "ent_max", "hi_ent_frac", "overwrite",
        "uniq_w", "top_region", "top_region_id", "seq",
    ]
    if df.empty:
        return pd.DataFrame(columns=columns)

    ordered = df.sort_values("ts", kind="mergesort").reset_index(drop=True)
    t0 = float(ordered["ts"].iloc[0])
    ordered["bin"] = ((ordered["ts"] - t0) // float(step_s)).astype("int64")
    ordered["gran"] = ordered["lba"] // int(granule_sectors)
    ordered["region"] = ordered["lba"] // int(region_sectors)

    rows: list[dict[str, Any]] = []
    read_hist: deque[set[int]] = deque(maxlen=int(carry_read_bins))
    n_bins = int(ordered["bin"].max()) + 1
    groups = {int(b): g for b, g in ordered.groupby("bin", sort=False)}

    for b in range(n_bins):
        g = groups.get(b)
        if g is None:
            rows.append({
                "bin": b, "n_r": 0, "n_w": 0, "bytes_r": 0, "bytes_w": 0,
                "ent_mean": 0.0, "ent_max": 0.0, "hi_ent_frac": 0.0,
                "overwrite": 0.0, "uniq_w": 0, "top_region": 0.0,
                "top_region_id": -1, "seq": 0.0,
            })
            read_hist.append(set())
            continue

        reads = g[g["op"] == "R"]
        writes = g[g["op"] == "W"]
        read_grans = set(int(v) for v in reads["gran"].unique())
        recent_reads = set().union(*read_hist, read_grans) if read_hist else read_grans

        if len(writes):
            overwrite = float(writes["gran"].isin(recent_reads).mean())
            region_counts = writes["region"].value_counts()
            top_share = float(region_counts.iloc[0] / len(writes))
            top_id = int(region_counts.index[0])
            lba_diff = writes["lba"].diff().abs().fillna(0.0)
            prev_sectors = writes["size"].shift(1).fillna(0.0) / 512.0 + 1.0
            seq = float((lba_diff <= prev_sectors).mean())
            ent_mean = float(writes["entropy"].mean())
            ent_max = float(writes["entropy"].max())
            hi_ent_frac = float((writes["entropy"] >= float(hi_entropy_threshold)).mean())
            uniq_w = int(writes["gran"].nunique())
        else:
            overwrite, top_share, top_id, seq = 0.0, 0.0, -1, 0.0
            ent_mean, ent_max, hi_ent_frac, uniq_w = 0.0, 0.0, 0.0, 0

        rows.append({
            "bin": b,
            "n_r": int(len(reads)),
            "n_w": int(len(writes)),
            "bytes_r": int(reads["size"].sum()) if len(reads) else 0,
            "bytes_w": int(writes["size"].sum()) if len(writes) else 0,
            "ent_mean": ent_mean,
            "ent_max": ent_max,
            "hi_ent_frac": hi_ent_frac,
            "overwrite": overwrite,
            "uniq_w": uniq_w,
            "top_region": top_share,
            "top_region_id": top_id,
            "seq": seq,
        })
        read_hist.append(read_grans)

    return pd.DataFrame(rows, columns=columns)


def build_bins_for_dataset(
    raw_root: Path,
    interim_dir: Path,
    cfg: dict[str, Any],
    include_reads: bool = True,
    max_duration_s: float | None = 900.0,
) -> pd.DataFrame:
    """Discover traces under raw_root and write per-trace interim bin Parquets."""
    interim_dir.mkdir(parents=True, exist_ok=True)
    bins_cfg = cfg["bins"]
    hi_thr = float(cfg["features"]["hi_entropy_threshold"])
    records = discover_trace_dirs(raw_root)
    manifest_rows: list[dict[str, Any]] = []

    for rec in records:
        out_path = interim_dir / f"{rec['trace_id']}.parquet"
        read_path = Path(rec["read_path"]) if (include_reads and rec["read_path"]) else None
        raw_df = load_trace_pair(
            Path(rec["write_path"]),
            read_path=read_path,
            max_duration_s=max_duration_s,
        )
        bins_df = trace_to_bins(
            raw_df,
            step_s=float(bins_cfg["step_s"]),
            carry_read_bins=int(bins_cfg["carry_read_bins"]),
            granule_sectors=int(bins_cfg["granule_sectors"]),
            region_sectors=int(bins_cfg["region_sectors"]),
            hi_entropy_threshold=hi_thr,
        )
        bins_df.to_parquet(out_path, index=False)
        manifest_rows.append({
            "trace_id": rec["trace_id"],
            "family": rec["family"],
            "label_trace": rec["label_trace"],
            "n_bins": len(bins_df),
            "parquet_path": str(out_path),
        })

    manifest = pd.DataFrame(manifest_rows)
    manifest.to_csv(interim_dir / "interim_manifest.csv", index=False)
    return manifest


def main() -> None:
    parser = argparse.ArgumentParser(description="Build 1.0 s bin Parquets from raw RanSAP/RanSMAP traces.")
    parser.add_argument("--raw-root", type=Path, required=True)
    parser.add_argument("--interim-dir", type=Path, default=PROJECT_ROOT / "data" / "interim")
    parser.add_argument("--config", type=Path, default=None)
    parser.add_argument("--no-reads", action="store_true", help="Ignore ata_read files (write-only baseline).")
    parser.add_argument("--max-duration-s", type=float, default=900.0)
    args = parser.parse_args()

    cfg = load_config(args.config)
    manifest = build_bins_for_dataset(
        args.raw_root,
        args.interim_dir,
        cfg,
        include_reads=not args.no_reads,
        max_duration_s=args.max_duration_s,
    )
    print(f"Built {len(manifest)} interim trace parquets in {args.interim_dir}")


if __name__ == "__main__":
    main()
