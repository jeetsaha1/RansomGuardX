"""Streaming loaders for RanSAP and RanSMAP hypervisor storage access logs."""
from __future__ import annotations

import io
import zipfile
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pandas as pd


CANONICAL_COLUMNS = ["ts", "op", "lba", "size", "entropy"]

BENIGN_NAMES = {"excel", "firefox", "idle", "office", "zip"}

RANSAP_RAW_NAMES = ["sec", "ns", "lba", "size", "col4", "col5"]


def _open_csv_stream(path: Path) -> io.BufferedIOBase | io.TextIOBase | Path:
    if path.suffix.lower() != ".zip":
        return path
    zf = zipfile.ZipFile(path, "r")
    csv_members = [name for name in zf.namelist() if name.lower().endswith(".csv")]
    if not csv_members:
        zf.close()
        raise ValueError(f"No CSV found inside archive: {path}")
    return zf.open(csv_members[0], "r")


def _infer_op_from_filename(path: Path) -> str:
    lower = path.name.lower()
    if "read" in lower:
        return "R"
    if "write" in lower:
        return "W"
    raise ValueError(f"Cannot infer op ('R'/'W') from filename: {path}")


def read_raw_trace(
    path: str | Path,
    op_override: str | None = None,
    chunksize: int = 1_000_000,
    entropy_scale: float | None = None,
    max_duration_s: float | None = None,
) -> Iterator[pd.DataFrame]:
    """Yield canonical chunks (ts, op, lba, size, entropy) from a RanSAP/RanSMAP CSV or ZIP."""
    src = Path(path)
    default_op = op_override or _infer_op_from_filename(src)

    # Peek first line to decide whether file is headerless (6-col RanSAP/RanSMAP) or headered.
    if src.suffix.lower() == ".zip":
        with zipfile.ZipFile(src, "r") as zf:
            members = [m for m in zf.namelist() if m.lower().endswith(".csv")]
            if not members:
                raise ValueError(f"No CSV found inside archive: {src}")
            with zf.open(members[0], "r") as member:
                first_line = member.readline().decode("utf-8", errors="replace").strip()
    else:
        with src.open("r", encoding="utf-8", errors="replace") as handle:
            first_line = handle.readline().strip()

    if not first_line:
        return

    first_tokens = [tok.strip() for tok in first_line.split(",")]
    has_header = any(tok.isalpha() for tok in first_tokens[:4])

    t0: float | None = None
    stream = _open_csv_stream(src)
    try:
        read_kwargs: dict[str, Any] = {"chunksize": chunksize}
        if not has_header:
            read_kwargs["header"] = None
            read_kwargs["names"] = RANSAP_RAW_NAMES[: len(first_tokens)]

        for chunk in pd.read_csv(stream, **read_kwargs):
            if has_header:
                normalized = {str(c).strip().lower(): c for c in chunk.columns}
                ts_col = normalized.get("ts") or normalized.get("time") or normalized.get("timestamp")
                lba_col = normalized.get("lba") or normalized.get("sector")
                size_col = normalized.get("size") or normalized.get("bytes")
                op_col = normalized.get("op") or normalized.get("type")
                ent_col = normalized.get("entropy")
                if not (ts_col and lba_col and size_col):
                    raise ValueError(f"Unsupported header columns in {src}: {list(chunk.columns)}")
                out = pd.DataFrame({
                    "ts": pd.to_numeric(chunk[ts_col], errors="coerce"),
                    "op": (
                        chunk[op_col].astype(str).str.upper().str[0]
                        if op_col
                        else default_op
                    ),
                    "lba": pd.to_numeric(chunk[lba_col], errors="coerce"),
                    "size": pd.to_numeric(chunk[size_col], errors="coerce"),
                    "entropy": (
                        pd.to_numeric(chunk[ent_col], errors="coerce").fillna(0.0)
                        if ent_col
                        else 0.0
                    ),
                })
            else:
                sec = pd.to_numeric(chunk["sec"], errors="coerce")
                ns = pd.to_numeric(chunk["ns"], errors="coerce")
                if default_op == "R" or "col4" not in chunk.columns:
                    raw_ent: Any = 0.0
                else:
                    raw_ent_series = pd.to_numeric(chunk["col4"], errors="coerce").fillna(0.0)
                    # RanSMAP stores Shannon entropy normalized to [0, 1]; RanSAP uses [0, 8].
                    scale = entropy_scale if entropy_scale is not None else (
                        8.0 if float(raw_ent_series.max()) <= 1.0 + 1e-6 else 1.0
                    )
                    raw_ent = raw_ent_series.clip(lower=0.0) * scale
                out = pd.DataFrame({
                    "ts": sec + ns * 1e-9,
                    "op": default_op,
                    "lba": pd.to_numeric(chunk["lba"], errors="coerce"),
                    "size": pd.to_numeric(chunk["size"], errors="coerce"),
                    "entropy": raw_ent,
                })

            out = out.dropna(subset=["ts", "lba", "size"])
            out["lba"] = out["lba"].astype("int64")
            out["size"] = out["size"].astype("int64")
            out["entropy"] = out["entropy"].astype("float64")
            if t0 is None and not out.empty:
                t0 = float(out["ts"].iloc[0])
            if max_duration_s is not None and t0 is not None:
                out = out[out["ts"] <= t0 + max_duration_s]
                if out.empty:
                    break
            yield out[CANONICAL_COLUMNS]
    finally:
        if hasattr(stream, "close"):
            stream.close()


def load_trace_pair(
    write_path: Path | None,
    read_path: Path | None = None,
    entropy_scale: float | None = None,
    max_duration_s: float | None = None,
) -> pd.DataFrame:
    """Load and merge optional ata_read + ata_write files into a time-sorted DataFrame."""
    frames: list[pd.DataFrame] = []
    if write_path is not None and write_path.exists():
        frames.extend(
            read_raw_trace(write_path, op_override="W", entropy_scale=entropy_scale, max_duration_s=max_duration_s)
        )
    if read_path is not None and read_path.exists():
        frames.extend(
            read_raw_trace(read_path, op_override="R", entropy_scale=entropy_scale, max_duration_s=max_duration_s)
        )
    if not frames:
        return pd.DataFrame(columns=CANONICAL_COLUMNS)
    df = pd.concat(frames, ignore_index=True)
    return df.sort_values("ts", kind="mergesort").reset_index(drop=True)


def discover_trace_dirs(root: str | Path) -> list[dict[str, Any]]:
    """Discover RanSAP / RanSMAP execution folders containing ata_write or ata_read files."""
    base = Path(root)
    if (base / "dataset").is_dir():
        base = base / "dataset"
    else:
        nested = next(
            (d / "dataset" for d in base.iterdir() if d.is_dir() and (d / "dataset").is_dir()),
            None,
        )
        if nested is not None:
            base = nested
    records: list[dict[str, Any]] = []
    seen: set[Path] = set()
    for pattern in ("ata_write.csv", "ata_write.zip"):
        for write_file in sorted(base.rglob(pattern)):
            run_dir = write_file.parent
            if run_dir in seen:
                continue
            seen.add(run_dir)
            family_raw = run_dir.parent.name
            family = family_raw.split("-")[0].lower()
            is_benign = family in BENIGN_NAMES
            read_csv = run_dir / "ata_read.csv"
            read_zip = run_dir / "ata_read.zip"
            read_path = read_csv if read_csv.exists() else (read_zip if read_zip.exists() else None)
            rel_parts = run_dir.relative_to(base).parts
            trace_id = "_".join(rel_parts) + "_ata_write"
            records.append({
                "trace_id": trace_id,
                "family": family,
                "label_trace": "benign" if is_benign else "ransomware",
                "write_path": str(write_file),
                "read_path": str(read_path) if read_path else "",
            })
    return records
