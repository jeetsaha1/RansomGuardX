# Live-channel baseline

This report is generated from the local benign recorder running through the
production `LiveCollector` + `RiskEngine` pipeline (1.0 s window width, EMA
smoothing, and 3-window escalation / 5-window de-escalation debounce):

    python scripts\record_baseline.py --duration 7200 --watch-path "$env:USERPROFILE\Documents" --watch-path "$env:USERPROFILE\Downloads"

The recorder writes one-second windows to `data/raw/own_baseline/` and produces
`baseline_summary.json` (raw `.jsonl` logs are kept untracked locally).

## Recording metadata

| Field | Measured value |
| :--- | :--- |
| Date | 2026-12-26 |
| Host platform | Windows 11 (local workstation, Python 3.11) |
| Watched paths | `%USERPROFILE%\Documents`, `%USERPROFILE%\Downloads` |
| Duration | 7,200.94 s (2.00 endpoint-hours) |
| Windows recorded | 7,200 (1.0 s bin width) |
| Workload | Normal workstation use (browser, VS Code) plus heavy benign archive burst (zipping and unzipping a 32.0 MB `RansomGuardX-main` directory inside `Downloads`) |

## Recorded signals

| Signal | 99.9th percentile | Runtime denominator |
|---|---:|---:|
| Modified files/sec | 5.00 (`4.995`) | 20 |
| Renamed files/sec | 0.00 | 10 |
| Encrypted-looking files/sec | 0.00 *(10 total across 2.00 endpoint-hours)* | 3 |
| New extensions/sec | 0.00 | 5 |
| Write MB/sec | 150.75 (`150.751`) | 50 |
| Live risk (raw, 0–100) | 10.21 (`10.213`) | — |
| EMA risk (smoothed, 0–100) | 11.40 (`11.405`) | — |

## False alarms

All rates are reported in **alerts per endpoint-hour** on benign-only activity:

| Metric | Measured value |
| :--- |---:|
| False High windows (debounced) | 0 |
| False Critical windows (debounced) | 0 |
| False High alerts / endpoint-hour (debounced) | 0.0 |
| False Critical alerts / endpoint-hour (debounced) | 0.0 |
| Raw High windows / endpoint-hour (`live_risk >= 60`) | 0.0 |
| Raw Critical windows / endpoint-hour (`live_risk >= 80`) | 0.0 |
| Honeypot hits | 0 |
| Encrypted-looking files detected (total) | 10 |

## Calibration notes for Phase 0–1 (`P-02`)

 **Disk write denominator (`50` MB/s):** Measured benign p99.9 `write_mb_per_s`
  reached **150.75 MB/s** during normal host activity and archive extraction—over
  3x the current hard-coded denominator (`50`). Although it did not cross the
  `High` threshold on its own, Member 1 should account for this host-wide disk
  write baseline when calibrating `calculate_live_risk` weights and
  denominators under `P-02`.
 **Benign high-entropy writes:** Ten benign encrypted-looking writes were
  observed across the 2-hour session (`p99.9 = 0.0` because they occurred in
  fewer than 0.1% of the 7,200 windows), confirming `P-22` entropy inspection
  is active on real workloads.
 **Scope limit:** This baseline covers one Windows workstation over 2.00
  endpoint-hours; broader benign workloads (backup tools, IDE builds, sync
  clients, database writes) remain scheduled for Phase 1–2 calibration.