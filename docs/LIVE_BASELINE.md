# Live-channel baseline

This report is generated from the local benign recorder:

```powershell
python scripts\record_baseline.py --duration 7200
```

The recorder writes one-second windows to `data/raw/own_baseline/` and produces
`baseline_summary.json`. Run it while performing normal work and at least one
heavy benign activity such as a large copy, archive, or Git operation.

## Recorded signals

| Signal | 99.9th percentile | Runtime denominator |
|---|---:|---:|
| Modified files/sec | pending recording | 20 |
| Renamed files/sec | pending recording | 10 |
| Encrypted-looking files/sec | pending recording | 3 |
| New extensions/sec | pending recording | 5 |
| Write MB/sec | pending recording | 50 |

## False alarms

The summary reports benign High and Critical alerts per hour. These values
must be filled from a real recording; no synthetic or assumed baseline is
reported as measured evidence.
