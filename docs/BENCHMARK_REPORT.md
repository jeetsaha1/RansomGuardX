# RansomGuardX Phase 6 Benchmark Report (`RGX-V1`)

**Generated:** `2027-01-01T12:28:04.158358+00:00`  
**Author:** Member 1 (Detection, ML & Evaluation Lead)  
**Confirmed Bin Width:** `1.0 s`

## 1. Threshold Document Evaluation (`#1`–`#12`)

| # | Metric | Unit | Measured Value | Proposed Gate | Status |
|---:|---|---|---|---|---|
| 1 | Benign false alerts per endpoint-hour (Live host) | `alerts / endpoint-hour` | `0.0` | <= 1.0 (Phase 2 draft candidate) | Baseline Recorded (Pending Sign-off) |
| 2 | Benign false alerts per endpoint-hour (Replay) | `alerts / endpoint-hour` | `10.2857` | <= 2.0 after RGX-M1 recalibration | Baseline Recorded (Pending Sign-off) |
| 3 | Held-out ransomware recall (per_trace) | `traces detected / total` | `37/37 (95% CI [0.9059, 1.0])` | >= 0.95 (Wilson lower bound >= 0.85) | Baseline Recorded (Pending Sign-off) |
| 4 | Unseen-family recall (LOFO & RanSMAP) | `traces detected / total` | `{'ransap_lofo_100pct_families': '8/9', 'ransmap_original_traces': '80/80', 'ransmap_zero_shot_benign_alerts_per_hr': 68.4374}` | >= 0.90 per-trace with domain recalibration | Baseline Recorded (Pending Sign-off) |
| 5 | Detection latency to High (1.0 s bin, post-warmup) | `seconds (median / p90)` | `{'median_s': 3.0, 'p90_s': 3.0}` | <= 5.0 s median / <= 10.0 s p90 | Baseline Recorded (Pending Sign-off) |
| 6 | Containment & approval time budgets (T_contain / T_approve) | `seconds` | `None` | T_contain <= 30.0 s, T_approve <= 300.0 s (POLICY_CONTRACT.json) | Pending Teammate Baseline (Member 3 Phase 3) |
| 7 | Process attribution accuracy per class | `% correct & coverage %` | `None` | >= 95% DIRECT_OS when privileged ETW active | Pending Teammate Baseline (Member 2 Phase 1) |
| 8 | Event-loss rate & P0 event preservation | `% lost & P0 drops` | `None` | 0 silent P0 drops; visible BLIND alert on overflow | Pending Teammate Baseline (Member 2 Phase 1) |
| 9 | Agent CPU / RAM / Disk I/O resource budget | `% CPU, MB RAM, MB/s I/O` | `None` | <= 5% CPU mean, <= 250 MB RAM | Pending Teammate Baseline (Member 2 Phase 1) |
| 10 | Recovery RPO / RTO & restore hash verification | `minutes, % verified` | `None` | 100% SHA-256 verified restore | Pending Teammate Baseline (Member 3 Phase 3) |
| 11 | Time to detect agent tampering | `seconds` | `None` | <= 15.0 s heartbeat/integrity alert | Pending Teammate Baseline (Members 2 & 4 Phase 4) |
| 12 | Local explanation latency (SHAP TreeExplainer) | `ms / window` | `84.723` | < 500 ms / window | Met |

## 2. Model Loading Cost (`P-19`)

- `risk_rf.joblib`: `25.89 MB`
- `stage_rf.joblib`: `31.31 MB` (total `57.2 MB`)
- Eager load (`lazy_stage=False`): `3599.03 ms`
- Lazy live load (`lazy_stage=True`, SHA-256 verified): `281.38 ms` (saved `3317.65 ms`)

## 3. Per-Deployment Prior-Shift Recalibration (`RGX-M1`)

| Target Prevalence | Rec. Threshold | Expected TPR | Expected FPR | Projected PPV |
|---|---:|---:|---:|---:|
| `prevalence_0.01` | `0.95` | `0.8653` | `0.0078` | `0.528128` |
| `prevalence_0.001` | `0.95` | `0.8653` | `0.0078` | `0.09984` |
| `prevalence_0.0001` | `0.95` | `0.8653` | `0.0078` | `0.01096` |
