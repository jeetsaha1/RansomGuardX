# RansomGuard X: Results and Honest Evaluation

*Updated from Kaggle Phase 0 reproduction & `P-13` raw-bin rebuild (`bin_width_s = 1.0 s`, `RGX-D1`).*
*Machine-readable reports stored in `docs/reports/` (`eval_phase0_report.json`, `eval_rebuilt_report.json`, `shap_benchmark.json`).*

---

## 1. Window-Level (`per_bin`) Test Metrics (`split == "test"`)

### 1.1 Model & Pipeline Comparison

| Model / Run | Unit | Bins (`N`) | ROC-AUC | PR-AUC | Precision | Recall | F1 | FPR | Brier | FP | FN |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **Rebuilt Risk RF (`ata_read` + `ata_write`, `P-13` fixed)** | `per_bin` | 12,207 | **0.9922** | 0.9927 | **0.9639** | 0.9639 | **0.9639** | **0.0478** | **0.0316** | **251** | 251 |
| Baseline Decision Tree (rebuilt) | `per_bin` | 12,207 | 0.9580 | 0.9648 | 0.9310 | 0.8807 | 0.9052 | 0.0865 | 0.0765 | 454 | 830 |
| Baseline Logistic Regression (rebuilt) | `per_bin` | 12,207 | 0.8859 | 0.9240 | 0.8926 | 0.7344 | 0.8058 | 0.1171 | 0.1382 | 615 | 1,848 |
| Reproduced Prototype Risk RF (write-only, `P-18`) | `per_bin` | 12,102 | 0.9918 | **0.9932** | 0.9544 | **0.9654** | 0.9599 | 0.0607 | 0.0324 | 317 | **238** |
| Reproduced Prototype Decision Tree | `per_bin` | 12,102 | 0.9498 | 0.9595 | 0.9626 | 0.8596 | 0.9081 | 0.0440 | 0.0763 | 230 | 966 |
| Reproduced Prototype Logistic Regression | `per_bin` | 12,102 | 0.8687 | 0.9148 | 0.8702 | 0.7089 | 0.7813 | 0.1392 | 0.1470 | 727 | 2,002 |

### 1.2 Prior-Shift Recalibration (`RGX-M1`)

The RanSAP corpus is ~50% benign / ~50% ransomware (`181` vs `181` traces). Real endpoints are heavily benign, so raw corpus precision overstates operational precision:

| Assumed Ransomware Prevalence ($\pi$) | Write-Only Prototype PPV | Rebuilt (`P-13` Fixed) PPV |
|---:|---:|---:|
| `1%` (`0.01`) | `0.1384` | **`0.1692`** |
| `0.1%` (`0.001`) | `0.0157` | **`0.0198`** |
| `0.01%` (`0.0001`) | `0.0016` | **`0.0020`** |

---

## 2. End-to-End State Machine (`per_trace` & `per_endpoint_hour`, `bin_width_s = 1.0 s`)

Evaluated through `RiskEngine` (EMA $\alpha = 0.3$, `High >= 60`, `Critical >= 80`, 3-bin escalation / 5-bin de-escalation debounce) over the `73` held-out test traces (`37` ransomware, `36` benign):

| Metric | Unit | Write-Only Prototype | Rebuilt (`P-13` Fixed) |
|---|---|---:|---:|
| Ransomware traces reaching `High` | `per_trace` | `37 / 37` | `37 / 37` |
| Trace detection rate (95% Wilson CI) | `per_trace` | `[0.9059, 1.0]` | `[0.9059, 1.0]` |
| Median time to `High` (after 10-bin warmup) | `seconds (1.0 s bin)` | `2.0 s` | `3.0 s` |
| 90th percentile time to `High` | `seconds (1.0 s bin)` | `3.0 s` | `3.0 s` |
| Benign hours evaluated | `endpoint-hours` | `1.4511 h` | `1.4583 h` |
| Benign false `High`/`Critical` alerts | `alerts` | `13` | `15` |
| Benign false alerts per endpoint-hour | `alerts / endpoint-hour` | `8.9587` | `10.2857` |

*Note: The earlier snapshot's `11 s` median / `12 s` p90 time-to-High included the 10-bin (`10 s`) warmup period; `RiskEngine` reaches `High` `2–3 s` after warmup completes.*

---

## 3. Leave-One-Family-Out (LOFO) Unseen-Family Evaluation (`P-15`)

Each row retrains on `train + val` with the named family excluded and evaluates on **all traces of the held-out family + benign test traces** (rebuilt `P-13`-fixed features):

| Held-Out Family | Traces Detected | Wilson 95% CI | Median Time to High | ROC-AUC (`per_bin`) | PR-AUC (`per_bin`) | F1 (`per_bin`) | FPR (`per_bin`) |
|---|---:|---|---:|---:|---:|---:|---:|
| `aescrypt` | `6 / 8` | `[0.4093, 0.9285]` | `7.0 s` | `0.9066` | `0.7903` | `0.7321` | `0.0413` |
| `cerber` | `19 / 19` | `[0.8318, 1.0]` | `6.0 s` | `0.9886` | `0.9797` | `0.9397` | `0.0490` |
| `darkside` | `19 / 19` | `[0.8318, 1.0]` | `4.0 s` | `0.9922` | `0.9918` | `0.9606` | `0.0440` |
| `gandcrab4` | `19 / 19` | `[0.8318, 1.0]` | `4.0 s` | `0.9924` | `0.9909` | `0.9575` | `0.0406` |
| `ryuk` | `23 / 23` | `[0.8569, 1.0]` | `5.0 s` | `0.9951` | `0.9921` | `0.9613` | `0.0440` |
| `sdelete` | `8 / 8` | `[0.6756, 1.0]` | `4.0 s` | `0.9989` | `0.9826` | `0.8380` | `0.0501` |
| `sodinokibi` | `43 / 43` | `[0.9180, 1.0]` | `11.0 s` | `0.9759` | `0.9829` | `0.9169` | `0.0390` |
| `teslacrypt` | `20 / 20` | `[0.8389, 1.0]` | `4.0 s` | `0.9908` | `0.9746` | `0.9242` | `0.0490` |
| `wannacry` | `22 / 22` | `[0.8513, 1.0]` | `4.0 s` | `0.9973` | `0.9892` | `0.9408` | `0.0512` |

---

## 4. Entropy Ablation (`RGX-E1`) & Feature Restoration (`P-13`)

Dropping all four entropy features (`ent_mean_w`, `ent_max_w`, `hi_ent_frac_w`, `d_hi_ent`) leaves 10 non-entropy features:

| Evaluation Set (`per_bin`) | ROC-AUC | PR-AUC | Precision | Recall | F1 | FPR |
|---|---:|---:|---:|---:|---:|---:|
| Rebuilt (`P-13` fixed, **with** entropy) | 0.9922 | 0.9927 | 0.9639 | 0.9639 | 0.9639 | 0.0478 |
| Rebuilt (`P-13` fixed, **without** entropy) | **0.9829** | **0.9863** | **0.9602** | **0.9254** | **0.9425** | **0.0509** |
| Write-only prototype (**without** entropy) | 0.9712 | 0.9769 | 0.9297 | 0.9099 | 0.9197 | 0.0905 |

Adding real `ata_read.csv` counts (`n_r_sum > 0` in `57,374 / 60,484` rows) and read-before-write `overwrite_mean > 0` (`41,692 / 60,484` rows) cut the non-entropy false-positive rate from `9.05%` to `5.09%`.

---

## 5. Stage Prediction & Explainability Benchmark (`P-16`, `P-17`)

- **Aligned Stage Label Rule (`P-16`):** Weak labels derived in `src/data/labels.py` using `hi_ent_frac_w >= 0.5 AND n_w_sum >= P50; Stage 2 = 5 consecutive True bins` (matching `models/meta.json`; `sdelete` excluded from stage training because it never reaches Stage 2).
- **Rebuilt Test Confusion Matrix (ransomware test rows; actual `[0, 1, 2]` × predicted `[0, 1, 2]`):**
  ```text
  [[   0,    0,    0],
   [  72, 2157,  164],
   [  74,  541, 3862]]
  ```
- **Median Stage 1 → Stage 2 Lead Time:** `28.0 s` (`30.0 s` on the write-only baseline).
- **SHAP `TreeExplainer` Benchmark (`P-17`):** `84.723 ms / window` measured across 100 test windows (`docs/reports/shap_benchmark.json`), well within the `1.0 s` bin budget for Phase 2 replacement of the `importance × z` heuristic.

---

## 6. Phase 2: RanSMAP Cross-Dataset, Evasion (`RGX-E3`) & Cross-Dataset Entropy Ablation (`RGX-E1`)

Evaluated the RanSAP-trained `models/` (`P-13` rebuilt) zero-shot on **RanSMAP** (`54,452` windows across `250` ransomware runs + `40` benign runs on Windows 10 `i3-gen12/ddr4-2133-16g`, `docs/reports/eval_ransmap_report.json`):

### 6.1 Subset & Unseen-Family Transfer

| RanSMAP Subset / Family | Unit | Ransomware Traces | Benign Hours | Recall / Detection | Benign False Alerts/hr | Notes |
|---|---|---:|---:|---|---|---|
| `original` (all 12 apps/families) | `per_bin` / `per_trace` | `80 / 80` (`95% CI [0.9542, 1.0]`) | `2.0603 h` | `ROC-AUC 0.9343`, `F1 0.8942`, median `9.0 s` | **`68.44 / hr`** (`FPR 0.3671`) | Severe Win7→Win10 benign shift (`RGX-P3`) |
| `original` — **`LockBit`** (unseen) | `per_trace` | `10 / 10` (`[0.7225, 1.0]`) | — | Bin pos rate `0.9564`, median `13.5 s` | — | 100% trace detection |
| `original` — **`REvil`** (unseen) | `per_trace` | `10 / 10` (`[0.7225, 1.0]`) | — | Bin pos rate `0.8588`, median `18.5 s` | — | 100% trace detection |
| `original` — **`Conti`** (unseen) | `per_trace` | `10 / 10` (`[0.7225, 1.0]`) | — | Bin pos rate `0.9712`, median `9.5 s` | — | 100% trace detection |
| `conti_variants` (`Conti_01`–`07`) | `per_trace` | `70 / 70` (`[0.9480, 1.0]`) | — | Bin recall `0.9685`, median `5.0 s`, p90 `10.1 s` | — | Variant robustness |
| `mix_interleaved` (concurrent benign + RW) | `per_trace` | `100 / 100` (`[0.9630, 1.0]`) | — | Bin recall `0.8887`, median `4.0 s`, p90 `37.2 s` | — | Tail latency rises to `37.2 s` under concurrent benign load |

**Cross-dataset benign breakdown (`original`, zero-shot RanSAP model):** `Idle` `93.40` alerts/hr (`FPR 0.6012`), `Office` `75.16` alerts/hr (`FPR 0.4044`), `Zip` `57.97` alerts/hr (`FPR 0.3101`), `Firefox` `49.29` alerts/hr (`FPR 0.1706`). This directly confirms **`RGX-P3`**: models trained on one OS/hardware telemetry domain must not be deployed unmodified on another without domain recalibration / live retraining (Option A).

### 6.2 Adversarial Evasion Stress Set (`RGX-E3`) & Cross-Dataset Entropy Ablation (`RGX-E1`)

| Test Condition (`RanSMAP original`) | Bin Metric / Recall | Traces Detected | Median / p90 Latency |
|---|---:|---:|---:|
| `throttled_25pct` (write counts/bytes × `0.25`) | Recall `0.9342` | `80 / 80` (`[0.9542, 1.0]`) | `8.0 s / 20.1 s` |
| `intermittent_50pct` (alternating bin entropy diluted) | Recall `0.9414` | `80 / 80` (`[0.9542, 1.0]`) | `9.0 s / 19.1 s` |
| `slow_spread_regions` (`top_region_mean <= 0.25`, `seq <= 0.35`) | Recall `0.9952` | `80 / 80` (`[0.9542, 1.0]`) | `5.0 s / 5.0 s` |
| **Entropy ablation (`RGX-E1`, no entropy features)** | **`ROC-AUC 0.6801`, `F1 0.7102`, `FPR 0.4242`** | — | Cross-dataset generalization drops sharply without entropy |

### 6.3 Temporal & Unsupervised Anomaly Comparison (Phase 2)

Evaluated via `src/train/eval_anomaly.py` (`docs/reports/eval_anomaly_temporal_report.json`) against the calibrated `Risk RF` baseline:

| Model | Dataset | ROC-AUC (`per_bin`) | PR-AUC | Precision | Recall | F1 | FPR | Decision |
|---|---|---:|---:|---:|---:|---:|---:|---|
| `IsolationForest` (benign-only `train`, 95th pct `val` thr) | RanSAP `test` | 0.8845 | 0.9247 | 0.9544 | 0.6501 | 0.7734 | 0.0411 | Does not beat RF; corroborating signal only |
| `IsolationForest` (zero-shot transfer) | RanSMAP `original` | 0.8432 | 0.9290 | **0.9463** | 0.6124 | 0.7436 | **0.0746** | Much lower cross-domain FPR (`7.46%` vs `36.71%`) |
| `HistGradientBoosting` (temporal lag-2 `[t, t-1, t-2]`) | RanSAP `test` | **0.9933** | **0.9949** | **0.9756** | **0.9667** | **0.9711** | **0.0320** | Beats RF on same-domain RanSAP (`33%` lower FPR) |
| `HistGradientBoosting` (zero-shot transfer) | RanSMAP `original` | 0.9462 | 0.9778 | 0.8494 | 0.9376 | 0.8914 | 0.3566 | Still exhibits Win7→Win10 benign shift; keep RF baseline until live retraining |

---

## 7. Honest Limits & Outstanding Work

1. **Weak stage labels:** Stage labels are heuristically derived, not human-annotated (`RGX-E1` requires human-verified stage labels on a sample of traces before stage output is treated as independent corroboration).
2. **Operational false-alert burden:** Even at `4.78%` `per_bin` FPR, the RanSAP benign corpus (`excel`, `firefox`, `zip`) produces `10.29` false High/Critical alerts per endpoint-hour (`RGX-M1`), and `aescrypt` drops to `6/8` traces when held out in LOFO.
3. **Dataset era & execution scope:** RanSAP reflects 2021–2022 families (`GandCrab`, `Ryuk`, `Sodinokibi`, etc.); no live ransomware was executed.
4. **Pending Phase 1–2 items:**
   - **2-hour local live baseline** (`LIVE_BASELINE.md`, `P-22`, `P-02`) and **Option A live-trained model** (`docs/FEATURE_FEASIBILITY.md`).
   - **Phase 2 RanSMAP** (`LockBit`, `REvil`, `Conti`, concurrent `mix/` evasion `RGX-E3`) and broader benign workloads (backup, database, sync, media).
   - **Deferred classifiers:** NapierOne file classifier and CIC-MalMem memory classifier remain deferred until Phase 2 gates pass.

---

## P-02 Live Risk Calibration (Phase 0)

- **Baseline source:** `docs/LIVE_BASELINE.md` (`7,200.94 s` / `2.00 endpoint-hours`, `7,200` `1.0 s` windows on Windows 11, Python 3.11) recorded `0` debounced High/Critical alerts (`0.0 / endpoint-hour`) and `0` honeypot hits, while benign disk write throughput reached `write_mb_per_s` p99.9 = `150.75 MB/s` (p99.9 `files_modified_per_s = 5.00`, `files_renamed_per_s = 0.00`, `encrypted_looking_per_s = 0.00`, `new_extensions_per_s = 0.00`, `live_risk = 10.21`, `ema_risk = 11.40`).
- **Calibration (`config.yaml` `live_risk`, `calibration_version: "0.2.0"`):** Moved hardcoded weights, denominators, and `honeypot_floor: 85.0` from `src/runtime/live_collector.py` into `config.yaml` and raised `denominators.write_mb` from `50.0` (which saturated completely below the benign `150.75 MB/s` p99.9) to `200.0` while preserving `calculate_live_risk()` positional defaults for compatibility.

