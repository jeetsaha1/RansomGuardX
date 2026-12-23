# Live-vs-Replay Feature Feasibility Matrix (`RGX-F1`)

**Owner:** Member 1 (Detection, ML & Evaluation Lead)  
**Reviewers:** Member 2 (Telemetry), Member 3 (Policy)  
**Status:** Phase 0 Approved Matrix — **Option A Selected** (`RGX-F1`, `P-13`, `P-14`)  
**Feature Schema Version:** `1.0.0` (`bin_width_s = 1.0`)

---

## 1. Audit Facts (`P-13`, `P-14`)

1. **RanSAP vs. Prototype Mismatch (`P-13`):** The original prototype `features_final.parquet` (`59,973` rows) loaded write traces only, leaving `n_r_sum`, `overwrite_mean`, and `d_overwrite` identically `0.0` everywhere and collapsing `w_r_ratio` to `n_w_sum`. Rebuilding from both `ata_read.csv` and `ata_write.csv` (`60,484` rows) restored all 14 features in the **Replay** path (`n_r_sum > 0` in `57,374` rows; `overwrite_mean > 0` in `41,692` rows).
2. **Storage-Layer vs. File-Layer Gap (`P-14`):** RanSAP captures hypervisor block-level DMA I/O (`LBA`, 4 KiB sector granules, 1 GiB disk regions). A live `watchdog` folder watcher (and even file-level OS telemetry) does not observe LBA sectors or disk regions directly.

---

## 2. Per-Feature Feasibility Matrix (14 Replay Features)

| # | Feature | Replay Meaning (`1.0 s` bin, `10 s` window) | Watchdog-Only Live Status | Windows OS Telemetry (ETW) Status | Decision / Policy |
|---:|---|---|---|---|---|
| 1 | `n_r_sum` | Read I/O count sum | **Unavailable** | **Proxy** (file read ops) | Missing in watchdog mode (`P-01`); live model uses file read ops only if ETW adapter supplies them |
| 2 | `n_w_sum` | Write I/O count sum | **Proxy** (modified/created file events) | **Direct/Proxy** (file write ops) | Not equivalent to 4 KiB DMA blocks; cannot feed RanSAP `risk_rf` directly |
| 3 | `bytes_w_sum` | Written byte sum | **Proxy** (system `psutil` disk write bytes, unattributed) | **Direct/Proxy** (per-process ETW write bytes) | Requires OS telemetry attribution (`P-04`) |
| 4 | `w_r_ratio` | `n_w_sum / (n_r_sum + 1)` | **Unavailable** | **Proxy** | Requires read telemetry; missing in watchdog-only mode |
| 5 | `ent_mean_w` | Write-weighted mean Shannon entropy (`[0, 8]`) | **Proxy** (bounded 64 KiB sample on ≤5 modified files/s) | **Proxy** (bounded sampling on write events) | Validate sampling bias & cost in Phase 1 (`P-03`) |
| 6 | `ent_max_w` | Max write entropy across window | **Proxy** (bounded sampling) | **Proxy** (bounded sampling) | Validate sampling bias & cost in Phase 1 |
| 7 | `hi_ent_frac_w` | Write-weighted fraction of `entropy >= 7.0` | **Proxy** (bounded sampling) | **Proxy** (bounded sampling) | Contextual only; never standalone proof (`RGX-E1`) |
| 8 | `overwrite_mean` | Write-weighted fraction overwriting granules read in last 3 bins | **Unavailable** | **Proxy** (repeated writes to same file/offset) | Missing in watchdog mode; needs offset/handle telemetry |
| 9 | `uniq_w_sum` | Sum of unique written 4 KiB granules | **Unavailable** | **Proxy** (unique files touched per bin) | File count ≠ block granule count (`P-14`) |
| 10 | `top_region_mean` | Write share concentrated in top 1 GiB LBA region | **Unavailable** | **Unavailable** | Block LBA region has no honest file-level equivalent (`P-14`) |
| 11 | `seq_mean` | Fraction of sequential LBA writes | **Unavailable** | **Unavailable / Weak Proxy** | File-level write order ≠ block LBA sequentiality (`P-14`) |
| 12 | `d_nw_rate` | Second-half minus first-half write-rate delta | **Proxy** (file-event rate delta) | **Proxy** (write-op delta) | Inherits `Proxy` classification from `n_w_sum` |
| 13 | `d_hi_ent` | Second-half minus first-half high-entropy delta | **Proxy** (bounded sample delta) | **Proxy** (bounded sample delta) | Inherits `Proxy` classification from `hi_ent_frac_w` |
| 14 | `d_overwrite` | Second-half minus first-half overwrite delta | **Unavailable** | **Proxy** | Inherits `Unavailable` (watchdog) / `Proxy` (ETW) from `overwrite_mean` |

---

## 3. Architectural Decision: **Option A (Live-Trained Model)**

Per blueprint Section 6.1 (`RGX-F1`), because block-level features (`top_region_mean`, `seq_mean`, `uniq_w_sum`) are `Unavailable` or non-equivalent `Proxy` quantities in live host telemetry:

1. **Replay Path (`ReplayEngine`):** Retains the RanSAP-trained `risk_rf.joblib` and `stage_rf.joblib` (with all 14 features marked `Direct`) as the replay demonstration and regression oracle.
2. **Live Path (`LiveCollector` — Phase 0):** Sets `features_available=False` and `feature_status="Missing"` on all 14 RanSAP features. `RiskEngine` suppresses `stage_rf` (`stage="Unavailable"`) and `recommend_isolation=False` (`P-01`), relying strictly on the rule-based channel until a live model is trained.
3. **Live Path (`Option A` — Phase 1):** Member 1 and Member 2 will collect labelled live telemetry (2+ hours of diverse benign workloads via `scripts/record_baseline.py` + controlled simulator runs in an isolated VM) and train/calibrate a dedicated live model strictly on live-observable features (`Proxy`/`Direct` OS file & process telemetry), with live/replay parity tests on the shared feature schema.
