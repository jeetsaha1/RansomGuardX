# Member 1 Handoff Summary (To Members 2, 3, and 4)

**From:** Member 1 (Detection, ML & Evaluation Lead)  
**Scope Completed Solo (Phases 0–6):**
- **Phase 0 (`P-01`, `P-02`, `P-13`–`P-18`, `RGX-D1`, `RGX-F1`, `RGX-M1`, `RGX-V1` draft):** Live stage/isolation suppression (`stage="Unavailable"` when missing), full `ata_read`+`ata_write` rebuild pipeline, Feature Feasibility Matrix (`Option A` selected), aligned `STAGE_LABEL_RULE`, LOFO & state-machine evaluation with explicit per-unit metrics, and `P-02` `config.yaml` live-risk calibration from `docs/LIVE_BASELINE.md`.
- **Phase 1 (`RGX-F1`):** Shared `FeatureBuilder`, `SURVIVING_LIVE_FEATURES`, `LIVE_FEATURE_POLICY`, `canonical_events_to_bin()` bridge for `CanonicalEvent`, and `src/train/train_live.py` (`Option A` calibrated live trainer), verified by `tests/test_parity.py`.
- **Phase 2–3 (`P-17`, `RGX-E1`, `RGX-E3`, `RGX-M1`):** `shap.TreeExplainer` + fallback (`src/runtime/explain.py`), entropy-family grouping + `confidence` + schema/model/calibration version stamping + `build_policy_input()` in `src/runtime/risk_engine.py`, `src/train/recalibrate.py` (`adjust_prior_odds`, deployment threshold sweeps, and read-only `evaluate_analyst_feedback` with no automatic retraining).
- **Phase 4 (`P-19`):** Pre-load SHA-256 verification + `lazy_stage` loading (`ModelBundle`, cutting live startup load from `3599 ms` to `281 ms`) + `compress=3` serialization + optional `signature_verifier` hook for Member 4.
- **Phase 5–6:** `src/features/fleet_features.py` (`compute_fleet_features`, `FLEET_FEATURES`) and `src/train/benchmark_report.py` generating `docs/BENCHMARK_REPORT.md` and `docs/reports/threshold_benchmark_report.json`.

---

## 1. Contracts & Interfaces Ready for Consumers

- **Shared Feature & Canonical Bridge (`src/features/feature_builder.py`):**
  - `FEATURES` (14 Replay features, `FEATURE_SCHEMA_VERSION = "1.0.0"`, `bin_width_s = 1.0`).
  - `SURVIVING_LIVE_FEATURES` (7 live-feasible features), `live_events_to_bin()`, `canonical_events_to_bin()`, `live_feature_status()`, `extract_surviving_features()`.
- **Risk Engine & Policy Adapter (`src/runtime/risk_engine.py` -> Member 3 `PolicyEngine`):**
  - `RiskEngine.update(...)` returns `ts`, `entity`, `raw`, `risk`, `confidence`, `state`, `trajectory`, `slope`, `stage`, `stage_probs`, `explanation`, `explanation_meta`, `evidence_families` (`stage_corroboration_allowed` / `live_signals`), `recommend_isolation`, `feature_status`, `feature_schema_version`, `model_version`, and `calibration_version`.
  - `build_policy_input(prediction, attribution_class=...)` maps `RiskEngine` outputs directly to `PolicyEngine.evaluate_incident(...)`.
- **Option A Live Trainer & Deployment Recalibration (`src/train/train_live.py`, `src/train/recalibrate.py`):**
  - Run `python -m src.train.train_live --data <live_windows.jsonl|parquet>` once labelled live + simulator telemetry is collected to produce `live_risk_rf.joblib` and `live_meta.json`.
  - Use `recalibrate_for_deployment()` for target prevalence thresholds (`docs/reports/recalibration_report.json`) and `evaluate_analyst_feedback()` for reviewed FP/FN evaluation (`retrained: False`).
- **Model Integrity & Lazy Live Load (`src/common/models.py`):**
  - `ModelBundle(lazy_stage=True)` verifies SHA-256 checksums before loading and defers deserializing the `31.31 MB` `stage_rf.joblib` unless `models.stage` is accessed.

---

## 2. What Still Requires Teammate Telemetry / Team Sign-Off

1. **Member 2 (Live Simulator Telemetry):** Feed controlled simulator + benign live recordings into `python -m src.train.train_live` so `live_risk_rf.joblib` uses real host-collected training traces (not zero-shot RanSAP).
2. **Member 2 & 3 (Benchmark Rows #6–#11):** Run Phase 1 attribution/queue/resource benchmarks and Phase 3 recovery drills so `src/train/benchmark_report.py` can populate rows `#6`–`#11` in `docs/THRESHOLD_DOCUMENT.md`.
3. **All 4 Members (`RGX-V1` & `RGX-E1`):** Formal 4-member sign-off on `docs/THRESHOLD_DOCUMENT.md` thresholds and human analyst audit of `docs/STAGE_LABEL_VERIFICATION.md`.
