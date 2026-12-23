# Member 1 Handoff Summary (To Members 2, 3, and 4)

**From:** Member 1 (Detection, ML & Evaluation Lead)  
**Scope Completed Solo:** Phase 0 (`P-01`, `P-13`–`P-18`, `RGX-D1`, `RGX-F1`, `RGX-M1`, `RGX-V1` draft), Phase 1 shared surviving-feature parity scaffold, Phase 2 offline ML & evaluation (`P-17`, `RGX-E1`, `RGX-E3`, RanSMAP cross-dataset, anomaly/temporal baselines), and `P-19` SHA-256 pre-load integrity verification.

---

## 1. Contracts & Interfaces Ready for Consumers

- **Shared Feature Contract (`src/features/feature_builder.py`):**
  - `FEATURES` (14 Replay features, `FEATURE_SCHEMA_VERSION = "1.0.0"`, `bin_width_s = 1.0`).
  - `SURVIVING_LIVE_FEATURES` (7 live-feasible features: `n_w_sum`, `bytes_w_sum`, `ent_mean_w`, `ent_max_w`, `hi_ent_frac_w`, `d_nw_rate`, `d_hi_ent`) + `live_events_to_bin()` + `extract_surviving_features()`, verified by `tests/test_parity.py`.
- **Risk Engine Output (`src/runtime/risk_engine.py`, consumed by Members 3 & 4):**
  - `RiskEngine.update(...)` returns: `ts`, `entity`, `raw`, `risk` (EMA), `state`, `trajectory`, `slope`, `stage` (`"Unavailable"` when `features_available=False`), `stage_probs`, `explanation` (top-5 local SHAP via `src/runtime/explain.py`, with z-score fallback), `explanation_meta`, `evidence_families` (`RGX-E1`: `risk_rf` + `stage_rf` grouped as 1 family; `stage_corroboration_allowed: False` until human review), `feature_status` (`Direct`/`Proxy`/`Missing`), and `recommend_isolation` (`False` when features are missing).
- **Model Integrity (`src/common/models.py`):**
  - `ModelBundle` verifies `models/checksums.sha256` before loading `risk_rf.joblib`, `stage_rf.joblib`, and `meta.json` (`P-19` / `RGX-S3` prep; verified by `test_model_bundle_rejects_tampered_artifact`).

---

## 2. What Remains Joint / Blocked on Members 2, 3, and 4

1. **For Member 2 (Phase 0 Task 10 & Phase 1):**
   - Fix `scripts/record_baseline.py` (`P-22`) and record 2+ hours of diverse benign live activity (`docs/LIVE_BASELINE.md`).
   - Build canonical event schema v1 + Windows OS telemetry adapter (`P-03`, `P-04`) and collect labelled live simulator telemetry so Member 1 can calibrate live rule weights (`P-02`), train the **Option A live model** (`docs/FEATURE_FEASIBILITY.md`), and extend `tests/test_parity.py` to live canonical events.
2. **For Member 3 (Phase 3):**
   - Consume `risk`, `state`, `evidence_families`, and `feature_status` in the policy engine (never treating `stage_rf` as independent from `risk_rf` or using `stage` when `stage_corroboration_allowed` is `False`).
3. **For Member 4 (Phases 0, 3, 4, 5–6):**
   - Wrap `ModelBundle` SHA-256 checks with cryptographic signatures (`RGX-S3`), store `feature_status` / `evidence_families` / `explanation_meta` in the new incident/evidence DB tables (`P-21`), and lock all numeric gates in `docs/THRESHOLD_DOCUMENT.md` (`RGX-V1`) once Phase 1 live baselines are recorded.
4. **Human Analyst Review (`RGX-E1`):**
   - Review the 12 sampled traces in `docs/STAGE_LABEL_VERIFICATION.md` before enabling `stage_labels_human_verified: true`.
