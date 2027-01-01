# RansomGuardX Requirement & Finding Traceability Matrix (`RGX-C1`)

**Owner:** Member 4 (Platform, Security & Integration Lead)  
**Reviewers:** Members 1, 2, 3  
**Companion Docs:** 4-Member Implementation Plan v3 • Master Project Documentation v2.1

---

## 1. Blueprint Requirements Traceability (`RGX-*`)

| ID | Capability | Owner | Backup | Target Phase | Implementation & Contract | Verification Test(s) | Status |
|---|---|---|---|---|---|---|---|
| `RGX-F1` | Live feature feasibility study & surviving feature library | Member 1 | Member 2 | Phase 0–1 | `docs/FEATURE_FEASIBILITY.md`, `src/features/feature_builder.py` | `tests/test_parity.py`, `tests/test_backend.py` | Implemented (Phase 0–1 parity scaffold) |
| `RGX-M1` | Evaluation unit, prior-shift recalibration, statistical limits | Member 1 | Member 4 | Phase 0–3 | `src/train/evaluate.py`, `docs/RESULTS.md` | `tests/test_pipeline.py` | Implemented (offline); Phase 3 live recalibration pending |
| `RGX-E1` | Entropy independence & stage-label human verification | Member 1 | Member 2 | Phase 2 | `src/runtime/risk_engine.py`, `docs/STAGE_LABEL_VERIFICATION.md` | `tests/test_backend.py` | Implemented (`stage_labels_human_verified: false`) |
| `RGX-E3` | Bin definition & adversarial evasion evaluation | Member 1 | Member 2 | Phase 0, 2 | `docs/reports/eval_ransmap_report.json` | `tests/test_pipeline.py` | Implemented |
| `RGX-D1` | Confirmed `1.0 s` bin width recorded in config & meta | Member 1 | Member 2 | Phase 0 | `config.yaml`, `models/meta.json` | `tests/test_pipeline.py` | Implemented |
| `RGX-V1` | Threshold Document gate & numeric pass criteria | Member 1 (draft) / Member 4 (custody) | All | Phase 0–2 | `docs/THRESHOLD_DOCUMENT.md`, `docs/LIVE_BASELINE.md` | Manual sign-off + CI gates | Draft populated; pending team sign-off |
| `RGX-A1` | Attribution classes (`DIRECT_OS`, `TEMPORAL`, `REMOTE_SHARE`, `INJECTION_SUSPECTED`, `UNKNOWN`) | Member 2 | Member 1 | Phase 1, 5 | `src/common/event_schema.py`, `docs/CANONICAL_EVENT_SCHEMA_V1.md` | `tests/test_event_schema.py` | Schema merged; OS adapter in `member-2` PR |
| `RGX-O1` | Overload priority classes (`P0`/`P1`/`P2`) & collector health | Member 2 | Member 4 | Phase 1 | `src/runtime/live_collector.py` | `tests/test_backend.py` | Health metrics merged; bounded queues in `member-2` PR |
| `RGX-R1` | Time-bounded response & reversible-first fail-safe tier | Member 3 | Member 1 | Phase 3 | `src/response/policy_engine.py`, `docs/POLICY_CONTRACT.json` | `tests/test_policy_engine.py` | Core implemented (Dry-run) |
| `RGX-R2` | Quarantine target types, pre-action manifests, rollback | Member 3 | Member 2 | Phase 3 | `src/response/isolate.py`, `docs/PLAYBOOK_CONTRACT.json` | `tests/test_response.py`, `tests/test_backend.py` | Implemented (Manifest-first + verified release) |
| `RGX-R3` | Backup-targeting indicators (`backup_tamper`) | Member 3 | Member 2 | Phase 1–3 | `src/response/backup_indicators.py` | `tests/test_backup_indicators.py` | Implemented (Regex detector) |
| `RGX-S1` | Minimum security slice (auth, 4 roles, MFA, approver identity) | Member 4 | Member 3 | Phase 3 | `src/common/security.py`, `src/api/main.py`, `src/common/db.py` | `tests/test_platform_security.py` | Implemented |
| `RGX-S2` | Protected localhost/response APIs & server-resolved targets | Member 4 | Member 3 | Phase 0, 3 | `src/api/main.py`, `src/common/db.py` (`evidence`) | `tests/test_platform_security.py` | Implemented |
| `RGX-S3` | Policy anti-rollback, signed models (`checksums.sig`), hash-chained audit, off-host forwarding, killed-agent heartbeat timeout & offline reconnection | Member 4 | Member 1 | Phase 4–5 | `src/common/signing.py`, `src/common/models.py`, `src/common/db.py`, `src/common/offline_buffer.py`, `src/api/main.py` | `tests/test_platform_security.py`, `tests/test_backend.py` | Implemented |
| `RGX-G1` | Security-first sequencing rule (dry-run until security slice) | Member 4 | Member 3 | Phase 0–3 | `config.yaml`, `src/api/main.py`, `src/response/isolate.py` | `tests/test_response.py`, `tests/test_platform_security.py` | Enforced |
| `RGX-C1` | Owner & acceptance test traceability matrix + Phase 6 Security Test Report | Member 4 | Member 1 | Phase 0, 6 | `docs/TRACEABILITY_MATRIX.md`, `docs/SECURITY_TEST_REPORT.md` | CI review | Active |
| `RGX-T1` | Technology constraints (FastAPI, TLS proxy, key custody, signed models) | Member 4 | Member 2 | Phase 1 | `docs/DEPLOYMENT_SECURITY.md`, `src/common/models.py`, `src/api/main.py` | `tests/test_platform_security.py` | Implemented |
| `RGX-T2` | Attacker-aware threat model | Member 4 | Member 2 | Phase 0–1 | `docs/THREAT_MODEL.md` | `tests/test_platform_security.py` | Documented & tested |
| `RGX-U1` | Dashboard additions (feature badges, unack Critical, investigation, audit/forwarding) | Member 4 | Member 3 | Phase 1–3 | `src/dashboard/app.py`, `src/api/main.py` | `tests/test_backend.py`, `tests/test_platform_security.py` | Implemented |
| `RGX-N1` / `T5` / `T6` | Non-goals, controlled simulator testing, privacy & retention rules | Member 4 | Member 3 | Phase 0, 6 | `docs/PRIVACY_AND_RETENTION.md`, `docs/THREAT_MODEL.md`, `src/common/db.py` | `tests/test_event_schema.py`, `tests/test_platform_security.py` | Enforced |

---

## 2. Prototype Audit Findings Closure (`P-01` .. `P-22`)

| Finding | Owner | Implemented Fix | Regression Test Coverage |
|---|---|---|---|
| `P-01` | Member 1 | Stage `"Unavailable"` & `recommend_isolation=False` when live features missing | `BackendTests.test_missing_features_suppresses_stage_and_isolation` |
| `P-02` | Member 1 | Live 2h baseline recorded in `docs/LIVE_BASELINE.md`; weights calibration pending | `BackendTests.test_record_baseline_uses_live_collector_pipeline` |
| `P-06` | Member 4 | Explicit `source` filtering (`REPLAY`/`LIVE`) in `db.py` & API routes | `PlatformSecurityTests.test_p06_replay_and_live_source_separation` |
| `P-07` | Member 2 | Incident reopens after close/release in `LiveCollector` | `BackendTests.test_live_collector_reopens_incident_after_release` |
| `P-09` | Members 4, 3 | RBAC auth required on `/response/*`, `/live/*`, `/ws`; raw paths/PIDs rejected | `PlatformSecurityTests.test_p09_unauthenticated_and_raw_targets_refused` |
| `P-10`, `P-11`, `P-12` | Member 3 | Manifest-first quarantine, SHA-256, `create_time` guard, `.bak` + hash release | `TestResponseEngine.*` (`tests/test_response.py`) |
| `P-13`..`P-18` | Member 1 | Pipeline restored, `P-13` read+write rebuild, LOFO, SHAP explanations | `PipelineTests.*`, `ParityTests.*` |
| `P-19` | Members 1, 4 | Pre-load SHA-256 manifest verification + optional HMAC signature check | `BackendTests.test_model_bundle_rejects_tampered_artifact`, `PlatformSecurityTests.test_signed_models_and_policy_anti_rollback` |
| `P-20` | Member 4 | Removed tracked `.db`/`.pyc`, added `.gitignore`, `.gitattributes`, CI, fixed scripts/README | CI workflow (`.github/workflows/ci.yml`) |
| `P-21` | Member 4 | Additive migrations + `events`, `processes`, `evidence`, `users`, `endpoints`, immutable `actions`/`audit_log` hash chain | `PlatformSecurityTests.test_p21_migrations_and_immutable_audit_chain` |
| `P-22` | Members 2, 1 | `scripts/record_baseline.py` uses real `LiveCollector` pipeline | `BackendTests.test_record_baseline_uses_live_collector_pipeline` |
