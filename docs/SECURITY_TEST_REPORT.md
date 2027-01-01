# RansomGuardX Security Test Report & Residual Risks (`RGX-S1`–`RGX-S3`)

**Owner:** Member 4 (Platform, Security & Integration Lead)  
**Scope:** Phase 0–6 platform security controls, tamper detection, multi-host authentication, privacy retention, and residual risk disclosure.  
**Verification Suite:** `tests/test_platform_security.py`, `tests/test_backend.py`, and CI workflow (`.github/workflows/ci.yml`).

---

## 1. Security Control & Tamper Verification Matrix

| Control Area | Requirement | Enforcement Mechanism | Verification Test (`tests/test_platform_security.py`) |
|---|---|---|---|
| Auth, 4 RBAC roles & MFA | `RGX-S1` | Bearer token + HMAC/PBKDF2 auth (`SecurityManager`), 4 roles (`Read-only Auditor`, `Analyst`, `Responder`, `Administrator`), `mfa_verified=True` gate for `EXECUTED` | `test_p09_unauthenticated_and_raw_targets_refused` |
| WebSocket & API route boundary | `P-09`, `RGX-S2` | Unauthenticated `/ws`, `/live/*`, `/response/*` blocked (`401`/`403`); raw client `paths`/`pid` rejected (`400`); server resolves targets via `evidence` table | `test_p09_unauthenticated_and_raw_targets_refused`, `test_websocket_requires_authentication` |
| Channel separation | `P-06` | `REPLAY` vs `LIVE` strict source filtering across SQLite (`windows`, `incidents`, `assets`) and API routes | `test_p06_replay_and_live_source_separation` |
| Immutable hash-chained audit | `P-21`, `RGX-S3` | SHA-256 `prev_hash`/`entry_hash` chained `audit_log` + append-only triggers + `verify_audit_chain()` | `test_p21_migrations_and_immutable_audit_chain` |
| Signed models & policy anti-rollback | `P-19`, `RGX-S3` | Pre-load SHA-256 (`checksums.sha256`), optional HMAC signature (`checksums.sig`), monotonic `anti_rollback_counter` + expiry checks | `test_signed_models_and_policy_anti_rollback`, `test_model_swap_and_retention_purge_and_key_provisioning` |
| Off-host audit forwarding tamper detection | `RGX-S3` | Sequential head verification detects truncated `entry_count` or divergent `head_hash` at equal count and emits immutable audit alerts | `test_offhost_audit_forwarding_and_tamper_alert` |
| Killed-agent missed heartbeat detection | Phase 4 | `detect_stale_endpoints()` marks expired enrolled agents `STALE` (`tamper_suspected: true`) and appends `endpoint.heartbeat_timeout` audit entry | `test_missed_heartbeat_detects_killed_agent_and_logs_audit` |
| Multi-host enrollment & offline reconnection | Phase 5 | Device secrets hashed in `endpoints`; `OfflineTelemetryBuffer` preserves `P0` alerts under spool pressure; `add_events_batch()` deduplicates `event_id` on reconnect | `test_multihost_enrollment_heartbeat_and_revocation`, `test_offline_buffer_reconnection_preserves_p0_and_deduplicates` |
| Privacy & data retention (`RGX-N1`/`T6`) | `RGX-T6` | Retention purge cleans transient `windows` while keeping immutable `audit_log` and `actions` history intact | `test_model_swap_and_retention_purge_and_key_provisioning` |

---

## 2. Deployment & Key Custody Summary (`RGX-T1`)

1. Default prototype deployment keeps `response.dry_run: true` and binds FastAPI locally behind RBAC/MFA gates; multi-user deployments require a TLS 1.3 reverse proxy (`docs/DEPLOYMENT_SECURITY.md`).
2. Signing secrets (`RANSOMGUARD_AUTH_SECRET`, `scripts/sign_artifacts.py`) are stored outside the repo in `.secrets/` (ignored by `.gitignore`).
3. Every disruptive containment action defaults to `DRY_RUN` and stays disabled until RBAC + MFA + manifest checks pass (`RGX-G1`).

---

## 3. Documented Residual Risks (Before Production Deployment)

1. **OS Kernel/Service Privilege Boundary:** Until Member 2's native user-mode Windows ETW helper and isolated OS service wrapper are deployed in elevated environments, unprivileged `watchdog` runs cannot block high-speed kernel-level I/O synchronously.
2. **External Secret Store / KMS Integration:** `scripts/sign_artifacts.py` uses local key-file custody for prototype runs; enterprise deployment must bind signing secrets to Windows DPAPI, HSM, or vault-backed key management.
3. **Cross-Member Runtime Wiring Pending Final Merge:** End-to-end integration tests across Member 1 (`member-1/detection-ml`), Member 2 (`member-2/agent-telemetry`), Member 3 (`member-3/response-fixes`), and Member 4 (`member-4/platform-security`) must pass after branch merges before signing `docs/THRESHOLD_DOCUMENT.md`.
4. **Browser/UI MFA Step-Up Prompt:** Streamlit sidebar accepts MFA codes on `/auth/token`; live `EXECUTED` mode additionally requires explicit admin MFA session issuance and isolated sandbox verification (`docs/POLICY_CONTRACT.json`).
