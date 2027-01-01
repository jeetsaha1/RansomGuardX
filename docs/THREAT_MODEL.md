# RansomGuardX Threat Model (`RGX-T2` / Section 21)

**Owner:** Member 4 (Platform, Security & Integration Lead)  
**Scope:** Endpoint collector (`src/runtime/`), FastAPI control plane (`src/api/main.py`), containment engine (`src/response/`), SQLite store (`src/common/db.py`), model & policy bundles (`models/`, `docs/POLICY_CONTRACT.json`).

---

## 1. Assumed Adversary (`Section 21.1`)
An adversary (ransomware process or local operator) executing with standard user or elevated privileges on the endpoint who is aware RansomGuardX is installed. The adversary may attempt to:
1. Call localhost FastAPI routes (`/response/*`, `/live/*`, `/ws`) directly to quarantine decoys, suspend legitimate apps, or stop collection.
2. Tamper with model pickles (`models/*.joblib`), checksums, or policy files (`POLICY_CONTRACT.json`) via rollback or swap.
3. Modify or truncate SQLite `audit_log` or `actions` tables to hide abuse or suppress forensic evidence.
4. Abuses symlinks/reparse points (`P-10`), PID reuse (`P-11`), or raw path traversal to redirect containment.
5. Disable/overload telemetry or evade via throttling/shadow-copy deletion.

---

## 2. Trust Boundaries
- **Boundary 1 (Local Process -> Localhost API):** Untrusted local processes must not access `/response/*`, `/live/*`, or `/ws` without valid signed Bearer/API credentials (`SecurityManager` in `src/common/security.py`).
- **Boundary 2 (API Request -> Response Engine):** Callers supply only `incident_id` and optional `target_ids`; all file paths and PIDs are resolved server-side from `db.incident_evidence(incident_id)` (`RGX-S2`).
- **Boundary 3 (Disk Artifacts -> Deserializer):** `ModelBundle` (`src/common/models.py`) enforces SHA-256 verification against `models/checksums.sha256` and optional HMAC signature verification (`models/checksums.sig`) before `joblib.load(...)` executes.
- **Boundary 4 (Multi-Host Agent -> Central API):** Enrolled hosts authenticate with unique `endpoint_id` + hashed `device_secret` (`endpoints` table) and stop accepting telemetry immediately upon revocation.

---

## 3. Threat-to-Control Matrix

| Threat | Control Implemented | Verification |
|---|---|---|
| Local malicious process invokes `/response/isolate` or `/live/stop` | Bearer/API token auth + 4-role RBAC (`Responder`/`Administrator`) + MFA for `EXECUTED` actions | `test_p09_unauthenticated_and_raw_targets_refused` |
| Attacker passes arbitrary victim/system path or PID in API body | Raw `paths` and `pid` rejected (`400`); server resolves targets from `evidence` table | `test_p09_unauthenticated_and_raw_targets_refused` |
| Unauthenticated WebSocket snooping on `/ws` | Query/header JWT-style HMAC token verified before `websocket.accept()`; `1008` close on failure | `test_websocket_requires_authentication` |
| Tampered or swapped `.joblib` model file (`P-19`) | Pre-load SHA-256 check (`checksums.sha256`) + companion signature verification (`checksums.sig`) | `test_model_bundle_rejects_tampered_artifact`, `test_signed_models_and_policy_anti_rollback` |
| Old signed policy replayed (`anti_rollback_counter`) | `verify_policy_bundle()` checks HMAC signature, validity window, and monotonic `anti_rollback_counter` | `test_signed_models_and_policy_anti_rollback` |
| SQL `UPDATE` or `DELETE` tampering on `audit_log` or `actions` | SQLite immutability triggers (`BEFORE UPDATE`/`DELETE RAISE(ABORT)`) + SHA-256 `prev_hash` chaining + `verify_audit_chain()` | `test_p21_migrations_and_immutable_audit_chain` |
| Symlink redirection / PID reuse / premature overwrite | Unresolved `is_symlink()` check, `allowed_roots` scope, `(pid, create_time)` verification, `.bak` non-overwrite + SHA-256 restore check | `tests/test_response.py` |
| Revoked/forged remote endpoint sending fake telemetry | `verify_endpoint_credentials()` hashes `device_secret`, enforces `status == 'ENROLLED'` | `test_multihost_enrollment_heartbeat_and_revocation` |
