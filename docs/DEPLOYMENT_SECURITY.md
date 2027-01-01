# Deployment Security & Service Separation Architecture (`RGX-T1`, `RGX-S1`)

**Owner:** Member 4 (Platform, Security & Integration Lead)  
**Scope:** Localhost API isolation, TLS/reverse-proxy authentication for multi-user deployment, key custody (`RGX-S3`), and Windows privilege boundaries.

---

## 1. Local Prototype vs. Production Control Plane (`RGX-T1`)
- **Development / Prototype Mode:** FastAPI binds strictly to `127.0.0.1:8000`, `response.dry_run` stays `true`, `/response/*`, `/live/*`, `/ws`, and `/api/v1/*` require Bearer/API tokens (`SecurityManager`), and callers cannot submit arbitrary filesystem paths or PIDs (`RGX-S2`).
- **Production Multi-User Mode:**
  - Streamlit remains a visualization client only; it holds **no direct database or response privilege**.
  - Place FastAPI behind a TLS-terminating reverse proxy (e.g., Caddy/Nginx/IIS with TLS 1.3 and IdP session headers or bearer tokens).
  - Restrict management APIs (`ADMIN_ROLES` + `mfa_verified=True`) to Administrator accounts over MFA-authenticated sessions.

---

## 2. Key & Secret Custody (`RGX-S3`)
- Never commit `.key`, `.env`, or `.secrets/` files (blocked in `.gitignore`).
- Provision persistent HMAC signing keys via `scripts/sign_artifacts.py --key-file <secure_path>` (or OS secret store / DPAPI / Vault injected via `RANSOMGUARD_AUTH_SECRET`).
- Sign `models/checksums.sha256` -> `models/checksums.sig` and `docs/POLICY_CONTRACT.json` before deployment; pass `signing_secret` into `ModelBundle(..., verify_checksums=True, signing_secret=...)`.
- Store policy anti-rollback floor (`min_policy_counter`) server-side and reject any policy whose `anti_rollback_counter` decreases or whose validity window has expired.

---

## 3. Process & Privilege Separation (`Section 9.2` / `17.1`)
- Keep the telemetry observer (`LiveCollector`) isolated from the privileged containment helper (`ResponseEngine` / future native ETW reader service).
- Forward local audit chain heads (`POST /api/v1/audit/forward`) off-host periodically so tampering or truncation on the endpoint raises an immediate central `audit.forward_alert`.
