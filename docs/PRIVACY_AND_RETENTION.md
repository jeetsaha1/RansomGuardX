# Privacy and Data-Retention Policy (`RGX-T6` / Section 21.6)

**Owner:** Member 4 (Platform, Security & Integration Lead)  
**Scope:** Telemetry events, SQLite operational/evidence tables, quarantine artifacts, and investigator access controls.

---

## 1. Data Minimization (`RGX-T6`)
- **No raw user file contents:** Telemetry records store derived statistics only (entropy, magic mismatch flags, byte/operation counts, SHA-256 hashes, canonical file paths, process metadata). Keys such as `content`, `raw_bytes`, and `file_bytes` are rejected by `CanonicalEvent.validate()`.
- **Bounded sampling:** Entropy inspection reads at most a bounded prefix slice (`64 KiB` default) without retaining payload bytes.
- **Explicit non-goals (`RGX-N1`):** Data-exfiltration inspection, email/document scanning, and non-configured directory surveillance are out of scope.

---

## 2. Retention Schedule by Data Class

| Data Class / Table | Purpose | Default Retention | Purge Mechanism | Notes |
|---|---|---|---|---|
| `windows`, `assets` | Rolling 1 s detection telemetry & asset risk | `30` days *(configurable)* | `Database.purge_expired_telemetry()` / `POST /api/v1/retention/purge` | Operational telemetry only |
| `events` | Canonical endpoint telemetry events (`P-21`) | `30` days *(configurable)* | `Database.purge_expired_telemetry()` / `POST /api/v1/retention/purge` | Preserves summaries without user file bytes |
| `incidents`, `evidence`, `processes` | Incident timelines & server-resolved evidence | `180` days or incident review closure | Scheduled admin review | Required for `RGX-S2` auditability & release rollback |
| `actions`, `audit_log`, `audit_forwarding` | Security & containment accountability (`P-21`, `RGX-S3`) | **Immutable (minimum `365` days archive)** | **Never deleted by telemetry purge** | Protected by SQLite `BEFORE UPDATE`/`DELETE` abort triggers and SHA-256 hash chaining |

---

## 3. Access Control & Investigator Audit
- Sensitive API queries (`/api/v1/events`, `/api/v1/processes`, `/api/v1/incidents/{id}/evidence`, `/api/v1/audit`) require valid Bearer authentication (`SecurityManager`) scoped to the 4 RBAC roles (`Analyst`, `Responder`, `Administrator`, `Read-only Auditor`).
- Purging telemetry via `POST /api/v1/retention/purge` requires `Administrator` role and writes an immutable record into `audit_log`.
