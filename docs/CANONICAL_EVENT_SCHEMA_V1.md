# Canonical Event Schema v1 (`schema_version = "1.0"`)

**Owner:** Member 2 (Endpoint Agent, Telemetry & Investigation Lead)  
**Required Reviewers:** Member 1 (Detection/ML), Member 4 (Platform/DB)  
**Status:** Draft for Phase 0 sign-off (`src/common/event_schema.py`)

## 1. Purpose
Define a single versioned event contract emitted by all telemetry adapters (watchdog fallback in Phase 0–1 and OS telemetry adapters in Phase 1+) so Member 1's feature pipeline and Member 4's database tables consume consistent, honest records without silently replacing missing values with zero.

## 2. Core Fields

| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `event_id` | `string` (UUID) | Yes | Unique identifier for this normalized event. |
| `schema_version` | `string` | Yes | Fixed `"1.0"` for v1 events. |
| `event_time` | `float` (epoch s) | Yes | Timestamp when the activity occurred on the endpoint. |
| `ingestion_time` | `float` (epoch s) | Yes | Timestamp when the agent normalized the event. |
| `endpoint_id` | `string` | Yes | Stable endpoint identifier. |
| `host_id` | `string` | Yes | Hostname or host identifier. |
| `user_id` | `string \| null` | No | User account associated with the operation, when known. |
| `session_id` | `string \| null` | No | Logon/session identifier, when known. |
| `event_type` | `enum` | Yes | `file_created`, `file_modified`, `file_deleted`, `file_renamed`, `honeypot_touched`, `process_activity`, `backup_tamper`, `collector_health`. |
| `source_adapter` | `string` | Yes | Producing adapter (e.g., `watchdog_fallback`, `windows_etw`, `psutil_sampler`). |
| `source_confidence` | `float` (`0.0–1.0`) | Yes | Confidence in the raw signal from this adapter. |
| `collector_health` | `enum` | Yes | `HEALTHY`, `DEGRADED`, `BLIND`, or `STOPPED`. |
| `sequence_id` | `int \| null` | No | Monotonic per-adapter sequence number to detect dropped events. |
| `correlation_id` | `string \| null` | No | Shared ID linking related events in a burst or incident. |
| `priority_class` | `enum` | Yes | `P0` (canaries, backup tamper, agent health/tamper — never silently dropped), `P1` (file/rename/high-entropy activity), `P2` (routine background/low-priority telemetry). |
| `attribution_class` | `enum` | Yes | `DIRECT_OS`, `TEMPORAL`, `REMOTE_SHARE`, `INJECTION_SUSPECTED`, or `UNKNOWN`. |
| `attribution_confidence` | `float` (`0.0–1.0`) | Yes | Confidence in the process-to-file link (`0.0` when `UNKNOWN`). |
| `coverage_scope` | `string` | Yes | Scope covered by the adapter (e.g., `configured_watch_paths`, `user_documents`, `smb_shares`). |
| `file` | `object \| null` | Conditional | File metadata (`canonical_path`, `file_id`, `size_bytes`, `extension`, `old_path`, `old_extension`, `signature_hex`, `magic_mismatch`, `sha256`, `entropy`, `bytes_written`, `honeypot_touched`). |
| `process` | `object \| null` | Conditional | Process-instance identity (`pid`, `creation_time`, `executable_path`, `parent_pid`, `parent_creation_time`, `signer`, `sha256`, `user`). |
| `feature_availability` | `map<string, enum>` | Yes | Per-feature provenance tag: `"Direct"`, `"Proxy"`, or `"Missing"`. Unavailable features must be tagged `"Missing"`, never silently zeroed. |
| `provenance` | `object` | No | Adapter metadata (e.g., queue backlog, sampling window, OS version). |

## 3. Invariants & Privacy Rules
1. **No raw file contents:** File contents (`content`, `raw_bytes`, `file_bytes`) are strictly forbidden in telemetry events; only derived metadata (entropy, magic mismatch, bounded-sample hash) may be stored.
2. **No false causal attribution:** Watchdog/psutil fallback adapters must emit `attribution_class = "UNKNOWN"` or `"TEMPORAL"`, never `"DIRECT_OS"`.
3. **Explicit missingness:** Every downstream feature derived from this event records whether it is `Direct`, `Proxy`, or `Missing`.
4. **Contract change rule:** Any change to field names, types, or enums requires approval from Member 2 (owner) and at least one consumer (Member 1 or Member 4).