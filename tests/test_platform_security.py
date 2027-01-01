from __future__ import annotations

import json
import shutil
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path

from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from src.api.main import create_app
from src.common.db import Database
from src.common.models import ModelBundle
from src.common.signing import (
    SigningError,
    load_or_create_signing_key,
    sign_checksum_manifest,
    sign_payload,
    verify_policy_bundle,
)


class PlatformSecurityTests(unittest.TestCase):
    def test_p06_replay_and_live_source_separation(self):
        with tempfile.TemporaryDirectory() as directory:
            app = create_app(db_path=Path(directory) / "sep.db")
            db: Database = app.state.db
            base_window = {
                "entity": "e1",
                "raw": 42.0,
                "risk": 40.0,
                "state": "Suspicious",
                "trajectory": "Stable",
                "slope": 0.0,
                "stage": "Normal",
                "stage_probs": {"Normal": 1.0},
                "explanation": [],
            }
            db.add_window({"ts": 1.0, "source": "REPLAY", "trace_id": "t-replay", **base_window})
            db.add_window({"ts": 2.0, "source": "LIVE", "trace_id": None, **base_window})
            db.open_incident(1.0, "REPLAY", "t-replay", 75.0, "High", "Encryption")

            client = TestClient(app)
            live_state = client.get("/state?source=LIVE").json()
            replay_state = client.get("/state?source=REPLAY").json()
            self.assertEqual(live_state["latest"]["source"], "LIVE")
            self.assertEqual(replay_state["latest"]["source"], "REPLAY")
            self.assertEqual(live_state["active_incidents"], [])
            self.assertEqual(len(replay_state["active_incidents"]), 1)

            live_hist = client.get("/history?source=LIVE").json()
            self.assertEqual(len(live_hist), 1)
            self.assertEqual(live_hist[0]["source"], "LIVE")

    def test_p09_unauthenticated_and_raw_targets_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            app = create_app(db_path=Path(directory) / "sec.db")
            db: Database = app.state.db
            live_inc = db.open_incident(10.0, "LIVE", None, 88.0, "Critical", "Unavailable")
            victim_file = Path(directory) / "evidence_target.bin"
            victim_file.write_bytes(b"payload")
            ev_id = db.add_evidence(
                live_inc,
                kind="file_modified",
                target_type="threat_artifact",
                evidence_family="rate_fanout",
                target_path=str(victim_file),
            )

            client = TestClient(app)
            # 1. Unauthenticated mutating/sensitive calls must be refused (401)
            self.assertEqual(
                client.post("/response/isolate", json={"incident_id": live_inc}).status_code, 401
            )
            self.assertEqual(
                client.post("/response/release", json={"incident_id": live_inc}).status_code, 401
            )
            self.assertEqual(
                client.post(f"/incidents/{live_inc}/isolate").status_code, 401
            )
            self.assertEqual(client.post("/live/start").status_code, 401)
            self.assertEqual(client.post("/live/stop").status_code, 401)
            self.assertEqual(client.get("/api/v1/audit").status_code, 401)

            # 2. Wrong role (Analyst) cannot trigger response/isolate (403)
            analyst_tok = app.state.security.issue_token("analyst1", "Analyst")
            self.assertEqual(
                client.post(
                    "/response/isolate",
                    json={"incident_id": live_inc},
                    headers={"Authorization": f"Bearer {analyst_tok}"},
                ).status_code,
                403,
            )

            # 3. Raw caller-supplied paths or PIDs rejected even with Responder role (400)
            resp_tok = app.state.security.issue_token("resp1", "Responder", mfa_verified=False)
            resp_hdr = {"Authorization": f"Bearer {resp_tok}"}
            self.assertEqual(
                client.post(
                    "/response/isolate",
                    json={"incident_id": live_inc, "paths": [str(victim_file)]},
                    headers=resp_hdr,
                ).status_code,
                400,
            )
            self.assertEqual(
                client.post(
                    "/response/isolate",
                    json={"incident_id": live_inc, "pid": 1234},
                    headers=resp_hdr,
                ).status_code,
                400,
            )

            # 4. Server-resolved DRY_RUN containment succeeds and records approver identity
            res = client.post(
                "/response/isolate",
                json={"incident_id": live_inc, "target_ids": [ev_id], "live_response": False},
                headers=resp_hdr,
            )
            self.assertEqual(res.status_code, 200)
            self.assertEqual(res.json()["mode"], "DRY_RUN")
            self.assertEqual(res.json()["approver"], "resp1")

            # 5. Live EXECUTED response requires MFA (403 without MFA, 409 when dry_run=true)
            self.assertEqual(
                client.post(
                    "/response/isolate",
                    json={"incident_id": live_inc, "target_ids": [ev_id], "live_response": True},
                    headers=resp_hdr,
                ).status_code,
                403,
            )
            mfa_tok = app.state.security.issue_token("resp1", "Responder", mfa_verified=True)
            self.assertEqual(
                client.post(
                    "/response/isolate",
                    json={"incident_id": live_inc, "target_ids": [ev_id], "live_response": True},
                    headers={"Authorization": f"Bearer {mfa_tok}"},
                ).status_code,
                409,
            )

    def test_websocket_requires_authentication(self):
        with tempfile.TemporaryDirectory() as directory:
            app = create_app(db_path=Path(directory) / "ws.db")
            client = TestClient(app)
            with self.assertRaises(WebSocketDisconnect):
                with client.websocket_connect("/ws"):
                    pass

    def test_p21_migrations_and_immutable_audit_chain(self):
        with tempfile.TemporaryDirectory() as directory:
            db_path = Path(directory) / "audit.db"
            # Simulate an older prototype DB before P-21 columns existed
            conn = sqlite3.connect(db_path)
            conn.executescript(
                """
                CREATE TABLE windows(
                  id INTEGER PRIMARY KEY, ts REAL NOT NULL, source TEXT NOT NULL,
                  trace_id TEXT, entity TEXT, raw REAL NOT NULL, risk REAL NOT NULL,
                  state TEXT NOT NULL, trajectory TEXT NOT NULL, slope REAL NOT NULL,
                  stage TEXT NOT NULL, stage_probs TEXT NOT NULL, explanation TEXT NOT NULL
                );
                CREATE TABLE incidents(
                  id INTEGER PRIMARY KEY, opened_ts REAL NOT NULL, closed_ts REAL,
                  source TEXT NOT NULL, trace_id TEXT, peak_risk REAL NOT NULL,
                  first_high_ts REAL, first_critical_ts REAL, stage_at_action TEXT,
                  status TEXT NOT NULL
                );
                CREATE TABLE actions(
                  id INTEGER PRIMARY KEY, incident_id INTEGER, ts REAL NOT NULL,
                  kind TEXT NOT NULL, target TEXT NOT NULL, mode TEXT NOT NULL,
                  result TEXT NOT NULL, reversible INTEGER NOT NULL, manifest_path TEXT
                );
                """
            )
            conn.close()

            db = Database(db_path)
            e1 = db.append_audit("admin1", "Administrator", "policy.update", "p1", "ACCEPTED")
            e2 = db.append_audit("resp1", "Responder", "response.isolate", "inc:1", "DRY_RUN")
            self.assertEqual(e2["prev_hash"], e1["entry_hash"])
            self.assertTrue(db.verify_audit_chain()["valid"])

            # Triggers prevent UPDATE or DELETE tampering on audit_log and actions
            with self.assertRaises(sqlite3.DatabaseError):
                with db.connect() as c:
                    c.execute("UPDATE audit_log SET outcome = 'FORGED' WHERE id = 1")
            with self.assertRaises(sqlite3.DatabaseError):
                with db.connect() as c:
                    c.execute("DELETE FROM audit_log WHERE id = 1")

            db.add_action(None, time.time(), "test", "target", "DRY_RUN", "ok", True)
            with self.assertRaises(sqlite3.DatabaseError):
                with db.connect() as c:
                    c.execute("DELETE FROM actions")

    def test_signed_models_and_policy_anti_rollback(self):
        secret = "unit-test-hmac-secret"
        with tempfile.TemporaryDirectory() as directory:
            tmp_models = Path(directory) / "models"
            shutil.copytree(Path(__file__).resolve().parents[1] / "models", tmp_models)
            sig_data = sign_checksum_manifest(tmp_models / "checksums.sha256", secret)
            (tmp_models / "checksums.sig").write_text(json.dumps(sig_data), encoding="utf-8")

            # Valid signed manifest loads cleanly
            bundle = ModelBundle(tmp_models, verify_checksums=True, signing_secret=secret)
            self.assertEqual(len(bundle.features), 14)

            # Wrong secret or tampered checksum fails
            with self.assertRaises(SigningError):
                ModelBundle(tmp_models, verify_checksums=True, signing_secret="wrong-secret")

            # Signed policy + anti-rollback enforcement
            policy = {"policy_contract_version": "1.0.0", "anti_rollback_counter": 5}
            signed_pol = sign_payload(policy, secret)
            self.assertEqual(verify_policy_bundle(signed_pol, secret, min_anti_rollback_counter=4), 5)

            old_pol = sign_payload({"policy_contract_version": "0.9.0", "anti_rollback_counter": 2}, secret)
            with self.assertRaises(SigningError):
                verify_policy_bundle(old_pol, secret, min_anti_rollback_counter=5)

    def test_multihost_enrollment_heartbeat_and_revocation(self):
        with tempfile.TemporaryDirectory() as directory:
            app = create_app(db_path=Path(directory) / "fleet.db")
            admin_tok = app.state.security.issue_token("admin1", "Administrator", mfa_verified=True)
            admin_hdr = {"Authorization": f"Bearer {admin_tok}"}
            client = TestClient(app)

            enroll = client.post(
                "/api/v1/endpoints/enroll",
                json={"endpoint_id": "ep-win-01", "host_id": "WIN11-01", "device_secret": "dev-secret-1"},
                headers=admin_hdr,
            )
            self.assertEqual(enroll.status_code, 200)

            hb = client.post(
                "/api/v1/endpoints/ep-win-01/heartbeat",
                json={"device_secret": "dev-secret-1", "collector_health": "HEALTHY"},
            )
            self.assertEqual(hb.status_code, 200)

            ingest = client.post(
                "/api/v1/telemetry/ingest",
                json={
                    "endpoint_id": "ep-win-01",
                    "device_secret": "dev-secret-1",
                    "events": [
                        {
                            "event_id": "ev-001",
                            "event_time": time.time(),
                            "endpoint_id": "ep-win-01",
                            "host_id": "WIN11-01",
                            "event_type": "file_modified",
                            "source_adapter": "watchdog_fallback",
                        }
                    ],
                },
            )
            self.assertEqual(ingest.status_code, 200)
            self.assertEqual(ingest.json()["accepted"], 1)

            # Revoked endpoint cannot report heartbeat or telemetry
            rev = client.post("/api/v1/endpoints/ep-win-01/revoke", headers=admin_hdr)
            self.assertEqual(rev.status_code, 200)
            self.assertEqual(
                client.post(
                    "/api/v1/endpoints/ep-win-01/heartbeat",
                    json={"device_secret": "dev-secret-1", "collector_health": "HEALTHY"},
                ).status_code,
                401,
            )

    def test_investigation_read_apis_and_auditor_rbac(self):
        with tempfile.TemporaryDirectory() as directory:
            app = create_app(db_path=Path(directory) / "inv.db")
            db: Database = app.state.db
            inc_id = db.open_incident(5.0, "LIVE", None, 85.0, "Critical", "Unavailable")
            db.upsert_process({"process_instance_id": "100:5.0", "pid": 100, "create_time": 5.0, "name": "sim.exe", "attribution_class": "DIRECT_OS", "last_seen_ts": 6.0})
            db.add_evidence(inc_id, "file_modified", "threat_artifact", "rate_fanout", target_path="C:/tmp/a.bin")
            db.add_event({"event_id": "ev-inv-1", "event_time": 6.0, "endpoint_id": "ep1", "host_id": "h1", "event_type": "file_modified", "source_adapter": "watchdog_fallback"}, incident_id=inc_id)

            client = TestClient(app)
            self.assertEqual(client.get("/api/v1/events").status_code, 401)
            self.assertEqual(client.get("/api/v1/processes").status_code, 401)

            auditor_tok = app.state.security.issue_token("auditor1", "Read-only Auditor")
            hdr = {"Authorization": f"Bearer {auditor_tok}"}
            self.assertEqual(len(client.get("/api/v1/events", headers=hdr).json()), 1)
            self.assertEqual(len(client.get("/api/v1/processes", headers=hdr).json()), 1)
            self.assertEqual(len(client.get(f"/api/v1/incidents/{inc_id}/evidence", headers=hdr).json()), 1)

    def test_offhost_audit_forwarding_and_tamper_alert(self):
        with tempfile.TemporaryDirectory() as directory:
            app = create_app(db_path=Path(directory) / "fwd.db")
            admin_tok = app.state.security.issue_token("admin1", "Administrator", mfa_verified=True)
            admin_hdr = {"Authorization": f"Bearer {admin_tok}"}
            client = TestClient(app)

            client.post("/api/v1/endpoints/enroll", json={"endpoint_id": "ep-fwd-1", "host_id": "H1", "device_secret": "sec1"}, headers=admin_hdr)

            r1 = client.post("/api/v1/audit/forward", json={"endpoint_id": "ep-fwd-1", "device_secret": "sec1", "head_hash": "hash-10", "entry_count": 10})
            self.assertEqual(r1.status_code, 200)
            self.assertTrue(r1.json()["verified"])

            # Truncated entry_count raises verified=False alert and writes immutable audit_log alert
            r2 = client.post("/api/v1/audit/forward", json={"endpoint_id": "ep-fwd-1", "device_secret": "sec1", "head_hash": "hash-04", "entry_count": 4})
            self.assertEqual(r2.status_code, 200)
            self.assertFalse(r2.json()["verified"])
            self.assertIn("truncated", r2.json()["alert_reason"].lower())

            fwd_list = client.get("/api/v1/audit/forwarding", headers=admin_hdr).json()
            self.assertEqual(len(fwd_list), 2)

    def test_signed_policy_publish_and_device_distribution(self):
        policy_secret = "central-policy-secret"
        with tempfile.TemporaryDirectory() as directory:
            app = create_app(db_path=Path(directory) / "pol.db", policy_secret=policy_secret)
            admin_tok = app.state.security.issue_token("admin1", "Administrator", mfa_verified=True)
            admin_hdr = {"Authorization": f"Bearer {admin_tok}"}
            client = TestClient(app)
            client.post("/api/v1/endpoints/enroll", json={"endpoint_id": "ep-pol-1", "host_id": "H1", "device_secret": "sec-p"}, headers=admin_hdr)

            signed_v2 = sign_payload({"policy_contract_version": "1.1.0", "anti_rollback_counter": 2}, policy_secret)
            pub = client.post("/api/v1/policies/publish", json={"policy": signed_v2}, headers=admin_hdr)
            self.assertEqual(pub.status_code, 200)
            self.assertEqual(pub.json()["anti_rollback_counter"], 2)

            latest = client.get("/api/v1/policies/latest?endpoint_id=ep-pol-1", headers={"X-Device-Secret": "sec-p"})
            self.assertEqual(latest.status_code, 200)
            self.assertEqual(latest.json()["policy_version"], "1.1.0")

            # Lower counter rollback rejected (400)
            signed_v1 = sign_payload({"policy_contract_version": "1.0.0", "anti_rollback_counter": 1}, policy_secret)
            self.assertEqual(client.post("/api/v1/policies/publish", json={"policy": signed_v1}, headers=admin_hdr).status_code, 400)

    def test_model_swap_and_retention_purge_and_key_provisioning(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp_models = Path(directory) / "models"
            shutil.copytree(Path(__file__).resolve().parents[1] / "models", tmp_models)
            # Swap risk_rf.joblib with stage_rf.joblib -> checksum rejection before joblib.load
            shutil.copyfile(tmp_models / "stage_rf.joblib", tmp_models / "risk_rf.joblib")
            with self.assertRaises(ValueError):
                ModelBundle(tmp_models, verify_checksums=True)

            key_file = Path(directory) / ".secrets" / "signing.key"
            k1 = load_or_create_signing_key(key_file)
            k2 = load_or_create_signing_key(key_file)
            self.assertEqual(len(k1), 64)
            self.assertEqual(k1, k2)

            app = create_app(db_path=Path(directory) / "ret.db")
            db: Database = app.state.db
            old_ts = time.time() - (40 * 86400)
            now_ts = time.time()
            base_w = {"entity": "e1", "raw": 10.0, "risk": 10.0, "state": "Normal", "trajectory": "Stable", "slope": 0.0, "stage": "Normal", "stage_probs": {"Normal": 1.0}, "explanation": []}
            db.add_window({"ts": old_ts, "source": "LIVE", "trace_id": None, **base_w})
            db.add_window({"ts": now_ts, "source": "LIVE", "trace_id": None, **base_w})
            db.append_audit("admin1", "Administrator", "init", "db", "OK", ts=old_ts)
            db.add_action(None, old_ts, "isolate", "t", "DRY_RUN", "ok", True)

            admin_tok = app.state.security.issue_token("admin1", "Administrator", mfa_verified=True)
            res = TestClient(app).post("/api/v1/retention/purge", json={"retention_days": 30}, headers={"Authorization": f"Bearer {admin_tok}"})
            self.assertEqual(res.status_code, 200)
            self.assertEqual(res.json()["windows_purged"], 1)
            self.assertEqual(len(db.history()), 1)
            self.assertEqual(len(db.audit_logs()), 2)  # old + purge audit entry preserved
            self.assertEqual(len(db.actions()), 1)     # immutable action preserved

    def test_missed_heartbeat_detects_killed_agent_and_logs_audit(self):
        with tempfile.TemporaryDirectory() as directory:
            app = create_app(db_path=Path(directory) / "hb.db")
            db: Database = app.state.db
            admin_tok = app.state.security.issue_token("admin1", "Administrator", mfa_verified=True)
            admin_hdr = {"Authorization": f"Bearer {admin_tok}"}
            client = TestClient(app)

            client.post(
                "/api/v1/endpoints/enroll",
                json={"endpoint_id": "ep-kill-1", "host_id": "H-KILL", "device_secret": "sec-k"},
                headers=admin_hdr,
            )
            # Simulate an old heartbeat (agent killed 180s ago)
            db.record_heartbeat("ep-kill-1", collector_health="HEALTHY", ts=time.time() - 180.0)

            res = client.post("/api/v1/endpoints/check-health?max_age_seconds=30", headers=admin_hdr)
            self.assertEqual(res.status_code, 200)
            body = res.json()
            self.assertEqual(body["stale_count"], 1)
            self.assertEqual(body["stale_endpoints"][0]["endpoint_id"], "ep-kill-1")
            self.assertEqual(body["stale_endpoints"][0]["collector_health"], "STALE")
            self.assertTrue(body["stale_endpoints"][0]["tamper_suspected"])

            actions = [entry["action"] for entry in db.audit_logs()]
            self.assertIn("endpoint.heartbeat_timeout", actions)

    def test_offline_buffer_reconnection_preserves_p0_and_deduplicates(self):
        from src.common.offline_buffer import OfflineTelemetryBuffer

        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory)
            app = create_app(db_path=tmp / "reconn.db")
            admin_tok = app.state.security.issue_token("admin1", "Administrator", mfa_verified=True)
            admin_hdr = {"Authorization": f"Bearer {admin_tok}"}
            client = TestClient(app)
            client.post(
                "/api/v1/endpoints/enroll",
                json={"endpoint_id": "ep-off-1", "host_id": "H-OFF", "device_secret": "sec-off"},
                headers=admin_hdr,
            )

            buf = OfflineTelemetryBuffer(tmp / "offline_spool.jsonl", max_events=3)
            # Queue 1 P0 critical alert + 3 P2 low-priority events while offline (capacity 3)
            self.assertTrue(buf.enqueue({
                "event_id": "ev-p0-1", "event_time": 100.0, "endpoint_id": "ep-off-1",
                "host_id": "H-OFF", "event_type": "honeypot_touched", "source_adapter": "watchdog_fallback",
                "priority_class": "P0",
            }))
            for idx in range(3):
                buf.enqueue({
                    "event_id": f"ev-p2-{idx}", "event_time": 101.0 + idx, "endpoint_id": "ep-off-1",
                    "host_id": "H-OFF", "event_type": "file_modified", "source_adapter": "watchdog_fallback",
                    "priority_class": "P2",
                })
            pending_ids = [ev["event_id"] for ev in buf.pending()]
            self.assertIn("ev-p0-1", pending_ids)
            self.assertEqual(buf.pending_count(), 3)
            self.assertEqual(buf.dropped_p0, 0)

            def _send(chunk: list[dict]) -> dict:
                r = client.post(
                    "/api/v1/telemetry/ingest",
                    json={"endpoint_id": "ep-off-1", "device_secret": "sec-off", "events": chunk},
                )
                self.assertEqual(r.status_code, 200)
                return r.json()

            flush_res = buf.flush(_send, batch_size=2)
            self.assertEqual(flush_res["flushed"], 3)
            self.assertEqual(flush_res["accepted"], 3)
            self.assertEqual(flush_res["remaining"], 0)

            # Replaying the exact P0 event on reconnect deduplicates cleanly
            dup = client.post(
                "/api/v1/telemetry/ingest",
                json={
                    "endpoint_id": "ep-off-1",
                    "device_secret": "sec-off",
                    "events": [{
                        "event_id": "ev-p0-1", "event_time": 100.0, "endpoint_id": "ep-off-1",
                        "host_id": "H-OFF", "event_type": "honeypot_touched",
                        "source_adapter": "watchdog_fallback", "priority_class": "P0",
                    }],
                },
            )
            self.assertEqual(dup.status_code, 200)
            self.assertEqual(dup.json()["accepted"], 0)
            self.assertEqual(dup.json()["deduplicated"], 1)


if __name__ == "__main__":
    unittest.main()
