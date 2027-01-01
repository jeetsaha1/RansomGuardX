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


if __name__ == "__main__":
    unittest.main()
