from __future__ import annotations

import tempfile
import time
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from src.api.main import create_app
from src.common.config import load_config
from src.common.db import Database
from src.common.models import ModelBundle
from src.response.isolate import ResponseEngine, ResponseError
from src.runtime.replay import ReplayEngine
from src.runtime.risk_engine import RiskEngine
from src.runtime.live_collector import LiveCollector, calculate_live_risk


class BackendTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cfg = load_config()
        cls.models = ModelBundle()

    def test_risk_engine_is_deterministic_for_same_input(self):
        features = {name: 0.0 for name in self.models.features}
        first = RiskEngine(self.cfg, self.models).update(features, 1.0, "x")
        second = RiskEngine(self.cfg, self.models).update(features, 1.0, "x")
        self.assertEqual(first["state"], second["state"])
        self.assertEqual(first["risk"], second["risk"])

    def test_replay_uses_test_split_only(self):
        with tempfile.TemporaryDirectory() as directory:
            db = Database(Path(directory) / "test.db")
            replay = ReplayEngine(self.cfg, db, self.models)
            traces = replay.traces()
            self.assertEqual(len(traces), 73)
            self.assertTrue(all(item["split"] == "test" for item in traces))

    def test_replay_seek_restarts_from_requested_position(self):
        with tempfile.TemporaryDirectory() as directory:
            replay = ReplayEngine(
                self.cfg, Database(Path(directory) / "seek.db"), self.models
            )
            trace_id = replay.traces()[0]["trace_id"]
            replay.start(trace_id, speed=20)
            time.sleep(0.05)
            status = replay.seek(1)
            self.assertEqual(status["position"], 1)
            replay.stop()

    def test_response_defaults_to_dry_run(self):
        response = ResponseEngine(self.cfg)
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "file.txt"
            source.write_text("real test content", encoding="utf-8")
            manifest = response.quarantine_files([source], "test-1", manifest_root=Path(directory))
            self.assertTrue(source.exists())
            self.assertEqual(manifest["mode"], "DRY_RUN")

    def test_response_rejects_quarantine_escape(self):
        response = ResponseEngine(self.cfg)
        with self.assertRaises(ResponseError):
            response._validate_destination(Path("C:/outside/manifest.json"))

    def test_api_contract(self):
        with tempfile.TemporaryDirectory() as directory:
            app = create_app(db_path=Path(directory) / "api.db")
            client = TestClient(app)
            self.assertEqual(client.get("/state").status_code, 200)
            self.assertEqual(client.get("/history").status_code, 200)
            self.assertEqual(client.get("/traces").status_code, 200)
            self.assertEqual(client.get("/incidents").status_code, 200)
            self.assertIn("active_incidents", client.get("/state").json())

    def test_response_api_closes_incident(self):
        with tempfile.TemporaryDirectory() as directory:
            app = create_app(db_path=Path(directory) / "api.db")
            incident_id = app.state.db.open_incident(
                time.time(), "REPLAY", "trace", 85.0, "Critical", "Encryption"
            )
            client = TestClient(app)
            response = client.post(
                "/response/isolate", json={"incident_id": incident_id}
            )
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.json()["mode"], "SIMULATED")
            response = client.post(
                "/response/release", json={"incident_id": incident_id}
            )
            self.assertEqual(response.status_code, 200)
            self.assertEqual(app.state.db.incident(incident_id)["status"], "CLOSED")

    def test_live_risk_and_file_signal(self):
        self.assertEqual(calculate_live_risk(0, 0, 0, 0, 0), 0.0)
        self.assertGreaterEqual(calculate_live_risk(0, 0, 0, 0, 0, True), 85.0)
        with tempfile.TemporaryDirectory() as directory:
            collector = LiveCollector(
                self.cfg, Database(Path(directory) / "live.db"),
                RiskEngine(self.cfg, self.models),
            )
            high_entropy = Path(directory) / "sample.bin"
            high_entropy.write_bytes(bytes(range(256)) * 256)
            self.assertEqual(collector._looks_encrypted(high_entropy), 1)

    def test_missing_features_suppresses_stage_and_isolation(self):
        engine = RiskEngine(self.cfg, self.models)
        features = {name: 0.0 for name in self.models.features}
        feature_status = {name: "Missing" for name in self.models.features}
        result = {}
        for idx in range(10):
            result = engine.update(
                features,
                float(idx + 1),
                "LIVE",
                raw_risk=95.0,
                features_available=False,
                feature_status=feature_status,
            )
        self.assertEqual(result["stage"], "Unavailable")
        self.assertEqual(result["stage_probs"], {})
        self.assertFalse(result["recommend_isolation"])
        self.assertEqual(result["explanation"], [])
        self.assertEqual(result["evidence_families"]["independent_family_count"], 0)
        self.assertFalse(result["evidence_families"]["stage_corroboration_allowed"])
        self.assertTrue(all(v == "Missing" for v in result["feature_status"].values()))

    def test_shap_explanation_and_evidence_family_grouping(self):
        engine = RiskEngine(self.cfg, self.models, use_shap=True)
        features = {
            name: float(self.models.meta.get("mean", {}).get(name, 0.0))
            for name in self.models.features
        }
        features["ent_max_w"] = 7.9
        features["n_w_sum"] = 25000.0
        result = engine.update(features, 1.0, "Disk region #1")
        self.assertEqual(result["explanation_meta"]["method"], "shap.TreeExplainer")
        self.assertEqual(len(result["explanation"]), 5)
        for item in result["explanation"]:
            self.assertIn(item["feature"], self.models.features)
            self.assertIn(item["direction"], {"up", "down"})
            self.assertAlmostEqual(item["feature_value"], features[item["feature"]])
        ef = result["evidence_families"]
        self.assertEqual(ef["independent_family_count"], 1)
        self.assertEqual(
            ef["sources"]["risk_rf"]["independent_group"],
            ef["sources"]["stage_rf"]["independent_group"],
        )
        self.assertFalse(ef["stage_corroboration_allowed"])

    def test_model_bundle_rejects_tampered_artifact(self):
        import shutil
        from src.common.models import ModelBundle

        with tempfile.TemporaryDirectory() as directory:
            tmp_models = Path(directory) / "models"
            shutil.copytree(Path("models"), tmp_models)
            tampered = tmp_models / "meta.json"
            tampered.write_text(tampered.read_text(encoding="utf-8") + " ", encoding="utf-8")
            with self.assertRaises(ValueError):
                ModelBundle(tmp_models)

    def test_live_collector_reopens_incident_after_release(self):
        with tempfile.TemporaryDirectory() as directory:
            db = Database(Path(directory) / "live_reopen.db")
            collector = LiveCollector(
                self.cfg, db, RiskEngine(self.cfg, self.models)
            )
            # 1. First High/Critical state opens the first incident
            collector._sync_incident(
                {"ts": 100.0, "risk": 75.0, "state": "High", "stage": "Unavailable"}
            )
            first_id = collector.status()["incident_id"]
            self.assertIsNotNone(first_id)
            self.assertEqual(db.incident(first_id)["status"], "OPEN")

            # 2. Escalation while open updates the same incident (no duplicate)
            collector._sync_incident(
                {"ts": 101.0, "risk": 92.0, "state": "Critical", "stage": "Unavailable"}
            )
            self.assertEqual(collector.status()["incident_id"], first_id)
            self.assertEqual(db.incident(first_id)["peak_risk"], 92.0)
            self.assertEqual(len(db.incidents()), 1)

            # 3. Release/close clears the collector's active incident_id
            db.close_incident(first_id, 102.0, status="CLOSED")
            self.assertIsNone(collector.status()["incident_id"])

            # 4. Normal traffic after release does not open a new incident
            collector._sync_incident(
                {"ts": 103.0, "risk": 10.0, "state": "Normal", "stage": "Unavailable"}
            )
            self.assertIsNone(collector.status()["incident_id"])
            self.assertEqual(len(db.incidents()), 1)

            # 5. A new High/Critical attack after release opens a brand-new incident
            collector._sync_incident(
                {"ts": 104.0, "risk": 88.0, "state": "Critical", "stage": "Unavailable"}
            )
            second_id = collector.status()["incident_id"]
            self.assertIsNotNone(second_id)
            self.assertNotEqual(second_id, first_id)
            self.assertEqual(db.incident(second_id)["status"], "OPEN")
            self.assertEqual(len(db.incidents()), 2)
            self.assertEqual(len(db.active_incidents()), 1)




if __name__ == "__main__":
    unittest.main()
