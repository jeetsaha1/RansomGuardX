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
            token = app.state.security.issue_token("responder1", "Responder", mfa_verified=True)
            headers = {"Authorization": f"Bearer {token}"}
            client = TestClient(app)
            response = client.post(
                "/response/isolate", json={"incident_id": incident_id}, headers=headers
            )
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.json()["mode"], "SIMULATED")
            response = client.post(
                "/response/release", json={"incident_id": incident_id}, headers=headers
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

    def test_p02_live_risk_uses_config_calibration(self):
        from unittest.mock import patch

        live_risk_cfg = self.cfg["live_risk"]
        self.assertGreaterEqual(live_risk_cfg["denominators"]["write_mb"], 150.75)

        calibrated = calculate_live_risk(
            5.0,
            0.0,
            0.0,
            0.0,
            150.75,
            False,
            live_risk_cfg=live_risk_cfg,
        )
        legacy = calculate_live_risk(
            5.0,
            0.0,
            0.0,
            0.0,
            150.75,
            False,
            live_risk_cfg={"denominators": {"write_mb": 50.0}},
        )
        self.assertLess(calibrated, 30.0)
        self.assertLess(calibrated, legacy)

        with self.assertRaises(ValueError):
            calculate_live_risk(
                0.0,
                0.0,
                0.0,
                0.0,
                0.0,
                live_risk_cfg={"denominators": {"write_mb": 0.0}},
            )

        with tempfile.TemporaryDirectory() as directory:
            watch = Path(directory)
            collector = LiveCollector(
                self.cfg,
                Database(watch / "live.db"),
                RiskEngine(self.cfg, self.models),
            )
            with patch(
                "src.runtime.live_collector.calculate_live_risk",
                wraps=calculate_live_risk,
            ) as mock_calc:
                collector.step_window(
                    previous_bytes=collector._write_bytes(),
                    persist=False,
                    dt=1.0,
                    include_processes=False,
                )
            self.assertEqual(
                mock_calc.call_args.kwargs.get("live_risk_cfg"),
                live_risk_cfg,
            )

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
    def test_record_baseline_uses_live_collector_pipeline(self):
        import copy
        import json
        import threading
        from scripts.record_baseline import record

        cfg = copy.deepcopy(self.cfg)
        cfg["live"]["honeypots_per_folder"] = 1

        with tempfile.TemporaryDirectory() as directory:
            watch_dir = Path(directory) / "watch"
            out_dir = Path(directory) / "out"
            watch_dir.mkdir(parents=True, exist_ok=True)

            # 1. Verify step_window captures encrypted-looking, honeypot, and debounce
            db = Database(Path(directory) / "step.db")
            collector = LiveCollector(cfg, db, RiskEngine(cfg, self.models))
            collector._create_honeypots(watch_dir)
            honeypot = watch_dir / "~budget_2024_0.xlsx"
            high_entropy = watch_dir / "enc.bin"
            high_entropy.write_bytes(bytes(range(256)) * 256)
            collector._record("modified", str(high_entropy))
            collector._record("modified", str(honeypot))
            step_res, _ = collector.step_window(
                collector._write_bytes(), now=1.0, persist=False
            )
            self.assertEqual(step_res["signals"]["encrypted_looking_per_s"], 1)
            self.assertTrue(step_res["signals"]["honeypot_touched"])
            self.assertGreaterEqual(step_res["raw"], 85.0)
            self.assertEqual(step_res["state"], "Normal")  # debounced on single spike

            # 2. Verify record_baseline.py runs end-to-end through LiveCollector
            live_watch = Path(directory) / "live_watch"

            def simulate_activity() -> None:
                decoy = live_watch / "~budget_2024_0.xlsx"
                deadline = time.time() + 10.0
                while not decoy.exists() and time.time() < deadline:
                    time.sleep(0.05)
                time.sleep(0.3)
                payload = live_watch / "payload.bin"
                payload.write_bytes(bytes(range(256)) * 256)
                time.sleep(0.05)
                payload.write_bytes(bytes(range(256)) * 256)
                decoy.write_bytes(b"touched" * 64)

            worker = threading.Thread(target=simulate_activity, daemon=True)
            worker.start()
            report = record(
                duration=2.0,
                watch_paths=[live_watch],
                output_dir=out_dir,
                cfg=cfg,
                interval=0.25,
            )
            worker.join(timeout=5)

            self.assertTrue((out_dir / "baseline_summary.json").exists())
            self.assertGreater(report["windows"], 0)
            self.assertGreaterEqual(report["encrypted_looking_total"], 1)
            self.assertGreaterEqual(report["honeypot_hits"], 1)
            self.assertIn("ema_risk", report["p999"])
            lines = Path(report["jsonl"]).read_text(encoding="utf-8").splitlines()
            first_row = json.loads(lines[0])
            self.assertIn("ema_risk", first_row)
            self.assertIn("state", first_row)
    def test_live_collector_health_metrics(self):
        import copy
        import threading

        cfg = copy.deepcopy(self.cfg)
        cfg["live"]["honeypots_per_folder"] = 0

        with tempfile.TemporaryDirectory() as directory:
            watch_dir = Path(directory) / "watch"
            watch_dir.mkdir(parents=True, exist_ok=True)
            cfg["live"]["watch_paths"] = [str(watch_dir)]

            # Create sample files before starting the observer
            files = []
            for idx in range(7):
                path = watch_dir / f"file_{idx}.txt"
                path.write_text("benign content", encoding="utf-8")
                files.append(path)

            db = Database(Path(directory) / "health.db")
            collector = LiveCollector(cfg, db, RiskEngine(cfg, self.models))

            # 1. Before starting: STOPPED
            self.assertEqual(collector.health()["state"], "STOPPED")
            self.assertIn("health", collector.status())

            # 2. Observer running with valid watch path: HEALTHY
            collector.start_observer()
            try:
                self.assertEqual(collector.health()["state"], "HEALTHY")
                self.assertTrue(collector.health()["observer_alive"])

                # 3. More than 5 modified files in one window triggers DEGRADED
                for path in files:
                    collector._record("modified", str(path))
                result, _ = collector.step_window(
                    collector._write_bytes(), now=10.0, persist=False
                )
                health = result["collector_health"]
                self.assertEqual(health["state"], "DEGRADED")
                self.assertIn("file_inspection_capped", health["reasons"])
                self.assertGreaterEqual(health["events_dropped"], 2)
                self.assertGreaterEqual(health["events_received"], 7)
                self.assertEqual(health["windows_processed"], 1)
                self.assertEqual(health["last_window_ts"], 10.0)

                # 4. Unreadable/missing file increments read_errors
                self.assertEqual(
                    collector._looks_encrypted(watch_dir / "missing.bin"), 0
                )
                self.assertEqual(collector.health()["read_errors"], 1)
                self.assertIn("file_read_errors", collector.health()["reasons"])
            finally:
                collector.stop()

            # 5. Stopped cleanly: STOPPED again
            self.assertEqual(collector.health()["state"], "STOPPED")

            # 6. Loop thread alive while observer is down: BLIND
            collector._thread = threading.current_thread()
            blind = collector.health()
            self.assertEqual(blind["state"], "BLIND")
            self.assertIn("observer_not_running", blind["reasons"])
            collector._thread = None

    def test_risk_engine_contract_versions_confidence_and_policy_bridge(self):
        from src.response.policy_engine import PolicyEngine
        from src.runtime.risk_engine import build_policy_input

        engine = RiskEngine(self.cfg, self.models, use_shap=False)
        zeros = {name: 0.0 for name in self.models.features}
        live_res = engine.update(
            zeros,
            1.0,
            "LIVE",
            raw_risk=90.0,
            features_available=False,
            live_signals={"live_rule_engine": True, "honeypot_integrity": True},
        )
        self.assertIn("confidence", live_res)
        self.assertEqual(live_res["calibration_version"], self.cfg["live_risk"]["calibration_version"])
        self.assertEqual(live_res["feature_schema_version"], "1.0.0")
        self.assertEqual(live_res["evidence_families"]["independent_family_count"], 2)

        policy_payload = build_policy_input(live_res, attribution_class="DIRECT_OS")
        decision = PolicyEngine().evaluate_incident(policy_payload)
        self.assertEqual(decision["decision"], "MONITOR")

    def test_lazy_stage_model_bundle_defers_stage_deserialization(self):
        from src.common.models import ModelBundle

        verified_roots = []
        lazy_bundle = ModelBundle(
            lazy_stage=True,
            signature_verifier=lambda root: verified_roots.append(root),
        )
        self.assertEqual(len(verified_roots), 1)
        self.assertIsNone(lazy_bundle._stage)
        stage_model = lazy_bundle.stage
        self.assertIsNotNone(stage_model)
        self.assertEqual(stage_model.n_features_in_, len(lazy_bundle.features) + 2)




if __name__ == "__main__":
    unittest.main()
