import os
import unittest
import tempfile
from pathlib import Path
from src.response.isolate import ResponseEngine, ResponseError, validate_canonical_path

class TestResponseEngine(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self.tmp_dir.name)

    def tearDown(self):
        self.tmp_dir.cleanup()

    def test_scope_boundary_enforcement(self):
        allowed = self.tmp_path / "allowed_folder"
        allowed.mkdir()
        outside = self.tmp_path / "outside_file.txt"
        outside.write_text("data")
        
        with self.assertRaises(ResponseError):
            validate_canonical_path(str(outside), allowed_roots=[allowed])

    def test_response_engine_dry_run_default(self):
        engine = ResponseEngine({"response": {"dry_run": True, "live_response": False}})
        test_file = self.tmp_path / "test_doc.docx"
        test_file.write_bytes(b"Victim data")
        
        res = engine.quarantine_files([str(test_file)], incident_id="inc_001")
        self.assertEqual(res["mode"], "DRY_RUN")
        self.assertTrue(test_file.exists())
        self.assertEqual(res["quarantined_files"][0]["status"], "DRY_RUN_PREVIEW")

    def test_live_response_blocked_when_dry_run_true(self):
        engine = ResponseEngine({"response": {"dry_run": True, "live_response": True}})
        test_file = self.tmp_path / "test_doc.docx"
        test_file.write_bytes(b"Victim data")
        
        with self.assertRaises(ResponseError):
            engine.quarantine_files([str(test_file)], incident_id="inc_002", live_response=True)

    def test_quarantine_and_verified_release(self):
        cfg = {
            "response": {
                "dry_run": False,
                "live_response": True,
                "quarantine_dir": str(self.tmp_path / "quarantine")
            }
        }
        engine = ResponseEngine(cfg)
        test_file = self.tmp_path / "victim.docx"
        test_file.write_bytes(b"Important user content")
        
        res = engine.quarantine_files([str(test_file)], incident_id="inc_restore_test")
        self.assertEqual(res["mode"], "EXECUTED")
        self.assertFalse(test_file.exists())
        
        rel = engine.release("inc_restore_test")
        self.assertEqual(rel["status"], "RELEASED")
        self.assertTrue(test_file.exists())
        self.assertEqual(test_file.read_bytes(), b"Important user content")

    def test_self_pid_protection(self):
        engine = ResponseEngine({"response": {"dry_run": False, "live_response": True}})
        with self.assertRaises(ResponseError):
            engine.suspend_process(os.getpid())

    def test_pid_reuse_refusal(self):
        engine = ResponseEngine({"response": {"dry_run": False, "live_response": True}})
        # Seed registry with mismatched creation time for fake PID
        fake_record = {
            "pid": 99999,
            "create_time": 1000.0,
            "exe_path": "/fake/path",
            "incident_id": "inc_reuse_test",
            "suspended_at_utc": "2026-12-27T00:00:00"
        }
        engine.registry_path.parent.mkdir(parents=True, exist_ok=True)
        import json
        with open(engine.registry_path, "w") as f:
            json.dump({"99999": fake_record}, f)

        res = engine.release("inc_reuse_test")
        self.assertNotIn(99999, res["resumed_processes"])