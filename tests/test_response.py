import unittest
import tempfile
import json
import os
from pathlib import Path
from src.response.isolate import ResponseEngine, ResponseError

class TestResponseEngine(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.base_path = Path(self.temp_dir.name)
        
        cfg = {
            "response": {
                "dry_run": True,
                "live_response": False,
                "quarantine_dir": str(self.base_path / "quarantine")
            }
        }
        self.engine = ResponseEngine(cfg)
        self.engine.manifest_dir = self.base_path / "manifests"

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_response_engine_dry_run_default(self):
        self.assertTrue(self.engine.dry_run)
        self.assertFalse(self.engine.live_response)

    def test_quarantine_target_type_and_preview(self):
        test_file = self.base_path / "target_preview.docx"
        test_file.write_text("Preview target content")
        
        res = self.engine.quarantine_files(
            target_paths=[str(test_file)],
            incident_id="inc_preview_01",
            target_type="victim_file_copy",
            manifest_root=self.engine.manifest_dir
        )
        
        self.assertEqual(res["mode"], "DRY_RUN")
        self.assertEqual(res["quarantined_files"][0]["target_type"], "victim_file_copy")
        self.assertEqual(res["quarantined_files"][0]["status"], "DRY_RUN_PREVIEW")

    def test_hash_verification_failure_on_release(self):
        # Configure engine for executed mode in temp dir
        cfg = {
            "response": {
                "dry_run": False,
                "live_response": True,
                "quarantine_dir": str(self.base_path / "quarantine")
            }
        }
        exec_engine = ResponseEngine(cfg)
        exec_engine.manifest_dir = self.base_path / "manifests"

        test_file = self.base_path / "important_data.docx"
        test_file.write_text("Critical original data content")
        
        res = exec_engine.quarantine_files(
            target_paths=[str(test_file)],
            incident_id="inc_tamper_test",
            manifest_root=exec_engine.manifest_dir
        )
        
        manifest_path = Path(res["manifest_path"])
        quarantine_file_path = Path(res["quarantined_files"][0]["quarantine_path"])
        
        # Simulate quarantine file corruption/tampering
        quarantine_file_path.write_text("Tampered file content!")
        
        with self.assertRaises(ResponseError) as ctx:
            exec_engine.release(str(manifest_path))
            
        self.assertIn("Hash verification failed", str(ctx.exception))

        def test_remote_share_containment_adapter(self):
            from src.response.share_containment import ShareContainmentAdapter
            adapter = ShareContainmentAdapter()
            res = adapter.contain_remote_session(share_name="\\server\docs", source_ip="192.168.1.50")
            self.assertEqual(res["attribution_class"], "REMOTE_SHARE")
            self.assertEqual(res["status"], "DRY_RUN_PREVIEW")

        def test_recovery_metrics_logger(self):
            from src.response.recovery_metrics import RecoveryMetricsLogger
            logger = RecoveryMetricsLogger(log_dir=self.base_path / "recovery_logs")
            res = logger.record_restore_drill(
                drill_id="drill_test_01",
                total_files=5,
                restored_files=5,
                hash_verified_count=5,
                rpo_seconds=12.5,
                rto_seconds=3.2
            )
            self.assertEqual(res["status"], "PASSED")
            self.assertEqual(res["hash_verification_rate_pct"], 100.0)

        def test_defender_handoff_adapter(self):
            from src.response.defender_handoff import DefenderHandoffAdapter
            adapter = DefenderHandoffAdapter()
            res = adapter.notify_os_antivirus(incident_id="inc_def_01", target_path="C:\\data\\file.doc")
            self.assertEqual(res["handoff_status"], "NOTIFIED")
            self.assertEqual(res["incident_id"], "inc_def_01")

        def test_multi_file_restore_drill(self):
            from src.response.recovery_metrics import RecoveryMetricsLogger
        
            # Create temporary test files and manifests
            file1 = self.base_path / "drill1.txt"
            file1.write_text("Data 1")
        
            cfg = {
                "response": {
                "dry_run": False,
                "live_response": True,
                "quarantine_dir": str(self.base_path / "quarantine")
                }
            }
            exec_engine = ResponseEngine(cfg)
            exec_engine.manifest_dir = self.base_path / "manifests"
        
            q_res = exec_engine.quarantine_files(
                target_paths=[str(file1)],
                incident_id="inc_multi_drill",
                manifest_root=exec_engine.manifest_dir
            )
        
            logger = RecoveryMetricsLogger(log_dir=self.base_path / "recovery_logs")
            drill_res = logger.run_multi_file_restore_drill(
                engine=exec_engine,
                manifest_paths=[q_res["manifest_path"]],
                drill_id="drill_test_multi"
            )
        
            self.assertEqual(drill_res["status"], "PASSED")
            self.assertEqual(drill_res["restored_files"], 1)


