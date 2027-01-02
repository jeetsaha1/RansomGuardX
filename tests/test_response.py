import unittest
import tempfile
import json
from pathlib import Path
from src.response.isolate import ResponseEngine, ResponseError

class TestResponseEnginePhase3(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.base_path = Path(self.temp_dir.name)
        
        cfg = {
            "response": {
                "dry_run": False,
                "live_response": True,
                "quarantine_dir": str(self.base_path / "quarantine")
            }
        }
        self.engine = ResponseEngine(cfg)
        self.engine.manifest_dir = self.base_path / "manifests"

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_hash_verification_failure_on_release(self):
        test_file = self.base_path / "important_data.docx"
        test_file.write_text("Critical original data content")
        
        res = self.engine.quarantine_files(
            target_paths=[str(test_file)],
            incident_id="inc_tamper_test",
            manifest_root=self.engine.manifest_dir
        )
        
        manifest_path = Path(res["manifest_path"])
        quarantine_file_path = Path(res["quarantined_files"][0]["quarantine_path"])
        
        # Simulate quarantine file corruption/tampering
        quarantine_file_path.write_text("Tampered file content!")
        
        with self.assertRaises(ResponseError) as ctx:
            self.engine.release(str(manifest_path))
            
        self.assertIn("Hash verification failed", str(ctx.exception))
