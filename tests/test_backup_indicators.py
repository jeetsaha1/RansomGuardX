import unittest
from src.response.backup_indicators import BackupTargetingDetector

class TestBackupTargetingDetector(unittest.TestCase):
    def test_regex_shadow_copy_deletion(self):
        detector = BackupTargetingDetector()
        res = detector.evaluate_command_line("cmd.exe", "vssadmin.exe delete shadows /all /quiet")
        self.assertTrue(res["is_threat"])
        self.assertEqual(res["severity"], "Critical")

    def test_powershell_stop_service_vss(self):
        detector = BackupTargetingDetector()
        res = detector.evaluate_command_line("powershell.exe", "Stop-Service -Name vss")
        self.assertTrue(res["is_threat"])

    def test_benign_command(self):
        detector = BackupTargetingDetector()
        res = detector.evaluate_command_line("git.exe", "git status")
        self.assertFalse(res["is_threat"])