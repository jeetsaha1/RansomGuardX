import pytest
from src.response.backup_indicators import BackupTargetingDetector

def test_vssadmin_shadow_deletion_detected():
    detector = BackupTargetingDetector()
    cmd = "cmd.exe /c vssadmin delete shadows /all /quiet"
    res = detector.evaluate_command_line("cmd.exe", cmd)
    
    assert res["is_threat"] is True
    assert res["severity"] == "Critical"
    assert "vssadmin delete shadows" in res["matched_patterns"]
    assert res["evidence_family"] == "backup_tamper"

def test_benign_command_ignored():
    detector = BackupTargetingDetector()
    cmd = "git commit -m 'Initial commit'"
    res = detector.evaluate_command_line("git.exe", cmd)
    
    assert res["is_threat"] is False
    assert res["severity"] == "Normal"