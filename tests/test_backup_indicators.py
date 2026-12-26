import pytest
from src.response.backup_indicators import BackupTargetingDetector

def test_regex_shadow_copy_deletion():
    detector = BackupTargetingDetector()
    res = detector.evaluate_command_line("cmd.exe", "vssadmin.exe delete shadows /all /quiet")
    assert res["is_threat"] is True
    assert res["severity"] == "Critical"
    assert res["evidence_family"] == "backup_tamper"

def test_powershell_stop_service_vss():
    detector = BackupTargetingDetector()
    res = detector.evaluate_command_line("powershell.exe", "Stop-Service -Name vss")
    assert res["is_threat"] is True
    assert res["severity"] == "Critical"

def test_benign_command():
    detector = BackupTargetingDetector()
    res = detector.evaluate_command_line("git.exe", "git status")
    assert res["is_threat"] is False
    assert res["severity"] == "Normal"