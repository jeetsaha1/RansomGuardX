import os
import pytest
from pathlib import Path
from src.response.isolate import ResponseEngine, ResponseError, validate_canonical_path

def test_symlink_rejection_before_resolve(tmp_path):
    target = tmp_path / "real_file.txt"
    target.write_text("hello")
    symlink = tmp_path / "link_file.txt"
    
    try:
        os.symlink(target, symlink)
    except OSError:
        pytest.skip("Symlink creation not supported in OS environment")
        
    with pytest.raises(ResponseError, match="symlink"):
        validate_canonical_path(str(symlink))

def test_scope_boundary_enforcement(tmp_path):
    allowed = tmp_path / "allowed_folder"
    allowed.mkdir()
    outside = tmp_path / "outside_file.txt"
    outside.write_text("data")
    
    with pytest.raises(ResponseError, match="outside permitted scope"):
        validate_canonical_path(str(outside), allowed_roots=[allowed])

def test_response_engine_dry_run_default(tmp_path):
    engine = ResponseEngine({"response": {"dry_run": True, "live_response": False}})
    test_file = tmp_path / "test_doc.docx"
    test_file.write_bytes(b"Victim data")
    
    res = engine.quarantine_files([str(test_file)], incident_id="inc_001")
    assert res["mode"] == "DRY_RUN"
    assert test_file.exists(), "File must not move during DRY_RUN mode"
    assert res["quarantined_files"][0]["status"] == "DRY_RUN_PREVIEW"

def test_quarantine_and_verified_release(tmp_path):
    cfg = {
        "response": {
            "dry_run": False,
            "live_response": True,
            "quarantine_dir": str(tmp_path / "quarantine")
        }
    }
    engine = ResponseEngine(cfg)
    test_file = tmp_path / "victim.docx"
    test_file.write_bytes(b"Important user content")
    
    # 1. Execute Quarantine
    res = engine.quarantine_files([str(test_file)], incident_id="inc_restore_test")
    assert res["mode"] == "EXECUTED"
    assert not test_file.exists(), "Original file must be moved"
    
    # 2. Execute Release & Hash Verification
    rel = engine.release("inc_restore_test")
    assert rel["status"] == "RELEASED"
    assert str(test_file) in rel["restored_files"]
    assert test_file.exists()
    assert test_file.read_bytes() == b"Important user content"

def test_self_pid_protection():
    engine = ResponseEngine({"response": {"dry_run": False, "live_response": True}})
    with pytest.raises(ResponseError, match="agent process itself"):
        engine.suspend_process(os.getpid())