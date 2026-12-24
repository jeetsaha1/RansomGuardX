import pytest
import os
import json
from pathlib import Path
from src.response.isolate import quarantine_file, validate_canonical_path

def test_manifest_first_quarantine(tmp_path):
    test_file = tmp_path / "test_victim.docx"
    test_file.write_bytes(b"Sample victim content for ransomware test.")
    
    result = quarantine_file(incident_id="inc_001", target_path_str=str(test_file))
    
    assert not test_file.exists()
    assert Path(result["quarantine_path"]).exists()
    
    manifest_file = Path(result["quarantine_path"]).parent.parent / "manifests" / f"{result['manifest_id']}.json"
    assert manifest_file.exists()
    
    with open(manifest_file, "r") as f:
        data = json.load(f)
        assert data["sha256"] == result["sha256"]
        assert data["status"] == "QUARANTINED"

def test_symlink_rejection(tmp_path):
    target = tmp_path / "real_file.txt"
    target.write_text("hello")
    symlink = tmp_path / "link_file.txt"
    
    try:
        os.symlink(target, symlink)
    except OSError:
        pytest.skip("Symlink creation not supported in test environment")
        
    with pytest.raises(ValueError, match="symlink"):
        validate_canonical_path(str(symlink))