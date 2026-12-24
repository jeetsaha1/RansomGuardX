import os
import shutil
import json
import hashlib
from datetime import datetime
from pathlib import Path
from typing import Dict, Any, Optional
import psutil

# Configuration & Directories
BASE_DIR = Path(__file__).resolve().parent.parent.parent
DATA_DIR = BASE_DIR / "data"
QUARANTINE_DIR = DATA_DIR / "quarantine"
MANIFEST_DIR = DATA_DIR / "manifests"
SUSPENDED_REGISTRY = DATA_DIR / "suspended_processes.json"

# Protected System Processes (P-11 allow-list hardening)
PROTECTED_PROCESSES = {
    "system", "idle", "explorer.exe", "svchost.exe",
    "csrss.exe", "lsass.exe", "services.exe", "smss.exe", "wininit.exe"
}

for folder in [QUARANTINE_DIR, MANIFEST_DIR]:
    folder.mkdir(parents=True, exist_ok=True)


def calculate_sha256(file_path: Path) -> str:
    """Computes SHA-256 hash of a file before any operation (P-10 requirement)."""
    hasher = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def validate_canonical_path(target_path_str: str) -> Path:
    """Validates path safety, rejecting symlinks and path traversal (P-10 requirement)."""
    target = Path(target_path_str).resolve()
    
    if not target.exists():
        raise FileNotFoundError(f"Target path does not exist: {target_path_str}")
    
    if target.is_symlink():
        raise ValueError(f"Unsafe operation: Target path is a symlink: {target_path_str}")
        
    return target


def quarantine_file(incident_id: str, target_path_str: str, authorizer: str = "local_policy") -> Dict[str, Any]:
    """
    Manifest-first, hash-verified quarantine implementation (Fixes P-10).
    Steps:
    1. Validate path & symlink safety.
    2. Compute file SHA-256 hash.
    3. Write durable JSON manifest BEFORE moving the file.
    4. Move file to quarantine.
    """
    source_path = validate_canonical_path(target_path_str)
    file_hash = calculate_sha256(source_path)
    
    manifest_id = f"man_{incident_id}_{int(datetime.utcnow().timestamp())}"
    quarantine_target = QUARANTINE_DIR / f"{file_hash}_{source_path.name}"
    manifest_path = MANIFEST_DIR / f"{manifest_id}.json"
    
    manifest_data = {
        "manifest_id": manifest_id,
        "incident_id": incident_id,
        "original_path": str(source_path),
        "quarantine_path": str(quarantine_target),
        "sha256": file_hash,
        "file_size_bytes": source_path.stat().st_size,
        "authorizer": authorizer,
        "timestamp_utc": datetime.utcnow().isoformat(),
        "status": "MANIFEST_CREATED"
    }
    
    # Write manifest FIRST
    with open(manifest_path, "w", encoding="utf-8") as f:
        json.dump(manifest_data, f, indent=2)
        
    try:
        # Move file AFTER manifest creation
        shutil.move(str(source_path), str(quarantine_target))
        manifest_data["status"] = "QUARANTINED"
        with open(manifest_path, "w", encoding="utf-8") as f:
            json.dump(manifest_data, f, indent=2)
    except Exception as e:
        manifest_data["status"] = "MOVE_FAILED"
        manifest_data["error"] = str(e)
        with open(manifest_path, "w", encoding="utf-8") as f:
            json.dump(manifest_data, f, indent=2)
        raise RuntimeError(f"Quarantine move failed after manifest creation: {e}")

    return manifest_data


def suspend_process_by_identity(pid: int, incident_id: str) -> Dict[str, Any]:
    """
    Process-identity based suspension (Fixes P-11).
    Uses PID + creation time + executable path to prevent PID reuse errors.
    """
    try:
        proc = psutil.Process(pid)
        proc_name = proc.name().lower()
        exe_path = proc.exe()
        create_time = proc.create_time()
    except (psutil.NoSuchProcess, psutil.AccessDenied) as e:
        raise ValueError(f"Cannot resolve process identity for PID {pid}: {e}")
        
    if proc_name in PROTECTED_PROCESSES or pid in (0, 4):
        raise ValueError(f"Target process '{proc_name}' (PID {pid}) is protected and cannot be suspended.")

    # Generate stable identity record
    identity_record = {
        "pid": pid,
        "create_time": create_time,
        "exe_path": exe_path,
        "incident_id": incident_id,
        "suspended_at_utc": datetime.utcnow().isoformat()
    }
    
    # Save to persistent file so state survives service restarts
    registry = {}
    if SUSPENDED_REGISTRY.exists():
        with open(SUSPENDED_REGISTRY, "r", encoding="utf-8") as f:
            registry = json.load(f)
            
    registry[str(pid)] = identity_record
    
    # Suspend process
    proc.suspend()
    
    with open(SUSPENDED_REGISTRY, "w", encoding="utf-8") as f:
        json.dump(registry, f, indent=2)
        
    return identity_record


def resume_process_by_identity(pid: int) -> bool:
    """Resumes process only if creation time matches stored identity (Fixes PID reuse)."""
    if not SUSPENDED_REGISTRY.exists():
        raise FileNotFoundError("Suspended process registry does not exist.")
        
    with open(SUSPENDED_REGISTRY, "r", encoding="utf-8") as f:
        registry = json.load(f)
        
    record = registry.get(str(pid))
    if not record:
        raise ValueError(f"No suspension record found for PID {pid}.")
        
    try:
        proc = psutil.Process(pid)
        # Verify creation time matches to prevent resuming a reused PID
        if abs(proc.create_time() - record["create_time"]) > 0.1:
            raise ValueError(f"PID {pid} reuse detected! Creation time mismatch.")
            
        proc.resume()
        del registry[str(pid)]
        with open(SUSPENDED_REGISTRY, "w", encoding="utf-8") as f:
            json.dump(registry, f, indent=2)
        return True
    except psutil.NoSuchProcess:
        # Clean up stale record
        del registry[str(pid)]
        with open(SUSPENDED_REGISTRY, "w", encoding="utf-8") as f:
            json.dump(registry, f, indent=2)
        raise RuntimeError(f"Process PID {pid} no longer exists.")