import os
import shutil
import json
import hashlib
import psutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Any, List, Optional

class ResponseError(Exception):
    """Custom exception raised for invalid or unsafe response operations."""
    pass

def calculate_sha256(file_path: Path) -> str:
    hasher = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            hasher.update(chunk)
    return hasher.hexdigest()

def validate_canonical_path(target_path_str: str, allowed_roots: Optional[List[Path]] = None) -> Path:
    raw_path = Path(target_path_str)
    
    if raw_path.is_symlink():
        raise ResponseError(f"Unsafe operation: Target path is a symlink: {target_path_str}")
        
    for parent in raw_path.parents:
        if parent.exists() and parent.is_symlink():
            raise ResponseError(f"Unsafe operation: Parent directory is a symlink: {parent}")
            
    resolved = raw_path.resolve()
    if not resolved.exists():
        raise ResponseError(f"Target path does not exist: {target_path_str}")

    if allowed_roots:
        in_scope = any(resolved == root or root in resolved.parents for root in allowed_roots)
        if not in_scope:
            raise ResponseError(f"Target path {resolved} is outside permitted scope boundaries.")

    return resolved

class ResponseEngine:
    def __init__(self, cfg: Optional[Dict[str, Any]] = None):
        self.cfg = cfg or {}
        resp_cfg = self.cfg.get("response", {})
        
        self.dry_run = resp_cfg.get("dry_run", True)
        self.live_response = resp_cfg.get("live_response", False)
        
        base_dir = Path(__file__).resolve().parent.parent.parent
        quarantine_config = resp_cfg.get("quarantine_dir", "data/quarantine")
        
        self.quarantine_dir = base_dir / quarantine_config
        self.manifest_dir = base_dir / "data" / "manifests"
        self.registry_path = base_dir / "data" / "suspended_processes.json"
        
        self.protected_processes = {
            "system", "idle", "explorer.exe", "svchost.exe",
            "csrss.exe", "lsass.exe", "services.exe", "smss.exe", "wininit.exe"
        }

    def _ensure_directories(self, custom_manifest_dir: Optional[Path] = None):
        self.quarantine_dir.mkdir(parents=True, exist_ok=True)
        target_manifest = custom_manifest_dir or self.manifest_dir
        target_manifest.mkdir(parents=True, exist_ok=True)

    def _validate_destination(self, dest_path: Path) -> Path:
        resolved = dest_path.resolve()
        quarantine_resolved = self.quarantine_dir.resolve()
        try:
            resolved.relative_to(quarantine_resolved)
        except ValueError:
            raise ResponseError(f"Destination {resolved} outside quarantine directory {quarantine_resolved}")
        return resolved

    def quarantine_files(
        self, 
        target_paths: List[str], 
        incident_id: str = "inc_default", 
        authorizer: str = "local_policy",
        manifest_root: Optional[Path] = None,
        live_response: Optional[bool] = None,
        allowed_roots: Optional[List[Path]] = None,
        **kwargs
    ) -> Dict[str, Any]:
        target_manifest_dir = manifest_root or self.manifest_dir
        self._ensure_directories(target_manifest_dir)
        results = []
        
        active_live = self.live_response if live_response is None else live_response
        
        # Working Rule 6 Guard: Raise ResponseError if live action attempted while dry_run is true
        if active_live and self.dry_run:
            raise ResponseError("Live response is disabled while response.dry_run is true")
            
        is_executed_mode = active_live and not self.dry_run
        mode = "EXECUTED" if is_executed_mode else "DRY_RUN"
        
        for path_str in target_paths:
            try:
                source_path = validate_canonical_path(path_str, allowed_roots=allowed_roots)
                file_hash = calculate_sha256(source_path)
                
                manifest_id = f"man_{incident_id}_{int(datetime.now(timezone.utc).timestamp())}_{file_hash[:8]}"
                quarantine_target = self.quarantine_dir / f"{file_hash}_{source_path.name}"
                self._validate_destination(quarantine_target)
                manifest_path = target_manifest_dir / f"{manifest_id}.json"
                
                manifest_data = {
                    "manifest_id": manifest_id,
                    "manifest_path": str(manifest_path),
                    "incident_id": incident_id,
                    "original_path": str(source_path),
                    "quarantine_path": str(quarantine_target),
                    "sha256": file_hash,
                    "file_size_bytes": source_path.stat().st_size,
                    "authorizer": authorizer,
                    "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                    "execution_mode": mode,
                    "status": "MANIFEST_CREATED"
                }
                
                with open(manifest_path, "w", encoding="utf-8") as f:
                    json.dump(manifest_data, f, indent=2)
                    
                if is_executed_mode:
                    shutil.move(str(source_path), str(quarantine_target))
                    manifest_data["status"] = "QUARANTINED"
                    with open(manifest_path, "w", encoding="utf-8") as f:
                        json.dump(manifest_data, f, indent=2)
                else:
                    manifest_data["status"] = "DRY_RUN_PREVIEW"
                    
                results.append(manifest_data)
            except Exception as e:
                raise ResponseError(f"Quarantine failed for {path_str}: {e}")
                
        primary_manifest = results[0] if results else {}
        primary_manifest_path = primary_manifest.get("manifest_path", "")
        return {
            "mode": mode,
            "manifest_path": primary_manifest_path,
            "quarantined_files": results
        }

    def suspend_process(self, pid: int, incident_id: str = "inc_default", live_response: Optional[bool] = None, **kwargs) -> Dict[str, Any]:
        self._ensure_directories()
        
        if pid == os.getpid():
            raise ResponseError(f"Cannot suspend agent process itself (PID {pid}).")
            
        try:
            proc = psutil.Process(pid)
            proc_name = proc.name().lower()
            exe_path = proc.exe()
            create_time = proc.create_time()
        except (psutil.NoSuchProcess, psutil.AccessDenied) as e:
            raise ResponseError(f"Cannot resolve process identity for PID {pid}: {e}")

        if proc_name in self.protected_processes or pid in (0, 4):
            raise ResponseError(f"Target process '{proc_name}' (PID {pid}) is protected.")

        identity_record = {
            "pid": pid,
            "create_time": create_time,
            "exe_path": exe_path,
            "incident_id": incident_id,
            "suspended_at_utc": datetime.now(timezone.utc).isoformat()
        }

        active_live = self.live_response if live_response is None else live_response
        if active_live and self.dry_run:
            raise ResponseError("Live response is disabled while response.dry_run is true")

        registry = {}
        if self.registry_path.exists():
            with open(self.registry_path, "r", encoding="utf-8") as f:
                registry = json.load(f)

        registry[str(pid)] = identity_record

        is_executed_mode = active_live and not self.dry_run
        if is_executed_mode:
            proc.suspend()
            identity_record["status"] = "SUSPENDED"
        else:
            identity_record["status"] = "DRY_RUN_PREVIEW"

        with open(self.registry_path, "w", encoding="utf-8") as f:
            json.dump(registry, f, indent=2)

        return identity_record

    def release(self, target_identifier: str) -> Dict[str, Any]:
        self._ensure_directories()
        restored_files = []
        resumed_processes = []
        
        target_path_obj = Path(target_identifier)
        if target_path_obj.exists() and target_path_obj.suffix == ".json":
            manifest_files = [target_path_obj]
        else:
            manifest_files = list(self.manifest_dir.glob("*.json")) if self.manifest_dir.exists() else []

        matched_incident_ids = set()

        for manifest_file in manifest_files:
            with open(manifest_file, "r", encoding="utf-8") as f:
                data = json.load(f)
                
            inc_id = data.get("incident_id")
            matches_incident = (inc_id == target_identifier)
            matches_manifest = (str(manifest_file.resolve()) == str(target_path_obj.resolve()))
            
            if matches_incident or matches_manifest:
                if inc_id:
                    matched_incident_ids.add(inc_id)
                if data.get("status") == "QUARANTINED":
                    q_path = Path(data["quarantine_path"])
                    orig_path = Path(data["original_path"])
                    
                    if q_path.exists():
                        if orig_path.exists():
                            backup_existing = orig_path.with_suffix(orig_path.suffix + ".bak")
                            shutil.move(str(orig_path), str(backup_existing))
                            
                        orig_path.parent.mkdir(parents=True, exist_ok=True)
                        shutil.move(str(q_path), str(orig_path))
                        
                        restored_hash = calculate_sha256(orig_path)
                        if restored_hash != data["sha256"]:
                            raise ResponseError(f"Hash verification failed restoring {orig_path}!")
                            
                        data["status"] = "RESTORED"
                        with open(manifest_file, "w", encoding="utf-8") as mf:
                            json.dump(data, mf, indent=2)
                        restored_files.append(str(orig_path))

        if self.registry_path.exists():
            with open(self.registry_path, "r", encoding="utf-8") as f:
                registry = json.load(f)

            pids_to_remove = []
            for pid_str, record in registry.items():
                record_inc = record.get("incident_id")
                if record_inc == target_identifier or record_inc in matched_incident_ids:
                    pid = int(pid_str)
                    try:
                        proc = psutil.Process(pid)
                        if abs(proc.create_time() - record["create_time"]) <= 0.1:
                            proc.resume()
                            resumed_processes.append(pid)
                        pids_to_remove.append(pid_str)
                    except psutil.NoSuchProcess:
                        pids_to_remove.append(pid_str)

            for p in pids_to_remove:
                del registry[p]

            with open(self.registry_path, "w", encoding="utf-8") as f:
                json.dump(registry, f, indent=2)

        return {
            "incident_id": target_identifier,
            "restored_files": restored_files,
            "resumed_processes": resumed_processes,
            "status": "RELEASED"
        }

def quarantine_file(incident_id: str, target_path_str: str, authorizer: str = "local_policy") -> Dict[str, Any]:
    engine = ResponseEngine({"response": {"dry_run": False, "live_response": True}})
    res = engine.quarantine_files([target_path_str], incident_id=incident_id, authorizer=authorizer)
    return res["quarantined_files"][0]

def suspend_process_by_identity(pid: int, incident_id: str) -> Dict[str, Any]:
    engine = ResponseEngine({"response": {"dry_run": False, "live_response": True}})
    return engine.suspend_process(pid, incident_id=incident_id)

def resume_process_by_identity(pid: int) -> bool:
    engine = ResponseEngine({"response": {"dry_run": False, "live_response": True}})
    if not engine.registry_path.exists():
        raise FileNotFoundError("Suspended process registry missing.")
    with open(engine.registry_path, "r", encoding="utf-8") as f:
        registry = json.load(f)
    record = registry.get(str(pid))
    if not record:
        raise ValueError(f"No suspension record found for PID {pid}.")
    res = engine.release(record["incident_id"])
    return pid in res["resumed_processes"]