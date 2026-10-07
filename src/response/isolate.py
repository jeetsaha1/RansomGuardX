from __future__ import annotations

import hashlib
import json
import os
import shutil
import time
from pathlib import Path
from typing import Any


class ResponseError(RuntimeError):
    pass


class ResponseEngine:
    """Reversible containment; dry-run is the default and replay is simulated."""

    def __init__(self, cfg: dict[str, Any]) -> None:
        response = cfg["response"]
        self.dry_run = bool(response.get("dry_run", True))
        self.quarantine_dir = Path(response["quarantine_dir"])
        self.allowlist = {name.lower() for name in response.get("allowlist_procs", [])}
        self._suspended: set[int] = set()

    def _validate_destination(self, destination: Path) -> None:
        root = self.quarantine_dir.resolve()
        try:
            destination.resolve().relative_to(root)
        except ValueError as exc:
            raise ResponseError("Quarantine destination escapes configured directory") from exc

    def quarantine_files(
        self,
        paths: list[str | Path],
        incident_id: int | str,
        live_response: bool = False,
        manifest_root: Path | None = None,
    ) -> dict[str, Any]:
        if live_response and self.dry_run:
            raise ResponseError("Live response is disabled while response.dry_run is true")
        if not live_response:
            mode = "DRY_RUN"
        else:
            mode = "EXECUTED"
        destination_root = self.quarantine_dir / f"inc{incident_id}"
        manifest: dict[str, Any] = {
            "incident": str(incident_id),
            "ts": time.time(),
            "mode": mode,
            "items": [],
        }
        for source_value in paths:
            source = Path(source_value)
            if not source.is_absolute():
                raise ResponseError(f"Response path must be absolute: {source}")
            destination = destination_root / (
                hashlib.sha256(str(source).encode("utf-8")).hexdigest()[:12]
                + "_"
                + source.name
            )
            self._validate_destination(destination)
            item = {"src": str(source), "dst": str(destination), "mode": mode}
            if mode == "EXECUTED":
                if not source.exists():
                    raise ResponseError(f"Response source does not exist: {source}")
                destination_root.mkdir(parents=True, exist_ok=True)
                shutil.move(str(source), str(destination))
            manifest["items"].append(item)
        root = manifest_root or destination_root
        root.mkdir(parents=True, exist_ok=True)
        manifest_path = root / "manifest.json"
        manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        manifest["manifest_path"] = str(manifest_path)
        return manifest

    def suspend_process(self, pid: int, live_response: bool = False) -> dict[str, Any]:
        if pid in {0, 4, os.getpid()}:
            raise ResponseError(f"Refusing to suspend protected PID: {pid}")
        if not live_response:
            return {"pid": pid, "mode": "DRY_RUN", "action": "suspend"}
        if self.dry_run:
            raise ResponseError("Live response is disabled while response.dry_run is true")
        import psutil

        process = psutil.Process(pid)
        if process.name().lower() in self.allowlist:
            raise ResponseError(f"Process is allow-listed: {process.name()}")
        process.suspend()
        self._suspended.add(pid)
        return {"pid": pid, "mode": "EXECUTED", "action": "suspend"}

    def release(self, manifest_path: str | Path) -> dict[str, Any]:
        manifest_file = Path(manifest_path)
        if not manifest_file.exists():
            raise ResponseError(f"Manifest does not exist: {manifest_file}")
        manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
        if not isinstance(manifest, dict) or "items" not in manifest:
            raise ResponseError("Invalid response manifest")
        restored = []
        for item in manifest.get("items", []):
            source = Path(item["src"])
            destination = Path(item["dst"])
            if destination.exists():
                source.parent.mkdir(parents=True, exist_ok=True)
                shutil.move(str(destination), str(source))
                restored.append(str(source))
        resumed = []
        for pid in manifest.get("suspended_pids", []):
            if pid in self._suspended:
                try:
                    import psutil
                    psutil.Process(pid).resume()
                    resumed.append(pid)
                    self._suspended.discard(pid)
                except (OSError, psutil.Error):
                    continue
        manifest["released_at"] = time.time()
        manifest["restored"] = restored
        manifest["resumed_pids"] = resumed
        manifest_file.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        return manifest
