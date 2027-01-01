from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import joblib

from .config import PROJECT_ROOT
from .signing import verify_checksum_manifest_signature


def _verify_manifest_hashes(root: Path, required_files: tuple[str, ...]) -> None:
    """Verify SHA-256 digests against checksums.sha256 before loading artifacts (P-19 / RGX-S3)."""
    checksum_file = root / "checksums.sha256"
    if not checksum_file.exists():
        return
    expected: dict[str, str] = {}
    for line in checksum_file.read_text(encoding="utf-8").splitlines():
        parts = line.strip().split()
        if len(parts) == 2:
            digest, filename = parts
            expected[filename] = digest
    for filename in required_files:
        if filename not in expected:
            raise ValueError(f"Artifact missing from checksums.sha256: {filename}")
        target = root / filename
        actual = hashlib.sha256(target.read_bytes()).hexdigest()
        if actual != expected[filename]:
            raise ValueError(f"Checksum mismatch for {filename}: expected {expected[filename]}, got {actual}")


class ModelBundle:
    def __init__(
        self,
        models_dir: Path | None = None,
        verify_checksums: bool = True,
        signing_secret: str | bytes | None = None,
    ) -> None:
        root = models_dir or PROJECT_ROOT / "models"
        risk_path = root / "risk_rf.joblib"
        stage_path = root / "stage_rf.joblib"
        if not risk_path.exists():
            raise FileNotFoundError(f"Risk model not found: {risk_path}")
        if not stage_path.exists():
            raise FileNotFoundError(f"Stage model not found: {stage_path}")

        meta_path = root / "meta.json"
        if verify_checksums:
            to_verify = ["risk_rf.joblib", "stage_rf.joblib"]
            if meta_path.exists():
                to_verify.append("meta.json")
            _verify_manifest_hashes(root, tuple(to_verify))
            if signing_secret is not None:
                verify_checksum_manifest_signature(
                    root / "checksums.sha256", root / "checksums.sig", signing_secret
                )

        risk_bundle: dict[str, Any] = joblib.load(risk_path)
        self.rf = risk_bundle["rf"]
        self.cal = risk_bundle.get("cal") or risk_bundle.get("calibrator")
        if self.cal is None:
            raise ValueError("Risk model bundle has no calibrated classifier")
        self.features = list(risk_bundle["features"])
        self.stage = joblib.load(stage_path)
        if self.stage.n_features_in_ != len(self.features) + 2:
            raise ValueError(
                "Stage model feature count does not match risk features plus EMA/slope"
            )

        self.meta: dict[str, Any] = {}
        if meta_path.exists():
            self.meta = json.loads(meta_path.read_text(encoding="utf-8"))
