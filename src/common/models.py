from __future__ import annotations

from pathlib import Path
from typing import Any

import joblib

from .config import PROJECT_ROOT


class ModelBundle:
    def __init__(self, models_dir: Path | None = None) -> None:
        root = models_dir or PROJECT_ROOT / "models"
        risk_path = root / "risk_rf.joblib"
        stage_path = root / "stage_rf.joblib"
        if not risk_path.exists():
            raise FileNotFoundError(f"Risk model not found: {risk_path}")
        if not stage_path.exists():
            raise FileNotFoundError(f"Stage model not found: {stage_path}")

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
        meta_path = root / "meta.json"
        if meta_path.exists():
            import json

            self.meta = json.loads(meta_path.read_text(encoding="utf-8"))
