from __future__ import annotations

from collections.abc import Mapping
from typing import Any

import numpy as np
import pandas as pd

from src.common.models import ModelBundle


STAGE_NAMES = {0: "Normal", 1: "Pre-encryption", 2: "Encryption"}


class RiskEngine:
    def __init__(self, cfg: Mapping[str, Any], models: ModelBundle) -> None:
        self.cfg = cfg
        self.models = models
        risk_cfg = cfg["risk"]
        self.alpha = float(risk_cfg["ema_alpha"])
        self.thresholds = {
            "Normal": float(risk_cfg["states"]["normal"]),
            "Suspicious": float(risk_cfg["states"]["suspicious"]),
            "High": float(risk_cfg["states"]["high"]),
            "Critical": float(risk_cfg["states"]["critical"]),
        }
        self.escalate_after = int(risk_cfg["escalate_after_bins"])
        self.deescalate_after = int(risk_cfg["deescalate_after_bins"])
        self.slope_window = int(cfg["trajectory"]["slope_window"])
        self.increasing_slope = float(cfg["trajectory"]["increasing_slope"])
        self.rapid_slope = float(cfg["trajectory"]["rapid_slope"])
        self.reset()

    def reset(self) -> None:
        self.ema = 0.0
        self.history: list[float] = []
        self.state = "Normal"
        self._up = 0
        self._down = 0
        self._critical_bins = 0

    def update(
        self,
        features: Mapping[str, float],
        ts: float,
        entity: str,
        raw_risk: float | None = None,
    ) -> dict[str, Any]:
        vector = pd.DataFrame(
            [[float(features[name]) for name in self.models.features]],
            columns=self.models.features,
        )
        raw = (
            float(raw_risk)
            if raw_risk is not None
            else float(self.models.cal.predict_proba(vector)[0, 1] * 100.0)
        )
        self.ema = self.alpha * raw + (1.0 - self.alpha) * self.ema
        self.history.append(self.ema)
        slope = self._slope()
        trajectory = (
            "Rapid" if slope >= self.rapid_slope
            else "Increasing" if slope >= self.increasing_slope
            else "Stable"
        )
        target = self._band(self.ema)
        self._debounce(target)

        stage_vector = vector.assign(risk_ema=self.ema, risk_slope=slope)
        stage_values = self.models.stage.predict_proba(stage_vector)[0]
        stage_probs = {
            STAGE_NAMES[int(label)]: float(prob)
            for label, prob in zip(self.models.stage.classes_, stage_values)
        }
        stage_label = STAGE_NAMES[int(self.models.stage.classes_[int(np.argmax(stage_values))])]
        critical = (
            self.ema >= self.thresholds["Critical"]
            and self._critical_bins >= int(self.cfg["critical_rule"]["consecutive_bins"])
            and stage_probs.get("Pre-encryption", 0.0)
            + stage_probs.get("Encryption", 0.0)
            >= float(self.cfg["critical_rule"]["stage_prob_min"])
        )
        explanation = self._explain(features)
        return {
            "ts": ts, "entity": entity, "raw": raw, "risk": self.ema,
            "state": self.state, "trajectory": trajectory, "slope": slope,
            "stage": stage_label, "stage_probs": stage_probs,
            "explanation": explanation, "recommend_isolation": critical,
        }

    def _slope(self) -> float:
        values = self.history[-self.slope_window:]
        if len(values) < 2:
            return 0.0
        x = np.arange(len(values), dtype=float)
        return float(np.polyfit(x, np.asarray(values), 1)[0])

    def _band(self, risk: float) -> str:
        if risk >= self.thresholds["Critical"]:
            return "Critical"
        if risk >= self.thresholds["High"]:
            return "High"
        if risk >= self.thresholds["Suspicious"]:
            return "Suspicious"
        return "Normal"

    def _debounce(self, target: str) -> None:
        order = ["Normal", "Suspicious", "High", "Critical"]
        current_index = order.index(self.state)
        target_index = order.index(target)
        if target_index > current_index:
            self._up += 1
            self._down = 0
            if self._up >= self.escalate_after:
                self.state = target
                self._up = 0
        elif target_index < current_index:
            self._down += 1
            self._up = 0
            if self._down >= self.deescalate_after:
                self.state = target
                self._down = 0
        else:
            self._up = self._down = 0
        self._critical_bins = self._critical_bins + 1 if target == "Critical" else 0

    def _explain(self, features: Mapping[str, float]) -> list[dict[str, float | str]]:
        means = self.models.meta.get("mean", {})
        stds = self.models.meta.get("std", {})
        importances = self.models.meta.get("importances", {})
        contributions = []
        for name in self.models.features:
            std = max(float(stds.get(name, 1.0)), 1e-9)
            z = min(max((float(features[name]) - float(means.get(name, 0.0))) / std, 0.0), 5.0)
            contributions.append({"feature": name, "value": float(importances.get(name, 0.0) * z)})
        return sorted(contributions, key=lambda item: abs(float(item["value"])), reverse=True)[:5]
