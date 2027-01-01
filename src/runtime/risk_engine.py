from __future__ import annotations

from collections.abc import Mapping
from typing import Any

import numpy as np
import pandas as pd

from src.common.models import ModelBundle
from src.features.feature_builder import ENTROPY_FEATURES, FEATURE_SCHEMA_VERSION
from src.runtime.explain import LocalExplainer


STAGE_NAMES = {0: "Normal", 1: "Pre-encryption", 2: "Encryption"}


def build_evidence_families(
    features: list[str],
    missing_ml: bool,
    stage_human_verified: bool = False,
    live_signals: Mapping[str, bool] | None = None,
) -> dict[str, Any]:
    """Declare source-to-feature-family dependencies so entropy models are never double-counted (RGX-E1)."""
    uses_entropy = any(name in ENTROPY_FEATURES for name in features)
    deps = ["entropy", "rate_fanout_storage"] if uses_entropy else ["rate_fanout_storage"]
    ml_group = "ml_storage_entropy_group" if uses_entropy else "ml_storage_rate_group"

    if missing_ml:
        active_live = [k for k, fired in (live_signals or {}).items() if fired]
        return {
            "sources": {
                "risk_rf": {"available": False, "depends_on": deps, "independent_group": ml_group, "corroboration_eligible": False},
                "stage_rf": {"available": False, "depends_on": deps + ["risk_rf"], "independent_group": ml_group, "corroboration_eligible": False},
            },
            "active_independent_families": active_live,
            "independent_family_count": len(active_live),
            "stage_corroboration_allowed": False,
        }

    return {
        "sources": {
            "risk_rf": {"available": True, "depends_on": deps, "independent_group": ml_group, "corroboration_eligible": True},
            "stage_rf": {
                "available": True,
                "depends_on": deps + ["risk_rf"],
                "independent_group": ml_group,
                "corroboration_eligible": bool(stage_human_verified),
            },
        },
        # risk_rf and stage_rf share the same entropy/storage base and count as ONE family.
        "active_independent_families": [ml_group],
        "independent_family_count": 1,
        "stage_corroboration_allowed": bool(stage_human_verified),
    }


class RiskEngine:
    def __init__(self, cfg: Mapping[str, Any], models: ModelBundle, use_shap: bool = True) -> None:
        self.cfg = cfg
        self.models = models
        self.explainer = LocalExplainer(models.rf, models.features, models.meta, use_shap=use_shap)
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
        features_available: bool = True,
        feature_status: Mapping[str, str] | None = None,
        live_signals: Mapping[str, bool] | None = None,
    ) -> dict[str, Any]:
        if feature_status is not None:
            status_map = {
                name: str(feature_status.get(name, "Missing"))
                for name in self.models.features
            }
        else:
            default_status = "Direct" if features_available else "Missing"
            status_map = {name: default_status for name in self.models.features}
        missing_ml = (not features_available) or any(
            status == "Missing" for status in status_map.values()
        )
        if missing_ml and raw_risk is None:
            raise ValueError("raw_risk is required when ML features are unavailable")

        vector = pd.DataFrame(
            [[float(features.get(name, 0.0)) for name in self.models.features]],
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

        if missing_ml:
            # P-01: never infer stage or recommend isolation from zero/missing feature vectors.
            stage_probs: dict[str, float] = {}
            stage_label = "Unavailable"
            critical = False
            explanation: list[dict[str, float | str]] = []
            explanation_meta = {
                "method": "none",
                "method_version": "0",
                "feature_schema_version": str(self.models.meta.get("feature_schema_version", FEATURE_SCHEMA_VERSION)),
            }
        else:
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
            exp_result = self.explainer.explain(features)
            explanation = exp_result["contributions"]
            explanation_meta = {
                "method": exp_result["method"],
                "method_version": exp_result["method_version"],
                "feature_schema_version": str(self.models.meta.get("feature_schema_version", FEATURE_SCHEMA_VERSION)),
            }
        schema_ver = str(self.models.meta.get("feature_schema_version", FEATURE_SCHEMA_VERSION))
        model_ver = str(
            self.models.meta.get("model_version")
            or self.models.meta.get("training_timestamp")
            or "replay-rf-1.0"
        )
        cal_ver = str(
            self.cfg.get("live_risk", {}).get("calibration_version")
            if missing_ml
            else self.models.meta.get("calibration_method", "Isotonic")
        )

        evidence_families = build_evidence_families(
            self.models.features,
            missing_ml=missing_ml,
            stage_human_verified=bool(self.models.meta.get("stage_labels_human_verified", False)),
            live_signals=live_signals,
        )
        # Bounded decision confidence [0, 1]; penalized by half when ML features are unavailable.
        raw_certainty = abs((raw / 50.0) - 1.0)
        confidence = round(
            float(max(0.0, min(1.0, raw_certainty * (0.5 if missing_ml else 1.0)))),
            4,
        )
        return {
            "ts": ts, "entity": entity, "raw": raw, "risk": self.ema,
            "confidence": confidence,
            "state": self.state, "trajectory": trajectory, "slope": slope,
            "stage": stage_label, "stage_probs": stage_probs,
            "explanation": explanation, "explanation_meta": explanation_meta,
            "evidence_families": evidence_families,
            "recommend_isolation": critical,
            "feature_status": status_map,
            "feature_schema_version": schema_ver,
            "model_version": model_ver,
            "calibration_version": cal_ver,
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
        return self.explainer.explain(features)["contributions"]


def build_policy_input(
    prediction: Mapping[str, Any],
    attribution_class: str = "UNKNOWN",
    features_available: bool | None = None,
) -> dict[str, Any]:
    """Build the policy-engine input payload from a RiskEngine prediction (Member 1 -> Member 3)."""
    f_status = dict(prediction.get("feature_status", {}))
    inferred_avail = (
        not all(v == "Missing" for v in f_status.values())
        if f_status
        else bool(prediction.get("stage") != "Unavailable")
    )
    avail = inferred_avail if features_available is None else bool(features_available)
    return {
        "ts": prediction.get("ts"),
        "entity": prediction.get("entity"),
        "risk": float(prediction.get("risk", 0.0)),
        "confidence": float(prediction.get("confidence", 0.0)),
        "state": str(prediction.get("state", "Normal")),
        "stage": str(prediction.get("stage", "Unavailable")),
        "evidence_families": dict(prediction.get("evidence_families", {})),
        "features_available": avail,
        "feature_status": f_status,
        "attribution_class": str(attribution_class),
        "feature_schema_version": str(prediction.get("feature_schema_version", FEATURE_SCHEMA_VERSION)),
        "model_version": str(prediction.get("model_version", "unknown")),
        "calibration_version": str(prediction.get("calibration_version", "unknown")),
    }

