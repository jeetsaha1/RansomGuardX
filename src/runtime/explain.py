"""Local explainability using SHAP TreeExplainer with documented z-score fallback (P-17)."""
from __future__ import annotations

import importlib.util
from collections.abc import Mapping
from typing import Any

import numpy as np
import pandas as pd


class LocalExplainer:
    """Compute per-window top contributing features using SHAP TreeExplainer or z-score fallback."""

    def __init__(
        self,
        rf_model: Any,
        features: list[str],
        meta: Mapping[str, Any] | None = None,
        use_shap: bool = True,
    ) -> None:
        self.rf_model = rf_model
        self.features = list(features)
        self.meta = dict(meta or {})
        self.method = "importance_zscore_fallback"
        self.method_version = "1.0"
        self._use_shap = bool(use_shap and rf_model is not None and importlib.util.find_spec("shap") is not None)
        self._explainer: Any = None
        if self._use_shap:
            self.method = "shap.TreeExplainer"

    def _ensure_explainer(self) -> Any:
        if not self._use_shap:
            return None
        if self._explainer is not None:
            return self._explainer
        try:
            import shap

            if hasattr(self.rf_model, "n_jobs"):
                self.rf_model.n_jobs = 1
            self._explainer = shap.TreeExplainer(self.rf_model)
            self.method = "shap.TreeExplainer"
            self.method_version = str(getattr(shap, "__version__", "unknown"))
        except Exception:
            self._explainer = None
            self._use_shap = False
            self.method = "importance_zscore_fallback"
            self.method_version = "1.0"
        return self._explainer

    def explain(self, features_row: Mapping[str, float], top_k: int = 5) -> dict[str, Any]:
        """Return top-k feature contributions, direction, feature value, and method metadata."""
        explainer = self._ensure_explainer()
        if explainer is not None:
            try:
                vector = pd.DataFrame(
                    [[float(features_row.get(name, 0.0)) for name in self.features]],
                    columns=self.features,
                )
                sv = explainer.shap_values(vector)
                if isinstance(sv, list):
                    values = np.asarray(sv[1 if len(sv) > 1 else 0], dtype=float)[0]
                else:
                    arr = np.asarray(sv, dtype=float)
                    if arr.ndim == 3:
                        values = arr[0, :, 1 if arr.shape[2] > 1 else 0]
                    elif arr.ndim == 2:
                        values = arr[0]
                    else:
                        values = arr
                contributions = []
                for name, val in zip(self.features, values):
                    fval = float(features_row.get(name, 0.0))
                    sval = float(val)
                    contributions.append({
                        "feature": name,
                        "value": sval,
                        "feature_value": fval,
                        "direction": "up" if sval >= 0.0 else "down",
                    })
                top = sorted(contributions, key=lambda item: abs(item["value"]), reverse=True)[:top_k]
                return {
                    "method": self.method,
                    "method_version": self.method_version,
                    "contributions": top,
                }
            except Exception:
                pass

        return self._fallback_explain(features_row, top_k=top_k)

    def _fallback_explain(self, features_row: Mapping[str, float], top_k: int = 5) -> dict[str, Any]:
        means = self.meta.get("mean", {})
        stds = self.meta.get("std", {})
        importances = self.meta.get("importances", {})
        contributions = []
        for name in self.features:
            fval = float(features_row.get(name, 0.0))
            std = max(float(stds.get(name, 1.0)), 1e-9)
            z = min(max((fval - float(means.get(name, 0.0))) / std, 0.0), 5.0)
            val = float(importances.get(name, 0.0) * z)
            contributions.append({
                "feature": name,
                "value": val,
                "feature_value": fval,
                "direction": "up" if val > 0.0 else "neutral",
            })
        top = sorted(contributions, key=lambda item: abs(item["value"]), reverse=True)[:top_k]
        return {
            "method": "importance_zscore_fallback",
            "method_version": "1.0",
            "contributions": top,
        }
