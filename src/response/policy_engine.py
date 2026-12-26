import json
from pathlib import Path
from typing import Dict, Any, Union

BASE_DIR = Path(__file__).resolve().parent.parent.parent
POLICY_CONTRACT_PATH = BASE_DIR / "docs" / "POLICY_CONTRACT.json"

class PolicyEngine:
    """
    Member 3 Policy Engine.
    Consumes RiskEngine.update() output dictionaries and enforces RGX-E1 / RGX-R1 corroboration rules.
    """
    def __init__(self, policy_path: Path = POLICY_CONTRACT_PATH):
        if not policy_path.exists():
            raise FileNotFoundError(f"Policy contract missing at: {policy_path}")
        with open(policy_path, "r", encoding="utf-8") as f:
            self.policy = json.load(f)

    def evaluate_incident(self, incident_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Evaluates risk state and evidence streams against signed policy rules.
        Handles both dict-based RiskEngine outputs and legacy/list structures cleanly.
        """
        risk_score = incident_data.get("risk", 0.0)
        state = incident_data.get("state", "Normal")
        attribution_class = incident_data.get("attribution_class", "UNKNOWN")
        
        # 1. Evaluate Feature Availability (Fixes Blocker 2)
        features_available = incident_data.get("features_available", True)
        raw_feature_status = incident_data.get("feature_status", {})
        
        is_missing = False
        if isinstance(raw_feature_status, str):
            is_missing = (raw_feature_status == "Missing")
        elif isinstance(raw_feature_status, dict):
            # If all features are Missing or features_available flag is False
            is_missing = not features_available or all(v == "Missing" for v in raw_feature_status.values())
            
        if is_missing:
            return {
                "decision": "MONITOR",
                "mode": "DRY_RUN",
                "reason": "Live features missing; live inference suppressed.",
                "action_recommended": None
            }

        # 2. Normal / Suspicious -> Monitor Only
        if state in ("Normal", "Suspicious"):
            return {
                "decision": "MONITOR",
                "mode": "DRY_RUN",
                "reason": f"Risk state '{state}' does not warrant disruptive action.",
                "action_recommended": None
            }

        # 3. Extract Independent Family Count (Fixes RGX-E1 / RGX-R1 corroboration bypass)
        raw_evidence = incident_data.get("evidence_families", {})
        if isinstance(raw_evidence, dict):
            independent_count = raw_evidence.get("independent_family_count", 0)
        elif isinstance(raw_evidence, list):
            independent_count = len(raw_evidence)
        else:
            independent_count = 0

        # 4. High Risk -> Request Responder Approval
        if state == "High":
            return {
                "decision": "REQUEST_APPROVAL",
                "mode": "DRY_RUN",
                "reason": "High risk detected. Prepared dry-run preview for responder.",
                "action_recommended": "SUSPEND_VERIFIED_PROCESS_TREE",
                "playbook_id": "pb_suspend_process"
            }

        # 5. Critical Risk -> Check Fail-Safe Tier (RGX-R1)
        if state == "Critical":
            min_families = self.policy["fail_safe_rules"]["min_independent_evidence_families"]
            has_corroboration = (independent_count >= min_families)
            is_direct_os = (attribution_class == "DIRECT_OS")
            
            if has_corroboration and is_direct_os:
                return {
                    "decision": "FAIL_SAFE_AUTO_EXECUTE",
                    "mode": "DRY_RUN",
                    "reason": f"Critical risk corroborated by {independent_count} independent evidence families with DIRECT_OS attribution.",
                    "action_recommended": "SUSPEND_VERIFIED_PROCESS_TREE",
                    "playbook_id": "pb_suspend_process",
                    "fail_safe_flag": True
                }
            else:
                return {
                    "decision": "REQUEST_APPROVAL",
                    "mode": "DRY_RUN",
                    "reason": "Critical state reached but missing required multi-family corroboration or DIRECT_OS attribution.",
                    "action_recommended": None,
                    "fail_safe_flag": False
                }

        return {"decision": "MONITOR", "mode": "DRY_RUN", "reason": "Default fallback.", "action_recommended": None}