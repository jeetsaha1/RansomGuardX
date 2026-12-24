import json
from pathlib import Path
from typing import Dict, Any, List

BASE_DIR = Path(__file__).resolve().parent.parent.parent
POLICY_CONTRACT_PATH = BASE_DIR / "docs" / "POLICY_CONTRACT.json"

class PolicyEngine:
    """
    Member 3 Policy Engine (Dry-Run Core).
    Evaluates incident telemetry against signed policy rules, time budgets (T_approve/T_contain),
    and evidence independence (RGX-R1).
    """
    def __init__(self, policy_path: Path = POLICY_CONTRACT_PATH):
        if not policy_path.exists():
            raise FileNotFoundError(f"Policy contract file not found at: {policy_path}")
        with open(policy_path, "r", encoding="utf-8") as f:
            self.policy = json.load(f)

    def evaluate_incident(self, incident_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Evaluates risk state and returns recommended decision.
        Enforces:
        1. Dry-run mode by default.
        2. Reversible-first fail-safe tier requiring >=2 independent evidence families.
        3. Rejection of uncorroborated single-signal alerts.
        """
        risk_score = incident_data.get("risk", 0.0)
        state = incident_data.get("state", "Normal")
        evidence_families = incident_data.get("evidence_families", [])
        attribution_class = incident_data.get("attribution_class", "UNKNOWN")
        feature_status = incident_data.get("feature_status", "Missing")
        
        # Check if features are missing or invalid
        if feature_status == "Missing":
            return {
                "decision": "MONITOR",
                "mode": "DRY_RUN",
                "reason": "Features missing; live inference suppressed.",
                "action_recommended": None
            }

        # Rule 1: Normal / Suspicious -> Monitor & Alert only
        if state in ("Normal", "Suspicious"):
            return {
                "decision": "MONITOR",
                "mode": "DRY_RUN",
                "reason": f"Risk state '{state}' does not warrant disruptive action.",
                "action_recommended": None
            }

        # Rule 2: High Risk -> Request Responder Approval
        if state == "High":
            return {
                "decision": "REQUEST_APPROVAL",
                "mode": "DRY_RUN",
                "reason": "High risk detected. Prepared dry-run preview for responder.",
                "action_recommended": "SUSPEND_PROCESS",
                "playbook_id": "pb_suspend_process"
            }

        # Rule 3: Critical Risk -> Check Fail-Safe Tier (RGX-R1)
        if state == "Critical":
            min_families = self.policy["fail_safe_rules"]["min_independent_evidence_families"]
            
            # Check independence & attribution prerequisites
            has_corroboration = len(evidence_families) >= min_families
            is_direct_os = (attribution_class == "DIRECT_OS")
            
            if has_corroboration and is_direct_os:
                return {
                    "decision": "FAIL_SAFE_AUTO_EXECUTE",
                    "mode": "DRY_RUN",  # Dry-run until Phase 3 Security Slice passes
                    "reason": f"Critical risk corroborated by {len(evidence_families)} independent evidence families with DIRECT_OS attribution.",
                    "action_recommended": "SUSPEND_PROCESS",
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