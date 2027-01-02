import json
from pathlib import Path
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional

BASE_DIR = Path(__file__).resolve().parent.parent.parent
POLICY_CONTRACT_PATH = BASE_DIR / "docs" / "POLICY_CONTRACT.json"

class PolicyEngine:
    """
    Member 3 - Policy Engine Core (RGX-R1, RGX-E1, RGX-S3).
    Evaluates multi-family evidence streams, time budgets, fail-safe triggers,
    version anti-rollback, and two-person fleet authorization.
    """
    def __init__(self, policy_path: Path = POLICY_CONTRACT_PATH):
        if not policy_path.exists():
            raise FileNotFoundError(f"Policy contract missing at: {policy_path}")
        with open(policy_path, "r", encoding="utf-8") as f:
            self.policy = json.load(f)
            
        self.version = self.policy.get("version", "1.0.0")
        self.min_policy_version = 1.0
        self.t_contain = self.policy.get("time_budgets", {}).get("T_contain_seconds", 30.0)
        self.t_approve = self.policy.get("time_budgets", {}).get("T_approve_seconds", 300.0)
        self.fail_safe_rules = self.policy.get("fail_safe_rules", {})

    def validate_policy_version(self, incoming_version_str: str) -> bool:
        """Enforces anti-rollback: rejects policies lower than min_policy_version (RGX-S3)."""
        try:
            ver = float(incoming_version_str.split(".")[0])
            return ver >= self.min_policy_version
        except (ValueError, AttributeError):
            return False

    def evaluate_fleet_action(self, action_type: str, approvers: List[str]) -> Dict[str, Any]:
        """
        Phase 4 Two-Person Approval Guard (RGX-S3).
        Fleet-wide actions require at least 2 distinct approvers.
        """
        fleet_actions = {"MASS_ISOLATION", "GLOBAL_POLICY_PUSH", "BULK_ALLOWLIST_CHANGE"}
        
        if action_type in fleet_actions:
            unique_approvers = set(approvers)
            if len(unique_approvers) < 2:
                return {
                    "decision": "DENIED",
                    "reason": f"Fleet-wide action '{action_type}' requires 2-person approval. Received: {len(unique_approvers)}.",
                    "approved": False
                }
            return {
                "decision": "APPROVED",
                "reason": f"Fleet-wide action '{action_type}' authorized by approvers: {list(unique_approvers)}.",
                "approved": True
            }
            
        return {"decision": "APPROVED", "reason": "Standard action.", "approved": True}

    def evaluate_incident(self, incident_data: Dict[str, Any]) -> Dict[str, Any]:
        risk_score = incident_data.get("risk", 0.0)
        state = incident_data.get("state", "Normal")
        attribution_class = incident_data.get("attribution_class", "UNKNOWN")
        policy_ver = incident_data.get("policy_version", self.version)

        # 0. Anti-rollback policy check (RGX-S3)
        if not self.validate_policy_version(policy_ver):
            return {
                "decision": "REJECTED",
                "mode": "DRY_RUN",
                "reason": f"Outdated policy version '{policy_ver}' rejected by anti-rollback rule.",
                "action_recommended": None
            }
        
        # 1. Feature Availability Check (RGX-F1)
        features_available = incident_data.get("features_available", True)
        raw_feature_status = incident_data.get("feature_status")
        
        is_missing = False
        if not features_available:
            is_missing = True
        elif isinstance(raw_feature_status, str):
            is_missing = (raw_feature_status == "Missing")
        elif isinstance(raw_feature_status, dict) and len(raw_feature_status) > 0:
            is_missing = all(v == "Missing" for v in raw_feature_status.values())
            
        if is_missing:
            return {
                "decision": "MONITOR",
                "mode": "DRY_RUN",
                "reason": "Live features missing; inference and containment suppressed.",
                "action_recommended": None,
                "time_budgets": {"T_contain_seconds": self.t_contain, "T_approve_seconds": self.t_approve}
            }

        # 2. Extract Independent Family Count (RGX-E1)
        raw_evidence = incident_data.get("evidence_families", {})
        if isinstance(raw_evidence, dict):
            independent_count = raw_evidence.get("independent_family_count", 0)
            sources = raw_evidence.get("sources", [])
        elif isinstance(raw_evidence, list):
            independent_count = len(raw_evidence)
            sources = raw_evidence
        else:
            independent_count = 0
            sources = []

        # 3. Normal / Suspicious States -> Monitor
        if state in ("Normal", "Suspicious"):
            return {
                "decision": "MONITOR",
                "mode": "DRY_RUN",
                "reason": f"Risk state '{state}' does not warrant disruptive action.",
                "action_recommended": None,
                "time_budgets": {"T_contain_seconds": self.t_contain, "T_approve_seconds": self.t_approve}
            }

        # 4. High Risk State -> Request Approval
        if state == "High":
            return {
                "decision": "REQUEST_APPROVAL",
                "mode": "DRY_RUN",
                "reason": "High risk detected. Prepared dry-run preview for responder.",
                "action_recommended": "SUSPEND_VERIFIED_PROCESS_TREE",
                "playbook_id": "pb_suspend_process",
                "time_budgets": {"T_contain_seconds": self.t_contain, "T_approve_seconds": self.t_approve}
            }

        # 5. Critical Risk State -> Check Fail-Safe Tier (RGX-R1)
        if state == "Critical":
            min_families = self.fail_safe_rules.get("min_independent_evidence_families", 2)
            required_attr = self.fail_safe_rules.get("required_attribution_class", "DIRECT_OS")
            
            has_corroboration = (independent_count >= min_families)
            is_valid_attribution = (attribution_class == required_attr)

            if has_corroboration and is_valid_attribution:
                return {
                    "decision": "FAIL_SAFE_AUTO_EXECUTE",
                    "mode": "DRY_RUN",
                    "reason": f"Critical risk corroborated by {independent_count} independent evidence families with {attribution_class} attribution.",
                    "action_recommended": "SUSPEND_VERIFIED_PROCESS_TREE",
                    "playbook_id": "pb_suspend_process",
                    "fail_safe_flag": True,
                    "time_budgets": {"T_contain_seconds": self.t_contain, "T_approve_seconds": self.t_approve}
                }
            else:
                return {
                    "decision": "REQUEST_APPROVAL",
                    "mode": "DRY_RUN",
                    "reason": f"Critical state reached but missing required criteria: corroboration={has_corroboration}, attribution={attribution_class}.",
                    "action_recommended": None,
                    "fail_safe_flag": False,
                    "time_budgets": {"T_contain_seconds": self.t_contain, "T_approve_seconds": self.t_approve}
                }

        return {
            "decision": "MONITOR",
            "mode": "DRY_RUN",
            "reason": "Default fallback.",
            "action_recommended": None,
            "time_budgets": {"T_contain_seconds": self.t_contain, "T_approve_seconds": self.t_approve}
        }
