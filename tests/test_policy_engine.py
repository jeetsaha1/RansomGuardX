import pytest
from src.response.policy_engine import PolicyEngine

def test_policy_missing_features_dict_contract():
    engine = PolicyEngine()
    incident = {
        "risk": 85.0,
        "state": "Critical",
        "features_available": False,
        "feature_status": {"n_w_sum": "Missing", "bytes_w_sum": "Missing"}
    }
    res = engine.evaluate_incident(incident)
    assert res["decision"] == "MONITOR"
    assert "features missing" in res["reason"].lower()

def test_policy_evidence_families_dict_contract():
    engine = PolicyEngine()
    incident = {
        "risk": 90.0,
        "state": "Critical",
        "features_available": True,
        "feature_status": {"n_w_sum": "Direct"},
        "evidence_families": {
            "sources": ["entropy"],
            "independent_family_count": 1  # Only 1 family -> should NOT auto-execute
        },
        "attribution_class": "DIRECT_OS"
    }
    res = engine.evaluate_incident(incident)
    assert res["decision"] == "REQUEST_APPROVAL"
    assert res["fail_safe_flag"] is False

def test_policy_critical_fail_safe_corroborated():
    engine = PolicyEngine()
    incident = {
        "risk": 90.0,
        "state": "Critical",
        "features_available": True,
        "feature_status": {"n_w_sum": "Direct"},
        "evidence_families": {
            "sources": ["entropy", "backup_tamper"],
            "independent_family_count": 2  # 2 families -> triggers fail-safe
        },
        "attribution_class": "DIRECT_OS"
    }
    res = engine.evaluate_incident(incident)
    assert res["decision"] == "FAIL_SAFE_AUTO_EXECUTE"
    assert res["action_recommended"] == "SUSPEND_VERIFIED_PROCESS_TREE"
    assert res["fail_safe_flag"] is True