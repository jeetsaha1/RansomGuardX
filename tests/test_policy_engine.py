import pytest
from src.response.policy_engine import PolicyEngine

def test_policy_engine_missing_features():
    engine = PolicyEngine()
    incident = {"risk": 85.0, "state": "Critical", "feature_status": "Missing"}
    res = engine.evaluate_incident(incident)
    assert res["decision"] == "MONITOR"
    assert "Features missing" in res["reason"]

def test_policy_engine_high_risk_requests_approval():
    engine = PolicyEngine()
    incident = {
        "risk": 65.0,
        "state": "High",
        "feature_status": "Direct",
        "evidence_families": ["entropy"],
        "attribution_class": "DIRECT_OS"
    }
    res = engine.evaluate_incident(incident)
    assert res["decision"] == "REQUEST_APPROVAL"
    assert res["action_recommended"] == "SUSPEND_PROCESS"

def test_policy_engine_critical_fail_safe_corroborated():
    engine = PolicyEngine()
    incident = {
        "risk": 90.0,
        "state": "Critical",
        "feature_status": "Direct",
        "evidence_families": ["entropy", "rate_fanout"],
        "attribution_class": "DIRECT_OS"
    }
    res = engine.evaluate_incident(incident)
    assert res["decision"] == "FAIL_SAFE_AUTO_EXECUTE"
    assert res["fail_safe_flag"] is True