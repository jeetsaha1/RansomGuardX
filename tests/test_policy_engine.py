import unittest
from src.response.policy_engine import PolicyEngine

class TestPolicyEngine(unittest.TestCase):
    def test_policy_missing_features_dict_contract(self):
        engine = PolicyEngine()
        incident = {
            "risk": 85.0,
            "state": "Critical",
            "features_available": False,
            "feature_status": {"n_w_sum": "Missing", "bytes_w_sum": "Missing"}
        }
        res = engine.evaluate_incident(incident)
        self.assertEqual(res["decision"], "MONITOR")

    def test_policy_evidence_families_dict_contract(self):
        engine = PolicyEngine()
        incident = {
            "risk": 90.0,
            "state": "Critical",
            "features_available": True,
            "feature_status": {"n_w_sum": "Direct"},
            "evidence_families": {
                "sources": ["entropy"],
                "independent_family_count": 1
            },
            "attribution_class": "DIRECT_OS"
        }
        res = engine.evaluate_incident(incident)
        self.assertEqual(res["decision"], "REQUEST_APPROVAL")
        self.assertFalse(res["fail_safe_flag"])

    def test_policy_critical_fail_safe_corroborated(self):
        engine = PolicyEngine()
        incident = {
            "risk": 90.0,
            "state": "Critical",
            "features_available": True,
            "feature_status": {"n_w_sum": "Direct"},
            "evidence_families": {
                "sources": ["entropy", "backup_tamper"],
                "independent_family_count": 2
            },
            "attribution_class": "DIRECT_OS"
        }
        res = engine.evaluate_incident(incident)
        self.assertEqual(res["decision"], "FAIL_SAFE_AUTO_EXECUTE")
        self.assertEqual(res["action_recommended"], "SUSPEND_VERIFIED_PROCESS_TREE")
        self.assertTrue(res["fail_safe_flag"])