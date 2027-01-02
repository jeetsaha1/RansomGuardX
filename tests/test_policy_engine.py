import unittest
from src.response.policy_engine import PolicyEngine

class TestPolicyEnginePhase2(unittest.TestCase):
    def setUp(self):
        self.engine = PolicyEngine()

    def test_missing_features_suppression(self):
        incident = {
            "risk": 85.0,
            "state": "Critical",
            "features_available": False,
            "feature_status": {"n_w_sum": "Missing"}
        }
        res = self.engine.evaluate_incident(incident)
        self.assertEqual(res["decision"], "MONITOR")
        self.assertIn("missing", res["reason"].lower())

    def test_single_family_critical_requires_approval(self):
        incident = {
            "risk": 95.0,
            "state": "Critical",
            "features_available": True,
            "feature_status": {"n_w_sum": "Direct"},
            "evidence_families": {"sources": ["entropy"], "independent_family_count": 1},
            "attribution_class": "DIRECT_OS"
        }
        res = self.engine.evaluate_incident(incident)
        self.assertEqual(res["decision"], "REQUEST_APPROVAL")
        self.assertFalse(res["fail_safe_flag"])

    def test_temporal_attribution_denies_failsafe(self):
        incident = {
            "risk": 95.0,
            "state": "Critical",
            "features_available": True,
            "feature_status": {"n_w_sum": "Direct"},
            "evidence_families": {"sources": ["entropy", "backup_tamper"], "independent_family_count": 2},
            "attribution_class": "TEMPORAL"
        }
        res = self.engine.evaluate_incident(incident)
        self.assertEqual(res["decision"], "REQUEST_APPROVAL")
        self.assertFalse(res["fail_safe_flag"])

    def test_multi_family_direct_os_triggers_failsafe(self):
        incident = {
            "risk": 95.0,
            "state": "Critical",
            "features_available": True,
            "feature_status": {"n_w_sum": "Direct"},
            "evidence_families": {"sources": ["entropy", "backup_tamper"], "independent_family_count": 2},
            "attribution_class": "DIRECT_OS"
        }
        res = self.engine.evaluate_incident(incident)
        self.assertEqual(res["decision"], "FAIL_SAFE_AUTO_EXECUTE")
        self.assertEqual(res["action_recommended"], "SUSPEND_VERIFIED_PROCESS_TREE")
        self.assertTrue(res["fail_safe_flag"])

    def test_two_person_approval_fleet_action(self):
        engine = PolicyEngine()
        
        # Single approver should be denied
        res_single = engine.evaluate_fleet_action("MASS_ISOLATION", approvers=["admin1"])
        self.assertEqual(res_single["decision"], "DENIED")
        self.assertFalse(res_single["approved"])
        
        # Two distinct approvers should be approved
        res_dual = engine.evaluate_fleet_action("MASS_ISOLATION", approvers=["admin1", "security_lead"])
        self.assertEqual(res_dual["decision"], "APPROVED")
        self.assertTrue(res_dual["approved"])

    def test_policy_anti_rollback(self):
        engine = PolicyEngine()
        self.assertTrue(engine.validate_policy_version("1.0.0"))
        self.assertFalse(engine.validate_policy_version("0.9.0"))
