import unittest

from ai_investigator import IncidentInvestigator
from confidence_engine import calculate_confidence
from evidence_engine import build_evidence_facts
from recommendation_engine import build_recommendations
from response_composer import compose_verified_response


class InvestigationQualityTests(unittest.TestCase):
    def test_uncollected_evidence_never_becomes_a_fact(self):
        inventory = [{
            "id": "INS-001", "source_type": "inspection", "status": "unavailable",
            "payload": {"health_status": "unhealthy", "oom_killed": True},
        }]
        self.assertEqual(build_evidence_facts(inventory), [])

    def test_typed_facts_preserve_source_and_field(self):
        inventory = [{
            "id": "INS-001", "source_type": "inspection", "status": "collected",
            "payload": {"health_status": "unhealthy", "oom_killed": True, "exit_code": 137},
        }]
        facts = build_evidence_facts(inventory)
        observed = {(item["field"], item["value"], item["evidence_id"]) for item in facts}
        self.assertIn(("health_status", "unhealthy", "INS-001"), observed)
        self.assertIn(("oom_killed", True, "INS-001"), observed)
        self.assertIn(("exit_code", 137, "INS-001"), observed)

    def test_fact_confidence_can_be_high_while_root_cause_stays_low(self):
        inventory = [{
            "id": "INS-001", "source_type": "inspection", "status": "collected",
            "payload": {"oom_killed": True},
        }]
        findings = [{
            "claim": "Docker inspection reports OOMKilled=true.",
            "classification": "confirmed_fact",
            "supporting_evidence_ids": ["INS-001"],
            "contradictory_evidence_ids": [],
        }]
        result = calculate_confidence(findings, inventory)
        self.assertEqual(result["fact_confidence"], "high")
        self.assertEqual(result["root_cause_confidence"], "low")

    def test_conflicting_oom_observations_do_not_generate_capacity_fix(self):
        inventory = [
            {"id": "INS-001", "source_type": "inspection", "status": "collected",
             "payload": {"oom_killed": False, "exit_code": 137}},
            {"id": "EVT-001", "source_type": "docker_event", "status": "collected",
             "payload": {"action": "oom"}},
        ]
        facts = build_evidence_facts(inventory)
        checks = build_recommendations(inventory, facts)
        self.assertFalse(any("increase" in item["description"].lower() or "adjust" in item["description"].lower() for item in checks))
        self.assertTrue(any(item.get("followup_action_id") == "docker.container-events" for item in checks))

    def test_unhealthy_container_gets_health_diagnostic_not_reassurance(self):
        inventory = [{
            "id": "INS-001", "source_type": "inspection", "status": "collected",
            "payload": {"status": "running", "health_status": "unhealthy"},
        }]
        checks = build_recommendations(inventory, build_evidence_facts(inventory))
        self.assertTrue(any("health-check output" in item["description"] for item in checks))
        self.assertFalse(any("no immediate action" in item["description"].lower() for item in checks))

    def test_wrong_health_claim_is_not_in_composed_verified_summary(self):
        investigator = IncidentInvestigator.__new__(IncidentInvestigator)
        inventory = [{
            "id": "INS-001", "source_type": "inspection", "status": "collected",
            "payload": {"health_status": "healthy"},
        }]
        validated = investigator._validate_result({
            "findings": [{
                "claim": "The container health status is unhealthy.",
                "classification": "confirmed_fact",
                "supporting_evidence_ids": ["INS-001"],
                "contradictory_evidence_ids": [],
            }],
        }, inventory)
        facts = build_evidence_facts(inventory)
        confidence = calculate_confidence(validated["findings"], inventory)
        result = compose_verified_response(validated, facts, confidence)
        wrong_claim = next(item for item in result["findings"] if "unhealthy" in item["claim"].lower())
        self.assertNotEqual(wrong_claim["classification"], "confirmed_fact")
        self.assertNotIn("unhealthy", result["summary"].lower())
        self.assertIn("healthy", result["summary"].lower())
        self.assertEqual(result["root_cause"], "Insufficient evidence to determine the root cause.")

    def test_response_composer_does_not_promote_single_source_cause(self):
        inventory = [{
            "id": "INS-001", "source_type": "inspection", "status": "collected",
            "payload": {"oom_killed": True},
        }]
        result = {
            "findings": [{
                "claim": "Memory limit was too low.",
                "classification": "probable_explanation",
                "supporting_evidence_ids": ["INS-001"],
                "contradictory_evidence_ids": [],
            }],
        }
        composed = compose_verified_response(
            result, build_evidence_facts(inventory),
            calculate_confidence(result["findings"], inventory),
        )
        self.assertEqual(composed["root_cause"], "Insufficient evidence to determine the root cause.")

if __name__ == "__main__":
    unittest.main()
