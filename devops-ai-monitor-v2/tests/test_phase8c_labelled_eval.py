import json
import unittest
from pathlib import Path

from ai_investigator import IncidentInvestigator
from labelled_eval import (
    LABELLED_DATASET_PATH,
    LABELLED_EVAL_GATES,
    classify_predicted_category,
    evaluate_labelled_cases,
)


class LabelledEvaluationTests(unittest.TestCase):
    def setUp(self):
        self.investigator = IncidentInvestigator(None, "", "qwen2.5:3b")

    def test_dataset_covers_required_scenarios_and_valid_schema(self):
        dataset = json.loads(LABELLED_DATASET_PATH.read_text(encoding="utf-8"))
        cases = dataset["cases"]
        self.assertGreaterEqual(len(cases), 8)
        ids = [c["id"] for c in cases]
        self.assertEqual(len(ids), len(set(ids)))

        scenarios = {c["scenario"] for c in cases}
        required = {
            "oom_exit_137",
            "crash_loop_restart",
            "high_cpu",
            "memory_pressure",
            "log_error_spike",
            "stale_missing_evidence",
            "contradictory_evidence",
            "healthy_no_incident",
        }
        self.assertTrue(required.issubset(scenarios), f"Missing scenarios: {required - scenarios}")
        for case in cases:
            expected = case["expected"]
            self.assertIn("root_cause_category", expected)
            self.assertIn("should_abstain", expected)
            self.assertIn("expected_evidence_ids", expected)
            self.assertIn("forbidden_claims", expected)

    def test_baseline_labelled_eval_passes_all_gates_and_is_deterministic(self):
        report_a = evaluate_labelled_cases(self.investigator)
        report_b = evaluate_labelled_cases(self.investigator)

        self.assertTrue(report_a["gate_passed"], f"Gate failures: {report_a['gate_failures']}")
        self.assertEqual(report_a["gate_failures"], [])
        self.assertEqual(report_a["metrics"], report_b["metrics"])
        self.assertEqual(report_a["cases"], report_b["cases"])
        self.assertEqual(report_a["gates"], LABELLED_EVAL_GATES)
        self.assertGreaterEqual(report_a["metrics"]["abstention_correctness"], 1.0)
        self.assertEqual(report_a["metrics"]["unsupported_claim_rate"], 0.0)
        # Raw input includes intentionally bad model claims that the validator must filter.
        self.assertGreater(report_a["metrics"]["raw_unsupported_claim_rate"], 0.0)

    def test_failing_case_reports_diagnosable_reasons_and_fails_gate(self):
        bad_dataset = {
            "dataset_version": "test-bad",
            "cases": [
                {
                    "id": "bad-missing-citation-and-forbidden",
                    "scenario": "synthetic_fail",
                    "evidence_inventory": [
                        {
                            "id": "INS-001",
                            "source_type": "inspection",
                            "status": "collected",
                            "payload": {"status": "running", "health_status": "healthy"},
                        },
                        {
                            "id": "MET-001",
                            "source_type": "metric",
                            "status": "collected",
                            "payload": {"cpu_percent": 15.0, "memory_percent": 20.0},
                        },
                    ],
                    "model_output": {
                        "summary": "All good.",
                        "root_cause": "Insufficient evidence to determine the root cause.",
                        "confidence": "low",
                        "findings": [
                            {
                                "claim": "Docker inspection reports health status healthy.",
                                "classification": "confirmed_fact",
                                "supporting_evidence_ids": ["INS-001"],
                                "contradictory_evidence_ids": [],
                            }
                        ],
                        "contradictory_evidence": [],
                        "requires_human_approval": True,
                    },
                    "expected": {
                        "root_cause_category": "abstain",
                        "should_abstain": True,
                        "expected_evidence_ids": ["INS-001", "MET-001"],
                        "expected_evidence_types": ["inspection", "metric"],
                        "forbidden_claims": ["healthy"],
                    },
                }
            ],
        }
        report = evaluate_labelled_cases(self.investigator, dataset=bad_dataset)
        self.assertFalse(report["gate_passed"])
        self.assertEqual(report["failed_cases"], 1)
        case = report["cases"][0]
        self.assertEqual(case["evidence_precision"], 1.0)
        self.assertEqual(case["evidence_recall"], 0.5)
        self.assertEqual(case["missing_expected_ids"], ["MET-001"])
        self.assertEqual(case["forbidden_hits"], ["healthy"])
        joined = " | ".join(case["failure_reasons"])
        self.assertIn("Failed to abstain", joined)
        self.assertIn("MET-001", joined)
        self.assertIn("healthy", joined)

    def test_category_classifier_respects_contradictions(self):
        validated = {
            "root_cause": "Insufficient evidence to determine the root cause.",
            "confirmed_facts": [],
            "findings": [
                {
                    "claim": "The container was killed by OOM.",
                    "classification": "hypothesis",
                    "supporting_evidence_ids": ["INS-001"],
                    "contradictory_evidence_ids": ["INS-001"],
                }
            ],
        }
        self.assertEqual(classify_predicted_category(validated), "abstain")


if __name__ == "__main__":
    unittest.main()
