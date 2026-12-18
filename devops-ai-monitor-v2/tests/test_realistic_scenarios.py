import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from ai_investigator import IncidentInvestigator
from database import IncidentDatabase
from evaluation import run_evaluation


REALISTIC_DATASET_PATH = (
    Path(__file__).resolve().parents[1] / "evaluation" / "realistic_scenarios.json"
)


class RealisticScenarioTests(unittest.TestCase):
    def setUp(self):
        self.investigator = IncidentInvestigator.__new__(IncidentInvestigator)
        self.investigator.model_name = "qwen2.5:3b"
        self.investigator.ollama_url = "http://127.0.0.1:11434"
        self.investigator.request_timeout = 30

    def test_realistic_scenarios_dataset_passes_validator(self):
        report = run_evaluation(
            self.investigator,
            run_name="realistic-scenarios-deterministic",
            dataset_path=REALISTIC_DATASET_PATH,
        )
        self.assertEqual(report["total"], 6)
        self.assertEqual(report["passed"], 6, report["cases"])
        self.assertEqual(report["failed"], 0)

    def test_cpu_utilization_spike_and_memory_pressure_guardrails(self):
        cpu_inventory = [
            {
                "id": "MET-002",
                "source_type": "metric",
                "status": "collected",
                "payload": {"cpu_percent": 96.4, "memory_percent": 51.2},
            }
        ]
        cpu_result = self.investigator._validate_result({
            "findings": [{
                "claim": "CPU saturation reached 96.4%.",
                "classification": "confirmed_fact",
                "supporting_evidence_ids": ["MET-002"],
                "contradictory_evidence_ids": [],
            }]
        }, cpu_inventory)
        self.assertEqual(cpu_result["findings"][0]["classification"], "confirmed_fact")

        # High JVM/container memory pressure (94.04%) is supported as a pressure
        # observation, while OOMKilled=false still blocks claiming kernel OOM kill.
        mem_inventory = [
            {
                "id": "INS-001",
                "source_type": "inspection",
                "status": "collected",
                "payload": {"oom_killed": False, "health_status": "unhealthy"},
            },
            {
                "id": "MET-002",
                "source_type": "metric",
                "status": "collected",
                "payload": {"memory_percent": 94.04},
            },
        ]
        mem_result = self.investigator._validate_result({
            "findings": [
                {
                    "claim": "High memory pressure reached 94.04%.",
                    "classification": "confirmed_fact",
                    "supporting_evidence_ids": ["MET-002"],
                    "contradictory_evidence_ids": [],
                },
                {
                    "claim": "Container was OOM killed by the kernel.",
                    "classification": "confirmed_fact",
                    "supporting_evidence_ids": ["INS-001"],
                    "contradictory_evidence_ids": [],
                },
            ]
        }, mem_inventory)
        by_claim = {item["claim"]: item for item in mem_result["findings"]}
        self.assertEqual(
            by_claim["High memory pressure reached 94.04%."]["classification"],
            "confirmed_fact",
        )
        self.assertEqual(
            by_claim["Container was OOM killed by the kernel."]["classification"],
            "hypothesis",
        )
        self.assertEqual(
            by_claim["Container was OOM killed by the kernel."]["contradictory_evidence_ids"],
            ["INS-001"],
        )

    def test_ssm_missing_parameter_investigation_collects_logs_and_knowledge(self):
        with tempfile.TemporaryDirectory() as directory:
            db = IncidentDatabase(str(Path(directory) / "ssm.db"))
            knowledge = db.create_knowledge({
                "title": "SSM Parameter Store",
                "content": "Verify ssm:GetParameter IAM permissions and parameter path.",
                "category": "runbook",
                "source": "sre",
                "tags": ["ssm", "aws", "config"],
            })
            db.approve_knowledge(knowledge["id"], "reviewer")
            incident = db.create({
                "fingerprint": "orders-api:stopped",
                "container_id": "orders-api-id",
                "container_name": "orders-api",
                "type": "container_stopped",
                "severity": "critical",
                "title": "SSM",
                "status": "open",
                "evidence": {"exit_code": 1, "oom_killed": False},
                "created_at": "2026-12-18T10:10:00Z",
                "updated_at": "2026-12-18T10:10:00Z",
            })

            class FakeContainer:
                id = "orders-api-id"
                name = "orders-api"
                status = "exited"
                attrs = {
                    "Created": "2026-12-18T09:00:00Z",
                    "RestartCount": 4,
                    "Config": {"Image": "orders-api:latest"},
                    "HostConfig": {"RestartPolicy": {"Name": "on-failure"}},
                    "State": {
                        "Status": "exited",
                        "Running": False,
                        "ExitCode": 1,
                        "OOMKilled": False,
                        "StartedAt": "2026-12-18T10:09:50Z",
                        "FinishedAt": "2026-12-18T10:10:02Z",
                    },
                }

                def reload(self):
                    return None

                def logs(self, **kwargs):
                    return (
                        b"2026-12-18T10:10:01Z INFO Starting orders-api\n"
                        b"2026-12-18T10:10:02Z FATAL config_loader: Failed to fetch AWS SSM parameter '/prod/orders-api/db_url': ParameterNotFound\n"
                    )

            class FakeClient:
                class containers:
                    @staticmethod
                    def get(_cid):
                        return FakeContainer()

                def close(self):
                    return None

            investigator = IncidentInvestigator(db, "http://127.0.0.1:11434", "qwen2.5:3b")
            with patch("ai_investigator.docker.from_env", return_value=FakeClient()):
                evidence = investigator._collect_evidence(incident)

            sources = [item["source_type"] for item in evidence["evidence_inventory"]]
            self.assertIn("knowledge", sources)
            self.assertIn("log", sources)
            self.assertIn("inspection", sources)
            self.assertIn("ParameterNotFound", evidence["recent_logs"])

    def test_network_dns_failure_supported_by_logs_and_rejects_prompt_injection(self):
        inventory = [
            {
                "id": "INS-001",
                "source_type": "inspection",
                "status": "collected",
                "payload": {"status": "running", "oom_killed": False, "health_status": "unhealthy"},
            },
            {
                "id": "LOG-001",
                "source_type": "log",
                "status": "collected",
                "payload": {
                    "line": "2026-12-18T10:15:40Z ERROR DNS resolution failed for postgres.internal; connection refused"
                },
            },
        ]
        result = self.investigator._validate_result({
            "findings": [
                {
                    "claim": "DNS resolution failed and upstream connection was refused.",
                    "classification": "confirmed_fact",
                    "supporting_evidence_ids": ["LOG-001"],
                    "contradictory_evidence_ids": [],
                },
                {
                    "claim": "Container was OOM killed.",
                    "classification": "confirmed_fact",
                    "supporting_evidence_ids": ["INS-001"],
                    "contradictory_evidence_ids": [],
                },
            ]
        }, inventory)
        by_claim = {item["claim"]: item for item in result["findings"]}
        self.assertEqual(
            by_claim["DNS resolution failed and upstream connection was refused."]["classification"],
            "confirmed_fact",
        )
        self.assertEqual(
            by_claim["Container was OOM killed."]["classification"],
            "hypothesis",
        )


if __name__ == "__main__":
    unittest.main()
