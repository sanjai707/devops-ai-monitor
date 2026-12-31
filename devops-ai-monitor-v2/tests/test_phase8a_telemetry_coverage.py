import importlib
import json
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

import httpx
from fastapi.testclient import TestClient

import database as database_module
from ai_investigator import (
    INVESTIGATION_PROMPT_VERSION,
    INVESTIGATION_SCHEMA_VERSION,
    IncidentInvestigator,
)
from api_protection import MetricsRegistry
from database import IncidentDatabase
from evidence_coverage import (
    COVERAGE_NON_CAUSAL_NOTE,
    COVERAGE_SCHEMA_VERSION,
    build_evidence_coverage,
)


def _minimal_model_output(evidence_id="INS-001"):
    return {
        "summary": "Observed inspection state.",
        "root_cause": "Insufficient evidence to determine the root cause.",
        "confidence": "low",
        "confirmed_facts": [],
        "hypotheses": [],
        "evidence": [],
        "missing_information": [],
        "recommended_checks": [],
        "suggested_remediation": [],
        "requires_human_approval": True,
        "what_happened": "Container exited.",
        "what_changed": "State changed to exited.",
        "confidence_explanation": "Limited evidence.",
        "findings": [
            {
                "claim": "The container exited with code 137.",
                "classification": "confirmed_fact",
                "supporting_evidence_ids": [evidence_id],
                "contradictory_evidence_ids": [],
            }
        ],
        "contradictory_evidence": [],
        "read_only_checks": [],
        "corrective_actions": [],
    }


def _mock_httpx_client(response_json=None, side_effect=None):
    mock_response = MagicMock()
    mock_response.raise_for_status.return_value = None
    mock_response.json.return_value = response_json
    mock_client = MagicMock()
    if side_effect is not None:
        mock_client.post.side_effect = side_effect
    else:
        mock_client.post.return_value = mock_response
    mock_cm = MagicMock()
    mock_cm.__enter__.return_value = mock_client
    mock_cm.__exit__.return_value = False
    return mock_cm


def _seed_incident(db, container_id="abc123def456", container_name="api-svc"):
    return db.create({
        "fingerprint": f"fp-{container_id}",
        "container_id": container_id,
        "container_name": container_name,
        "type": "container_stopped",
        "severity": "warning",
        "title": "Container stopped unexpectedly",
        "status": "open",
        "evidence": {"exit_code": 137, "oom_killed": False},
        "created_at": "2026-12-31T05:59:00Z",
        "updated_at": "2026-12-31T05:59:00Z",
    })


def _load_main(env_overrides, db):
    previous_main = sys.modules.pop("main", None)
    env = {
        "APP_ENV": "local",
        "API_KEY": "phase8a-test-key",
        "OTEL_ENABLED": "false",
        "RATE_LIMIT_ENABLED": "false",
    }
    env.update(env_overrides)
    with patch.object(database_module, "IncidentDatabase", return_value=db):
        with patch.dict(os.environ, env, clear=False):
            main_module = importlib.import_module("main")
    return main_module, previous_main


def _restore_main(previous_main):
    sys.modules.pop("main", None)
    if previous_main is not None:
        sys.modules["main"] = previous_main


class EvidenceCoverageUnitTests(unittest.TestCase):
    def test_all_five_coverage_states_and_non_causal_note(self):
        inventory = [
            {
                "id": "INC-001",
                "source_type": "incident",
                "status": "collected",
                "event_timestamp": "2026-12-31T05:59:00Z",
                "collection_timestamp": "2026-12-31T06:00:00Z",
                "payload": {"type": "container_stopped"},
            },
            {
                "id": "INS-001",
                "source_type": "inspection",
                "status": "collected",
                # 10 minutes old -> stale (> 300s)
                "event_timestamp": "2026-12-31T05:50:00Z",
                "collection_timestamp": "2026-12-31T06:00:00Z",
                "payload": {"status": "exited", "exit_code": 137},
            },
            {
                "id": "MET-001",
                "source_type": "metric",
                "status": "collected",
                "event_timestamp": "2026-12-31T05:59:50Z",
                "collection_timestamp": "2026-12-31T06:00:00Z",
                "payload": {"cpu_percent": 12.0},
            },
            {
                "id": "EVT-001",
                "source_type": "docker_event",
                "status": "unavailable",
                "event_timestamp": None,
                "collection_timestamp": "2026-12-31T06:00:00Z",
                "payload": {"reason": "No matching events are present in retained history."},
            },
            {
                "id": "LOG-001",
                "source_type": "log",
                "status": "collected",
                "event_timestamp": "2026-12-31T05:59:55Z",
                "collection_timestamp": "2026-12-31T06:00:00Z",
                "payload": {"line": "error shutting down"},
            },
            {
                "id": "LOG-002",
                "source_type": "log",
                "status": "incomplete",
                "event_timestamp": "2026-12-31T06:00:00Z",
                "collection_timestamp": "2026-12-31T06:00:00Z",
                "payload": {"reason": "The requested log tail or byte limit may have truncated available output."},
            },
        ]
        coverage = build_evidence_coverage(
            inventory,
            window={"start": "2026-12-31T05:59:00Z", "end": "2026-12-31T06:00:00Z"},
            poll_interval_seconds=10,
            reference_time="2026-12-31T06:00:00Z",
        )
        self.assertEqual(coverage["schema_version"], COVERAGE_SCHEMA_VERSION)
        self.assertEqual(coverage["note"], COVERAGE_NON_CAUSAL_NOTE)
        self.assertEqual(coverage["overall_state"], "partial")

        by_source = {item["source_type"]: item for item in coverage["sources"]}
        self.assertEqual(by_source["incident"]["state"], "collected")
        self.assertEqual(by_source["inspection"]["state"], "stale")
        self.assertEqual(by_source["inspection"]["freshness_status"], "stale")
        self.assertEqual(by_source["inspection"]["age_seconds"], 600.0)
        self.assertEqual(by_source["metric"]["state"], "partial")
        self.assertEqual(by_source["metric"]["collected_count"], 1)
        self.assertEqual(by_source["metric"]["expected_count"], 6)
        self.assertEqual(by_source["docker_event"]["state"], "unavailable")
        self.assertIn("retained history", by_source["docker_event"]["reason"])
        self.assertEqual(by_source["log"]["state"], "partial")
        self.assertTrue(by_source["log"]["truncated"])
        self.assertIn("truncated", by_source["log"]["reason"].lower())
        self.assertEqual(by_source["operator_action"]["state"], "not_applicable")
        self.assertEqual(by_source["knowledge"]["state"], "not_applicable")

        self.assertEqual(coverage["applicable_sources"], 5)
        self.assertEqual(coverage["collected_sources"], 1)
        self.assertEqual(coverage["partial_sources"], 2)
        self.assertEqual(coverage["stale_sources"], 1)
        self.assertEqual(coverage["unavailable_sources"], 1)
        self.assertEqual(coverage["not_applicable_sources"], 2)
        self.assertEqual(coverage["coverage_ratio"], 0.2)

    def test_empty_inventory_reports_unavailable_and_collection_error(self):
        coverage = build_evidence_coverage(
            [],
            collection_errors=["Container logs unavailable: APIError"],
            reference_time="2026-12-31T06:00:00Z",
        )
        self.assertEqual(coverage["overall_state"], "unavailable")
        self.assertEqual(coverage["coverage_ratio"], 0.0)
        by_source = {item["source_type"]: item for item in coverage["sources"]}
        self.assertEqual(by_source["log"]["state"], "unavailable")
        self.assertIn("APIError", by_source["log"]["reason"])


class InvestigationTelemetryCaptureTests(unittest.TestCase):
    def _sample_evidence(self):
        return {
            "incident": {
                "id": 1,
                "type": "container_stopped",
                "severity": "warning",
                "title": "Container stopped",
                "created_at": "2026-12-31T05:59:00Z",
                "recorded_evidence": {"exit_code": 137, "oom_killed": False},
            },
            "container": {"id": "abc123def456", "name": "api-svc"},
            "window": {"start": "2026-12-31T05:58:00Z", "end": "2026-12-31T06:00:00Z"},
            "inspection": {"status": "exited", "exit_code": 137, "oom_killed": False},
            "metric_history": [],
            "metric_sample_count_total": 0,
            "evidence_inventory": [
                {
                    "id": "INC-001",
                    "source_type": "incident",
                    "container_id": "abc123def456",
                    "event_timestamp": "2026-12-31T05:59:00Z",
                    "collection_timestamp": "2026-12-31T06:00:00Z",
                    "payload": {"type": "container_stopped"},
                    "status": "collected",
                    "reliability": "incident_record",
                    "limitations": [],
                },
                {
                    "id": "INS-001",
                    "source_type": "inspection",
                    "container_id": "abc123def456",
                    "event_timestamp": "2026-12-31T05:59:58Z",
                    "collection_timestamp": "2026-12-31T06:00:00Z",
                    "payload": {"status": "exited", "exit_code": 137, "oom_killed": False},
                    "status": "collected",
                    "reliability": "docker_inspect_snapshot",
                    "limitations": [],
                },
                {
                    "id": "LOG-001",
                    "source_type": "log",
                    "container_id": "abc123def456",
                    "event_timestamp": "2026-12-31T05:59:59Z",
                    "collection_timestamp": "2026-12-31T06:00:00Z",
                    "payload": {"line": "SECRET_LOG_CANARY=super-secret-value"},
                    "status": "collected",
                    "reliability": "container_stdout_stderr",
                    "limitations": [],
                },
            ],
            "timeline": [],
            "missing_information": [],
            "collection_errors": [],
        }

    def test_captures_ollama_tokens_durations_and_coverage_without_raw_content(self):
        with tempfile.TemporaryDirectory() as directory:
            db = IncidentDatabase(str(Path(directory) / "tel.db"))
            incident = _seed_incident(db)
            investigation, _ = db.create_investigation(incident["id"])
            claimed = db.claim_investigation(max_attempts=2)
            emitted = []
            investigator = IncidentInvestigator(
                db, "http://ollama.test:11434", "qwen2.5:3b", on_telemetry=emitted.append
            )
            ollama_body = {
                "response": json.dumps(_minimal_model_output("INS-001")),
                "prompt_eval_count": 1240,
                "eval_count": 215,
                "total_duration": 4_250_000_000,
                "eval_duration": 1_800_000_000,
            }
            with patch.object(investigator, "_collect_evidence", return_value=self._sample_evidence()):
                with patch("ai_investigator.httpx.Client", return_value=_mock_httpx_client(ollama_body)):
                    investigator._process(claimed)

            stored = db.get_investigation(investigation["id"])
            self.assertEqual(stored["status"], "completed")
            telemetry = stored["telemetry"]
            self.assertIsNotNone(telemetry)
            self.assertEqual(telemetry["prompt_tokens"], 1240)
            self.assertEqual(telemetry["eval_tokens"], 215)
            self.assertEqual(telemetry["total_tokens"], 1455)
            self.assertEqual(telemetry["ollama_total_duration_ms"], 4250.0)
            self.assertEqual(telemetry["ollama_eval_duration_ms"], 1800.0)
            self.assertEqual(telemetry["model_name"], "qwen2.5:3b")
            self.assertEqual(telemetry["prompt_version"], INVESTIGATION_PROMPT_VERSION)
            self.assertEqual(telemetry["schema_version"], INVESTIGATION_SCHEMA_VERSION)
            self.assertEqual(telemetry["outcome"], "completed")
            self.assertIsNone(telemetry["error_category"])
            self.assertEqual(telemetry["attempt"], 1)
            self.assertEqual(telemetry["retry_count"], 0)
            self.assertIsNotNone(telemetry["inference_duration_ms"])
            self.assertIsNotNone(telemetry["queue_wait_ms"])

            # Never leak raw logs or prompt content into telemetry.
            raw_tel = json.dumps(telemetry)
            self.assertNotIn("SECRET_LOG_CANARY", raw_tel)
            self.assertNotIn("super-secret-value", raw_tel)
            self.assertNotIn("UNTRUSTED_EVIDENCE_DATA", raw_tel)

            # Evidence coverage persisted alongside assessment.
            coverage = stored["evidence_coverage"]
            self.assertIsNotNone(coverage)
            self.assertEqual(coverage["schema_version"], COVERAGE_SCHEMA_VERSION)
            self.assertEqual(coverage["note"], COVERAGE_NON_CAUSAL_NOTE)
            self.assertEqual(stored["structured_json"]["telemetry"], telemetry)
            self.assertEqual(stored["structured_json"]["evidence_coverage"], coverage)
            self.assertEqual(len(emitted), 1)

    def test_missing_or_invalid_token_fields_stay_null(self):
        with tempfile.TemporaryDirectory() as directory:
            db = IncidentDatabase(str(Path(directory) / "notok.db"))
            incident = _seed_incident(db)
            investigation, _ = db.create_investigation(incident["id"])
            claimed = db.claim_investigation(max_attempts=2)
            investigator = IncidentInvestigator(db, "http://ollama.test:11434", "qwen2.5:3b")
            ollama_body = {
                "response": json.dumps(_minimal_model_output("INS-001")),
                # Missing prompt_eval_count and malformed eval_count (bool rejected)
                "eval_count": True,
            }
            with patch.object(investigator, "_collect_evidence", return_value=self._sample_evidence()):
                with patch("ai_investigator.httpx.Client", return_value=_mock_httpx_client(ollama_body)):
                    investigator._process(claimed)

            stored = db.get_investigation(investigation["id"])
            self.assertEqual(stored["status"], "completed")
            telemetry = stored["telemetry"]
            self.assertIsNone(telemetry["prompt_tokens"])
            self.assertIsNone(telemetry["eval_tokens"])
            self.assertIsNone(telemetry["total_tokens"])
            summary = db.investigation_telemetry_summary()
            self.assertEqual(summary["sample_count"], 1)
            self.assertEqual(summary["token_samples"], 0)
            self.assertEqual(summary["total_prompt_tokens"], 0)

    def test_failed_timeout_records_retrying_and_error_category_without_raw_error(self):
        with tempfile.TemporaryDirectory() as directory:
            db = IncidentDatabase(str(Path(directory) / "fail.db"))
            incident = _seed_incident(db)
            investigation, _ = db.create_investigation(incident["id"])
            claimed = db.claim_investigation(max_attempts=2)
            investigator = IncidentInvestigator(db, "http://ollama.test:11434", "qwen2.5:3b")
            with patch.object(investigator, "_collect_evidence", return_value=self._sample_evidence()):
                with patch(
                    "ai_investigator.httpx.Client",
                    return_value=_mock_httpx_client(
                        side_effect=httpx.ReadTimeout("secret-timeout-detail")
                    ),
                ):
                    investigator._process(claimed)

            stored = db.get_investigation(investigation["id"])
            self.assertEqual(stored["status"], "failed")
            telemetry = stored["telemetry"]
            self.assertIsNotNone(telemetry)
            self.assertEqual(telemetry["outcome"], "retrying")
            self.assertEqual(telemetry["error_category"], "timeout")
            self.assertIsNone(telemetry["prompt_tokens"])
            self.assertIsNone(telemetry["eval_tokens"])
            self.assertNotIn("secret-timeout-detail", json.dumps(telemetry))


class Phase8AApiAndCompatibilityTests(unittest.TestCase):
    def test_legacy_rows_and_status_metrics_surfaces(self):
        with tempfile.TemporaryDirectory() as directory:
            db_path = str(Path(directory) / "api.db")
            db = IncidentDatabase(db_path)

            # Confirm no DB migration occurred (user_version stays 9).
            conn = sqlite3.connect(db_path)
            user_version = conn.execute("PRAGMA user_version").fetchone()[0]
            conn.close()
            self.assertEqual(user_version, 9)

            # Insert a legacy completed investigation without telemetry/evidence_coverage.
            inc_legacy = _seed_incident(db, container_id="legacy000111", container_name="legacy")
            legacy_inv, _ = db.create_investigation(inc_legacy["id"])
            db.complete_investigation(legacy_inv["id"], _minimal_model_output("INS-001"), "qwen2.5:3b")

            # Insert a Phase 8A investigation with telemetry and coverage.
            inc_new = _seed_incident(db, container_id="modern000222", container_name="modern")
            new_inv, _ = db.create_investigation(inc_new["id"])
            new_result = _minimal_model_output("INS-001")
            new_result["evidence_coverage"] = build_evidence_coverage(
                [],
                reference_time="2026-12-31T06:00:00Z",
            )
            new_result["telemetry"] = {
                "schema_version": INVESTIGATION_SCHEMA_VERSION,
                "prompt_version": INVESTIGATION_PROMPT_VERSION,
                "model_name": "qwen2.5:3b",
                "attempt": 2,
                "retry_count": 1,
                "outcome": "completed",
                "error_category": None,
                "queue_wait_ms": 150.0,
                "evidence_collection_ms": 40.0,
                "inference_duration_ms": 2500.0,
                "total_duration_ms": 2560.0,
                "prompt_tokens": 900,
                "eval_tokens": 100,
                "total_tokens": 1000,
                "recorded_at": "2026-12-31T06:00:00Z",
            }
            db.complete_investigation(new_inv["id"], new_result, "qwen2.5:3b")

            main_module, prev = _load_main({"API_KEY": "phase8a-secret-key"}, db)
            try:
                main_module.metrics_registry.observe_investigation_telemetry(new_result["telemetry"])
                main_module.metrics_registry.observe_investigation_telemetry({
                    "outcome": "retrying",
                    "error_category": "timeout",
                    "inference_duration_ms": 1000.0,
                    "queue_wait_ms": 200.0,
                    "prompt_tokens": None,
                    "eval_tokens": None,
                })
                client = TestClient(main_module.app)
                hdr = {"X-API-Key": "phase8a-secret-key"}

                # Backward compatibility for legacy investigation.
                leg_resp = client.get(f"/incidents/{inc_legacy['id']}/investigation", headers=hdr)
                self.assertEqual(leg_resp.status_code, 200)
                leg_body = leg_resp.json()
                self.assertIsNone(leg_body["telemetry"])
                self.assertIsNone(leg_body["evidence_coverage"])
                self.assertEqual(leg_body["structured_json"]["summary"], "Observed inspection state.")

                # New investigation exposes top-level and nested contract fields.
                new_resp = client.get(f"/incidents/{inc_new['id']}/investigation", headers=hdr)
                self.assertEqual(new_resp.status_code, 200)
                new_body = new_resp.json()
                self.assertEqual(new_body["telemetry"]["total_tokens"], 1000)
                self.assertEqual(new_body["evidence_coverage"]["note"], COVERAGE_NON_CAUSAL_NOTE)

                # Aggregate status surface.
                status_resp = client.get("/investigations/status", headers=hdr)
                self.assertEqual(status_resp.status_code, 200)
                status_body = status_resp.json()
                self.assertEqual(status_body["prompt_version"], INVESTIGATION_PROMPT_VERSION)
                self.assertEqual(status_body["schema_version"], INVESTIGATION_SCHEMA_VERSION)
                agg = status_body["telemetry"]
                self.assertEqual(agg["sample_count"], 1)
                self.assertEqual(agg["token_samples"], 1)
                self.assertEqual(agg["total_prompt_tokens"], 900)
                self.assertEqual(agg["total_eval_tokens"], 100)
                self.assertEqual(agg["retry_count"], 1)
                self.assertEqual(agg["avg_inference_duration_ms"], 2500.0)

                # Low-cardinality Prometheus metrics surface.
                metrics_resp = client.get("/metrics", headers=hdr)
                self.assertEqual(metrics_resp.status_code, 200)
                text = metrics_resp.text
                self.assertIn(
                    'devops_monitor_investigation_outcomes_total{outcome="completed",error_category="none"} 1',
                    text,
                )
                self.assertIn(
                    'devops_monitor_investigation_outcomes_total{outcome="retrying",error_category="timeout"} 1',
                    text,
                )
                self.assertIn("devops_monitor_investigation_inference_duration_seconds_count 2", text)
                self.assertIn("devops_monitor_investigation_queue_wait_seconds_count 2", text)
                self.assertIn('devops_monitor_investigation_tokens_total{type="prompt"} 900', text)
                self.assertIn('devops_monitor_investigation_tokens_total{type="eval"} 100', text)
                self.assertNotIn("modern000222", text)
                self.assertNotIn("legacy000111", text)
                self.assertNotIn("phase8a-secret-key", text)
            finally:
                _restore_main(prev)


if __name__ == "__main__":
    unittest.main()
