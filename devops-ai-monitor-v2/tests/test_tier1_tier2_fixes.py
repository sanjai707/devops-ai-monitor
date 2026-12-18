import ast
import importlib
import os
import re
import sys
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import Mock, patch

import docker
from fastapi.testclient import TestClient

import database as database_module
from ai_investigator import IncidentInvestigator
from database import IncidentDatabase
from evidence_engine import build_evidence_facts
from providers import DockerProvider
from providers.base import InfrastructureProvider, ProviderOperationError
from recommendation_engine import build_recommendations


ROOT_DIR = Path(__file__).resolve().parents[1]


class Tier1Tier2RegressionTests(unittest.TestCase):
    def test_dockerfile_copies_all_local_modules_imported_by_main(self):
        dockerfile = (ROOT_DIR / "Dockerfile").read_text(encoding="utf-8")
        copied = set()
        for line in dockerfile.splitlines():
            stripped = line.strip()
            if stripped.startswith("COPY ") and stripped.endswith("./"):
                for token in stripped.split()[1:-1]:
                    if token.endswith(".py"):
                        copied.add(token[:-3])

        local_modules = {path.stem for path in ROOT_DIR.glob("*.py")}
        visited = set()
        queue = ["main"]
        while queue:
            module_name = queue.pop()
            if module_name in visited or module_name not in local_modules:
                continue
            visited.add(module_name)
            tree = ast.parse((ROOT_DIR / f"{module_name}.py").read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        if top in local_modules:
                            queue.append(top)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0]
                    if top in local_modules:
                        queue.append(top)

        self.assertEqual(visited - copied, set())

    def test_metric_history_and_summary_resolve_container_name(self):
        with tempfile.TemporaryDirectory() as directory:
            db = IncidentDatabase(str(Path(directory) / "metrics.db"))
            now = datetime.now(timezone.utc).replace(microsecond=0)
            observed = now.strftime("%Y-%m-%dT%H:%M:%SZ")
            start = (now - timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
            end = (now + timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
            db.record_metric_sample({
                "container_id": "5ebfcfccfe4d3fd25d0f5c994651ef210bd4a935b48c38cb3a8b47f5bcd5d6bd",
                "container_name": "devops-ai-monitor",
                "observed_at": observed,
                "cpu_percent": 42.5,
                "memory_usage_bytes": 100,
                "memory_limit_bytes": 1000,
                "memory_percent": 10.0,
                "network_rx_bytes": 100,
                "network_tx_bytes": 200,
                "running": True,
                "restart_count": 0,
                "health_status": "healthy",
            })

            by_name = db.metric_history("devops-ai-monitor", start, end)
            by_id = db.metric_history("5ebfcfccfe4d", start, end)
            summary_by_name = db.metric_summary("devops-ai-monitor", start, end)

            self.assertEqual(len(by_name), 1)
            self.assertEqual(len(by_id), 1)
            self.assertEqual(summary_by_name["sample_count"], 1)
            self.assertEqual(summary_by_name["max_cpu_percent"], 42.5)

    def test_docker_provider_translates_not_found_and_unavailable_errors(self):
        client = Mock()
        client.containers.get.side_effect = docker.errors.NotFound("missing")
        provider = DockerProvider(client_factory=lambda: client)

        with self.assertRaises(ProviderOperationError) as caught:
            provider.get_resource("missing-id")
        self.assertEqual(caught.exception.status_code, 404)
        self.assertEqual(caught.exception.code, "resource_not_found")
        client.close.assert_called_once()

        broken_client = Mock()
        broken_client.ping.side_effect = docker.errors.DockerException("socket down")
        broken_provider = DockerProvider(client_factory=lambda: broken_client)
        with self.assertRaises(ProviderOperationError) as caught_down:
            broken_provider.list_resources()
        self.assertEqual(caught_down.exception.status_code, 503)
        self.assertTrue(caught_down.exception.retryable)

    def test_provider_routes_map_provider_operation_error_and_api_key_guards_sensitive_gets(self):
        class StubProvider(InfrastructureProvider):
            def name(self):
                return "stub"

            def status(self):
                return {
                    "provider": "stub",
                    "state": "healthy",
                    "enabled": True,
                    "connected": True,
                    "capabilities": [],
                }

            def list_resources(self, scope=None):
                return []

        with tempfile.TemporaryDirectory() as directory:
            db = IncidentDatabase(str(Path(directory) / "api.db"))
            previous_main = sys.modules.pop("main", None)
            try:
                with (
                    patch.object(database_module, "IncidentDatabase", return_value=db),
                    patch.dict(os.environ, {"API_KEY": "tier1-secret"}),
                ):
                    main_module = importlib.import_module("main")
                    main_module.provider_registry.register(StubProvider())
                    client = TestClient(main_module.app)

                    self.assertEqual(client.get("/health").status_code, 200)
                    self.assertEqual(client.get("/investigations").status_code, 401)
                    self.assertEqual(client.get("/evaluation/runs").status_code, 401)
                    self.assertEqual(
                        client.get(
                            "/investigations", headers={"X-API-Key": "tier1-secret"}
                        ).status_code,
                        200,
                    )

                    unsupported = client.get("/providers/stub/resources/abc")
                    self.assertEqual(unsupported.status_code, 501)
            finally:
                sys.modules.pop("main", None)
                if previous_main is not None:
                    sys.modules["main"] = previous_main

    def test_negative_oom_claim_never_becomes_confirmed_oom_root_cause(self):
        investigator = IncidentInvestigator.__new__(IncidentInvestigator)
        inventory = [{
            "id": "INS-001",
            "source_type": "inspection",
            "status": "collected",
            "payload": {"status": "exited", "exit_code": 1, "oom_killed": False},
        }]
        result = investigator._validate_result({
            "findings": [{
                "claim": "The container exited with code 1 and OOMKilled false.",
                "classification": "confirmed_fact",
                "supporting_evidence_ids": ["INS-001"],
                "contradictory_evidence_ids": [],
            }]
        }, inventory)
        self.assertNotIn("Confirmed Docker-observed OOM termination", result["root_cause"])
        self.assertEqual(result["root_cause"], "Insufficient evidence to determine the root cause.")

    def test_recommendation_engine_covers_cpu_memory_restarts_and_log_failures(self):
        inventory = [
            {
                "id": "INS-001",
                "source_type": "inspection",
                "status": "collected",
                "payload": {"status": "running", "exit_code": 1, "restart_count": 3, "oom_killed": False},
            },
            {
                "id": "MET-001",
                "source_type": "metric",
                "status": "collected",
                "payload": {"cpu_percent": 94.0, "memory_percent": 91.5},
            },
            {
                "id": "LOG-001",
                "source_type": "log",
                "status": "collected",
                "payload": {"line": "FATAL ParameterNotFound reading /prod/db; connection refused"},
            },
        ]
        checks = build_recommendations(inventory, build_evidence_facts(inventory))
        descriptions = " | ".join(item["description"] for item in checks)
        self.assertIn("CPU utilization", descriptions)
        self.assertIn("memory utilization trend", descriptions)
        self.assertIn("non-zero exit or restart", descriptions)
        self.assertIn("network/DNS reachability or configuration permissions", descriptions)

    def test_analyze_returns_503_when_ollama_semaphore_is_exhausted(self):
        with tempfile.TemporaryDirectory() as directory:
            db = IncidentDatabase(str(Path(directory) / "busy.db"))
            previous_main = sys.modules.pop("main", None)
            try:
                with (
                    patch.object(database_module, "IncidentDatabase", return_value=db),
                    patch.dict(os.environ, {"API_KEY": ""}),
                ):
                    main_module = importlib.import_module("main")
                    busy_sem = threading.BoundedSemaphore(1)
                    busy_sem.acquire()
                    main_module.ollama_semaphore = busy_sem
                    main_module.collect_analyze_inputs = lambda cid, tail: (
                        "sample",
                        {"status": "running", "error": ""},
                        "2026-12-18T10:00:00Z INFO hello",
                    )
                    with patch.dict(os.environ, {"OLLAMA_ANALYZE_QUEUE_TIMEOUT_SECONDS": "0.05"}):
                        # Note: main clamps minimum wait to 5s unless patched; test semaphore directly
                        with patch.object(main_module.asyncio, "to_thread", side_effect=[
                            ("sample", {"status": "running", "error": ""}, "2026-12-18T10:00:00Z INFO hello"),
                            False,
                        ]):
                            client = TestClient(main_module.app)
                            resp = client.post("/analyze", json={"container_id": "sample", "tail": 10})
                    self.assertEqual(resp.status_code, 503)
                    self.assertIn("busy", resp.json()["detail"].lower())
            finally:
                sys.modules.pop("main", None)
                if previous_main is not None:
                    sys.modules["main"] = previous_main

    def test_entrypoint_uses_lf_and_dockerfile_strips_crlf(self):
        root = Path(__file__).resolve().parent.parent
        entrypoint_bytes = (root / "docker-entrypoint.sh").read_bytes()
        self.assertNotIn(b"\r\n", entrypoint_bytes)
        dockerfile_text = (root / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("sed -i 's/\\r$//' ./docker-entrypoint.sh", dockerfile_text)


if __name__ == "__main__":
    unittest.main()
