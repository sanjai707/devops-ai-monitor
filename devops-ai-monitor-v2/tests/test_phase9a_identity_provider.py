import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock

from database import IncidentDatabase
from evidence_coverage import build_evidence_coverage
from providers import DockerProvider, ProviderCapability, ProviderOperationError
from providers.base import build_stable_resource_identity


class StableResourceIdentityTests(unittest.TestCase):
    def test_label_identity_survives_recreate_and_isolates_replicas(self):
        old_c = build_stable_resource_identity(
            provider="docker",
            kind="container",
            native_id="sha256:old111",
            display_name="/payments-api-1",
            labels={
                "com.docker.compose.project": "shop",
                "com.docker.compose.service": "payments",
                "com.docker.compose.container-number": "1",
            },
            organization_id="acme",
            environment_id="prod",
        )
        recreated_c = build_stable_resource_identity(
            provider="docker",
            kind="container",
            native_id="sha256:new222",
            display_name="payments-api-1",
            labels={
                "com.docker.compose.project": "shop",
                "com.docker.compose.service": "payments",
                "com.docker.compose.container-number": "1",
            },
            organization_id="acme",
            environment_id="prod",
        )
        replica_2 = build_stable_resource_identity(
            provider="docker",
            kind="container",
            native_id="sha256:rep333",
            display_name="payments-api-2",
            labels={
                "com.docker.compose.project": "shop",
                "com.docker.compose.service": "payments",
                "com.docker.compose.container-number": "2",
            },
            organization_id="acme",
            environment_id="prod",
        )
        staging = build_stable_resource_identity(
            provider="docker",
            kind="container",
            native_id="sha256:new222",
            display_name="payments-api-1",
            labels={
                "com.docker.compose.project": "shop",
                "com.docker.compose.service": "payments",
                "com.docker.compose.container-number": "1",
            },
            organization_id="acme",
            environment_id="staging",
        )
        self.assertEqual(old_c.identity_basis, "label")
        self.assertEqual(old_c.stable_key, recreated_c.stable_key)
        self.assertNotEqual(old_c.native_id, recreated_c.native_id)
        self.assertNotEqual(old_c.stable_key, replica_2.stable_key)
        self.assertNotEqual(recreated_c.stable_key, staging.stable_key)

    def test_name_fallback_and_native_id_fallback_are_explicit(self):
        named_a = build_stable_resource_identity(
            provider="docker", kind="container", native_id="aaa111", display_name="/worker"
        )
        named_b = build_stable_resource_identity(
            provider="docker", kind="container", native_id="bbb222", display_name="worker"
        )
        self.assertEqual(named_a.identity_basis, "name_fallback")
        self.assertEqual(named_a.stable_key, named_b.stable_key)
        self.assertEqual(named_a.display_name, "worker")

        native_only = build_stable_resource_identity(
            provider="docker", kind="container", native_id="raw-id-only", display_name=""
        )
        self.assertEqual(native_only.identity_basis, "native_id")
        self.assertIn(":native_id:", native_only.stable_key)


class DockerProviderParityTests(unittest.TestCase):
    def _mock_container(self, status="running"):
        container = MagicMock()
        container.id = "full-docker-id-001"
        container.short_id = "short001"
        container.name = "api-svc"
        container.status = status
        container.attrs = {
            "Config": {
                "Image": "api:2",
                "Labels": {
                    "com.docker.compose.project": "demo",
                    "com.docker.compose.service": "api",
                    "com.docker.compose.container-number": "1",
                },
            },
            "State": {
                "Status": status,
                "Running": status == "running",
                "Paused": False,
                "Restarting": False,
                "Health": {"Status": "healthy", "FailingStreak": 0},
                "ExitCode": 0,
                "OOMKilled": False,
                "Error": "",
                "StartedAt": "2026-12-31T05:00:00Z",
                "FinishedAt": None,
            },
            "HostConfig": {"RestartPolicy": {"Name": "always"}},
            "RestartCount": 1,
        }
        container.stats.return_value = {
            "cpu_stats": {"cpu_usage": {"total_usage": 300}, "system_cpu_usage": 1000, "online_cpus": 1},
            "precpu_stats": {"cpu_usage": {"total_usage": 100}, "system_cpu_usage": 500},
            "memory_stats": {"usage": 256, "limit": 1024, "stats": {"cache": 0}},
            "networks": {"eth0": {"rx_bytes": 400, "tx_bytes": 200}},
        }
        container.logs.return_value = b"2026-12-31T05:59:00Z token=secret-value ok\n"
        return container

    def test_full_docker_provider_contract_parity(self):
        container = self._mock_container("running")
        client = MagicMock()
        client.containers.list.return_value = [container]
        client.containers.get.return_value = container
        client.events.return_value = [{"Action": "start", "id": "full-docker-id-001"}]
        provider = DockerProvider(client_factory=lambda: client)

        self.assertEqual(set(provider.capabilities()), {cap.value for cap in ProviderCapability})
        health = provider.health()
        self.assertTrue(health["healthy"])
        self.assertEqual(health["provider"], "docker")

        resources = provider.list_resources()
        self.assertEqual(len(resources), 1)
        self.assertEqual(resources[0]["identity_basis"], "label")
        self.assertIn("stable_key", resources[0])

        diag = provider.collect_diagnostics("short001")
        self.assertEqual(diag["provider"], "docker")
        self.assertEqual(diag["health_status"], "healthy")
        self.assertIn("resource_identity", diag)

        metrics = provider.get_metrics("short001")
        self.assertEqual(metrics["provider"], "docker")
        self.assertEqual(metrics["cpu_percent"], 40.0)
        self.assertEqual(metrics["memory_percent"], 25.0)

        events = provider.get_events("short001", {"limit": 10})
        self.assertEqual(len(events), 1)

        logs = provider.get_logs("short001", {"tail": 50})
        self.assertTrue(logs["redacted"])
        self.assertNotIn("secret-value", logs["logs"])

    def test_stopped_container_metrics_raises_409_provider_error(self):
        container = self._mock_container("exited")
        client = MagicMock()
        client.containers.get.return_value = container
        provider = DockerProvider(client_factory=lambda: client)
        with self.assertRaises(ProviderOperationError) as raised:
            provider.get_metrics("short001")
        self.assertEqual(raised.exception.status_code, 409)
        self.assertEqual(raised.exception.code, "resource_not_running")


class CapabilityCoverageAndLegacyBackCompatTests(unittest.TestCase):
    def test_coverage_distinguishes_not_supported_from_unavailable(self):
        inventory = [
            {
                "id": "INC-001",
                "source_type": "incident",
                "status": "collected",
                "event_timestamp": "2026-12-31T05:59:00Z",
                "collection_timestamp": "2026-12-31T06:00:00Z",
                "payload": {"type": "test"},
            }
        ]
        # Provider supports events (so missing events -> unavailable), but NOT logs/metrics/diagnostics.
        cov = build_evidence_coverage(
            inventory,
            reference_time="2026-12-31T06:00:00Z",
            provider_capabilities=("resource_inventory", "events"),
        )
        by_src = {s["source_type"]: s for s in cov["sources"]}
        self.assertEqual(by_src["docker_event"]["state"], "unavailable")
        self.assertEqual(by_src["log"]["state"], "not_supported")
        self.assertEqual(by_src["metric"]["state"], "not_supported")
        self.assertEqual(by_src["inspection"]["state"], "not_supported")
        self.assertEqual(cov["not_supported_sources"], 3)
        self.assertEqual(cov["applicable_sources"], 2)  # incident + docker_event only

    def test_pre_9a_sqlite_records_read_with_additive_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            db_path = str(Path(directory) / "legacy9a.db")
            db = IncidentDatabase(db_path)
            incident = db.create({
                "fingerprint": "fp-legacy",
                "container_id": "oldcontainer123",
                "container_name": "legacy-api",
                "type": "container_stopped",
                "severity": "warning",
                "title": "Legacy stop",
                "status": "open",
                "evidence": {"exit_code": 1},
                "created_at": "2026-12-30T10:00:00Z",
                "updated_at": "2026-12-30T10:00:00Z",
            })
            inv, _ = db.create_investigation(incident["id"])

            conn = sqlite3.connect(db_path)
            version = conn.execute("PRAGMA user_version").fetchone()[0]
            conn.close()
            self.assertEqual(version, 9)  # No destructive migration

            loaded_inc = db.get(incident["id"])
            self.assertEqual(loaded_inc["container_id"], "oldcontainer123")
            self.assertEqual(loaded_inc["provider"], "docker")
            self.assertEqual(loaded_inc["resource_identity"]["identity_basis"], "name_fallback")
            self.assertEqual(loaded_inc["resource_identity"]["display_name"], "legacy-api")

            loaded_inv = db.get_investigation(inv["id"])
            self.assertEqual(loaded_inv["provider"], "docker")


if __name__ == "__main__":
    unittest.main()
