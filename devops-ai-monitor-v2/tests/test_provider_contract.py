import json
import os
import unittest
from unittest.mock import Mock, patch

from providers import (
    DockerProvider,
    KubernetesProvider,
    ProviderOperationError,
    ProviderState,
    ResourceIdentity,
)
from providers.base import unconfigured_provider_status


class ProviderContractTests(unittest.TestCase):
    def test_canonical_identity_includes_organization_and_environment(self):
        first = ResourceIdentity(
            organization_id="org-a",
            environment_id="production",
            provider="docker",
            resource_type="container",
            resource_id="container-1",
        )
        second = ResourceIdentity(
            organization_id="org-a",
            environment_id="staging",
            provider="docker",
            resource_type="container",
            resource_id="container-1",
        )

        self.assertNotEqual(first.canonical_id, second.canonical_id)
        canonical_parts = first.canonical_id.removeprefix("resource:v1:")
        self.assertEqual(json.loads(canonical_parts)["environment_id"], "production")

    def test_canonical_identity_rejects_empty_required_parts(self):
        with self.assertRaisesRegex(ValueError, "environment_id"):
            ResourceIdentity(
                organization_id="org-a",
                environment_id=" ",
                provider="docker",
                resource_type="container",
                resource_id="container-1",
            )

    def test_disabled_provider_is_distinguished_from_misconfiguration(self):
        disabled = unconfigured_provider_status("kubernetes", enabled=False)
        misconfigured = unconfigured_provider_status("kubernetes", enabled=True)

        self.assertEqual(disabled["state"], ProviderState.DISABLED.value)
        self.assertIsNone(disabled["error"])
        self.assertEqual(misconfigured["state"], ProviderState.MISCONFIGURED.value)
        self.assertEqual(misconfigured["error"], "configuration_missing")

    def test_docker_inventory_returns_canonical_resource_identity(self):
        container = Mock()
        container.id = "full-container-id"
        container.short_id = "short-id"
        container.name = "api"
        container.status = "running"
        client = Mock()
        client.containers.list.return_value = [container]
        provider = DockerProvider(client_factory=lambda: client)

        with patch.dict(
            os.environ,
            {"ORGANIZATION_ID": "acme", "ENVIRONMENT_ID": "production"},
        ):
            resources = provider.list_resources()

        self.assertEqual(len(resources), 1)
        self.assertEqual(resources[0]["resource_type"], "container")
        self.assertEqual(resources[0]["identity"]["resource_id"], "full-container-id")
        canonical_parts = resources[0]["canonical_resource_id"].removeprefix(
            "resource:v1:"
        )
        canonical_identity = json.loads(canonical_parts)
        self.assertEqual(canonical_identity["organization_id"], "acme")
        self.assertEqual(canonical_identity["environment_id"], "production")
        client.close.assert_called_once()

    def test_docker_inventory_can_be_scoped_to_resource_ids(self):
        container = Mock()
        container.id = "full-container-id"
        container.short_id = "short-id"
        container.name = "api"
        container.status = "running"
        client = Mock()
        client.containers.list.return_value = [container]
        provider = DockerProvider(client_factory=lambda: client)

        resources = provider.list_resources({"resource_ids": ["short-id"]})

        self.assertEqual(len(resources), 1)
        self.assertEqual(resources[0]["name"], "api")

    def test_unimplemented_provider_operation_is_explicitly_unsupported(self):
        from providers.base import InfrastructureProvider

        class MinimalStubProvider(InfrastructureProvider):
            def name(self):
                return "stub"

            def status(self):
                return {"provider": "stub", "state": "healthy", "enabled": True, "connected": True}

            def list_resources(self, scope=None):
                return []

        provider = MinimalStubProvider()

        with self.assertRaises(ProviderOperationError) as raised:
            provider.get_metrics("container-1")

        self.assertEqual(raised.exception.code, "unsupported_capability")
        self.assertEqual(raised.exception.operation, "get_metrics")

    def test_docker_and_kubernetes_share_contract_surface(self):
        expected_methods = (
            "name",
            "capabilities",
            "status",
            "health",
            "list_resources",
            "get_resource",
            "collect_diagnostics",
            "get_metrics",
            "get_events",
            "get_logs",
        )
        for provider in (DockerProvider(), KubernetesProvider()):
            for method_name in expected_methods:
                self.assertTrue(
                    callable(getattr(provider, method_name, None)),
                    f"{provider.name()} missing {method_name}",
                )
            self.assertIsInstance(provider.capabilities(), tuple)
            self.assertEqual(provider.name(), provider.health()["provider"])
