import os
import unittest
from unittest.mock import patch

from fastapi import FastAPI
from fastapi.testclient import TestClient

from kubernetes_api import create_kubernetes_router
from providers import KubernetesProvider
from providers.base import InfrastructureProvider
from providers.kubernetes_provider import KubernetesProviderError


class KubernetesProviderContractTests(unittest.TestCase):
    def test_provider_implements_shared_infrastructure_interface(self):
        provider = KubernetesProvider()
        self.assertEqual(provider.name(), "kubernetes")
        self.assertTrue(callable(provider.status))
        self.assertTrue(callable(provider.list_resources))
        self.assertIsInstance(provider, InfrastructureProvider)

    def test_status_is_explicitly_disconnected_and_not_production_ready(self):
        with patch.dict(os.environ, {"KUBERNETES_ENABLED": "false"}):
            status = KubernetesProvider().status()
        self.assertFalse(status["enabled"])
        self.assertFalse(status["connected"])
        self.assertFalse(status["configuration_present"])
        self.assertFalse(status["production_ready"])
        self.assertFalse(status["write_operations_enabled"])
        self.assertEqual(status["connection_mode"], "not_configured")

    def test_disabled_provider_raises_typed_503(self):
        with patch.dict(os.environ, {"KUBERNETES_ENABLED": "false"}):
            with self.assertRaises(KubernetesProviderError) as caught:
                KubernetesProvider().list_namespaces()
        self.assertEqual(caught.exception.status_code, 503)
        self.assertEqual(caught.exception.code, "integration_disabled")

    def test_enabled_but_unimplemented_provider_raises_typed_501(self):
        with patch.dict(os.environ, {"KUBERNETES_ENABLED": "true"}):
            with self.assertRaises(KubernetesProviderError) as caught:
                KubernetesProvider().list_namespaces()
        self.assertEqual(caught.exception.status_code, 501)
        self.assertEqual(caught.exception.code, "connector_not_implemented")


class KubernetesApiContractTests(unittest.TestCase):
    def setUp(self):
        self.provider = KubernetesProvider()
        app = FastAPI()
        app.include_router(create_kubernetes_router(self.provider))
        self.client = TestClient(app)

    def test_status_and_capabilities_are_available_without_cluster(self):
        with patch.dict(os.environ, {"KUBERNETES_ENABLED": "false"}):
            status = self.client.get("/kubernetes/status")
            capabilities = self.client.get("/kubernetes/capabilities")
        self.assertEqual(status.status_code, 200)
        self.assertEqual(capabilities.status_code, 200)
        self.assertFalse(status.json()["connected"])
        self.assertFalse(capabilities.json()["production_ready"])
        self.assertIn("list_pods", capabilities.json()["planned_read_only"])

    def test_disabled_operations_return_stable_503_error_contract(self):
        with patch.dict(os.environ, {"KUBERNETES_ENABLED": "false"}):
            response = self.client.get("/kubernetes/namespaces/default/pods")
        self.assertEqual(response.status_code, 503)
        detail = response.json()["detail"]
        self.assertEqual(detail["code"], "integration_disabled")
        self.assertFalse(detail["cluster_request_made"])

    def test_enabled_but_unimplemented_operations_return_501_not_fake_data(self):
        with patch.dict(os.environ, {"KUBERNETES_ENABLED": "true"}):
            response = self.client.get("/kubernetes/namespaces/default/pods")
        self.assertEqual(response.status_code, 501)
        detail = response.json()["detail"]
        self.assertEqual(detail["code"], "connector_not_implemented")
        self.assertFalse(detail["cluster_request_made"])

    def test_all_read_only_route_contracts_fail_closed_until_connector_exists(self):
        routes = [
            "/kubernetes/resources",
            "/kubernetes/namespaces",
            "/kubernetes/nodes",
            "/kubernetes/namespaces/default/pods",
            "/kubernetes/namespaces/default/pods/demo/diagnostics",
            "/kubernetes/namespaces/default/pods/demo/metrics",
            "/kubernetes/namespaces/default/pods/demo/logs",
            "/kubernetes/namespaces/default/events",
        ]
        with patch.dict(os.environ, {"KUBERNETES_ENABLED": "true"}):
            for route in routes:
                with self.subTest(route=route):
                    response = self.client.get(route)
                    self.assertEqual(response.status_code, 501)
                    self.assertFalse(response.json()["detail"]["cluster_request_made"])

    def test_log_tail_and_event_limit_are_bounded(self):
        with patch.dict(os.environ, {"KUBERNETES_ENABLED": "true"}):
            logs = self.client.get(
                "/kubernetes/namespaces/default/pods/demo/logs?tail=5000"
            )
            events = self.client.get(
                "/kubernetes/namespaces/default/events?limit=1000"
            )
        self.assertEqual(logs.status_code, 422)
        self.assertEqual(events.status_code, 422)


if __name__ == "__main__":
    unittest.main()
