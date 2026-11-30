import os
import unittest
from unittest.mock import patch

from fastapi import FastAPI
from fastapi.testclient import TestClient

from kubernetes_api import router


class KubernetesApiContractTests(unittest.TestCase):
    def setUp(self):
        app = FastAPI()
        app.include_router(router)
        self.client = TestClient(app)

    def test_status_reports_prepared_but_not_connected(self):
        with patch.dict(os.environ, {"KUBERNETES_ENABLED": "false"}):
            response = self.client.get("/kubernetes/status")
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(data["integration_stage"], "contract_prepared")
        self.assertFalse(data["enabled"])
        self.assertFalse(data["connected"])
        self.assertFalse(data["production_ready"])
        self.assertFalse(data["write_operations_enabled"])

    def test_capabilities_list_docker_parity_read_only_surface(self):
        response = self.client.get("/kubernetes/capabilities")
        self.assertEqual(response.status_code, 200)
        planned = response.json()["planned_read_only"]
        for item in (
            "list_namespaces", "list_nodes", "list_pods",
            "pod_diagnostics", "pod_metrics", "pod_logs", "namespace_events",
        ):
            self.assertIn(item, planned)

    def test_operations_are_503_when_feature_disabled(self):
        with patch.dict(os.environ, {"KUBERNETES_ENABLED": "false"}):
            response = self.client.get("/kubernetes/namespaces/default/pods")
        self.assertEqual(response.status_code, 503)
        self.assertFalse(response.json()["detail"]["cluster_request_made"])

    def test_enabled_flag_does_not_claim_a_live_cluster_or_fake_results(self):
        with patch.dict(os.environ, {"KUBERNETES_ENABLED": "true"}):
            status = self.client.get("/kubernetes/status")
            response = self.client.get("/kubernetes/namespaces/default/pods")
        self.assertEqual(status.status_code, 200)
        self.assertTrue(status.json()["enabled"])
        self.assertFalse(status.json()["connected"])
        self.assertEqual(response.status_code, 501)
        self.assertEqual(response.json()["detail"]["code"], "adapter_not_implemented")
        self.assertFalse(response.json()["detail"]["cluster_request_made"])

    def test_log_tail_is_bounded(self):
        with patch.dict(os.environ, {"KUBERNETES_ENABLED": "true"}):
            response = self.client.get(
                "/kubernetes/namespaces/default/pods/demo/logs?tail=5000"
            )
        self.assertEqual(response.status_code, 422)


if __name__ == "__main__":
    unittest.main()
