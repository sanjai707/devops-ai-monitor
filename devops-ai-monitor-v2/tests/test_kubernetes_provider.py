import importlib
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import httpx
from fastapi.testclient import TestClient

import database as database_module
from database import IncidentDatabase
from providers import KubernetesProvider, ProviderOperationError, ProviderState


class FakeHTTPResponse:
    def __init__(self, status_code=200, payload=None):
        self.status_code = status_code
        self._payload = payload if payload is not None else {}

    def json(self):
        return self._payload


class FakeHTTPClient:
    def __init__(self, responses=None, error=None, calls=None):
        self.responses = responses or {}
        self.error = error
        self.calls = calls if calls is not None else []

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def get(self, url, headers=None, params=None):
        self.calls.append({"method": "GET", "url": url, "headers": headers, "params": params})
        if self.error is not None:
            raise self.error
        for suffix, response in self.responses.items():
            if url.endswith(suffix):
                return response
        return FakeHTTPResponse(404, {"message": "not found"})


def _k8s_env(**overrides):
    env = {
        "KUBERNETES_ENABLED": "true",
        "KUBERNETES_API_SERVER": "https://k8s.example.local:6443",
        "KUBERNETES_BEARER_TOKEN": "mock-k8s-token-never-leak",
        "KUBERNETES_VERIFY_TLS": "true",
        "KUBERNETES_CLUSTER_ID": "prod-cluster",
        "ORGANIZATION_ID": "acme",
        "ENVIRONMENT_ID": "staging",
    }
    env.update(overrides)
    return env


class KubernetesProviderTests(unittest.TestCase):
    def test_disabled_by_default_returns_disabled_without_http_calls(self):
        calls = []
        provider = KubernetesProvider(
            http_client_factory=lambda **kw: FakeHTTPClient(calls=calls)
        )
        with patch.dict(os.environ, {"KUBERNETES_ENABLED": "false"}, clear=False):
            status = provider.status()
            self.assertEqual(status["state"], ProviderState.DISABLED.value)
            self.assertFalse(status["enabled"])
            self.assertFalse(status["connected"])
            with self.assertRaises(ProviderOperationError) as err:
                provider.list_pods()
            self.assertEqual(err.exception.code, "provider_disabled")
            self.assertEqual(err.exception.status_code, 503)
        self.assertEqual(calls, [])

    def test_misconfigured_when_enabled_without_server_or_token(self):
        provider = KubernetesProvider()
        with patch.dict(
            os.environ,
            {
                "KUBERNETES_ENABLED": "true",
                "KUBERNETES_API_SERVER": "",
                "KUBERNETES_SERVICE_HOST": "",
                "KUBERNETES_BEARER_TOKEN": "",
                "KUBERNETES_BEARER_TOKEN_FILE": "/nonexistent/token/path",
            },
            clear=False,
        ):
            status = provider.status()
            self.assertEqual(status["state"], ProviderState.MISCONFIGURED.value)
            self.assertEqual(status["error"], "configuration_missing")

    def test_status_handles_unauthorized_and_unreachable_without_leaking_token(self):
        unauth_client = lambda **kw: FakeHTTPClient(
            responses={"/version": FakeHTTPResponse(403, {"message": "forbidden"})}
        )
        provider_unauth = KubernetesProvider(http_client_factory=unauth_client)
        with patch.dict(os.environ, _k8s_env(), clear=False):
            status = provider_unauth.status()
            self.assertEqual(status["state"], ProviderState.UNAUTHORIZED.value)
            self.assertNotIn("mock-k8s-token-never-leak", str(status))

        down_client = lambda **kw: FakeHTTPClient(
            error=httpx.ConnectError("mock-k8s-token-never-leak unreachable")
        )
        provider_down = KubernetesProvider(http_client_factory=down_client)
        with patch.dict(os.environ, _k8s_env(), clear=False):
            status = provider_down.status()
            self.assertEqual(status["state"], ProviderState.UNREACHABLE.value)
            self.assertEqual(status["error"], "provider_unreachable")
            self.assertNotIn("mock-k8s-token-never-leak", str(status))

    def test_read_only_inventory_pods_deployments_nodes_and_redacted_events(self):
        calls = []
        responses = {
            "/version": FakeHTTPResponse(200, {"gitVersion": "v1.31.2"}),
            "/api/v1/namespaces/apps/pods": FakeHTTPResponse(
                200,
                {
                    "items": [
                        {
                            "metadata": {"name": "api-0", "namespace": "apps", "uid": "pod-uid-1"},
                            "spec": {"nodeName": "node-1", "containers": [{"name": "api"}]},
                            "status": {
                                "phase": "Running",
                                "startTime": "2026-12-22T00:00:00Z",
                                "containerStatuses": [{"ready": True, "restartCount": 2}],
                                "conditions": [{"type": "Ready", "status": "True"}],
                            },
                        }
                    ]
                },
            ),
            "/apis/apps/v1/namespaces/apps/deployments": FakeHTTPResponse(
                200,
                {
                    "items": [
                        {
                            "metadata": {"name": "api", "namespace": "apps", "uid": "dep-uid-1", "creationTimestamp": "2026-12-22T00:00:00Z"},
                            "spec": {"replicas": 3},
                            "status": {"readyReplicas": 2, "availableReplicas": 2, "updatedReplicas": 3},
                        }
                    ]
                },
            ),
            "/api/v1/nodes": FakeHTTPResponse(
                200,
                {
                    "items": [
                        {
                            "metadata": {"name": "node-1", "uid": "node-uid-1", "creationTimestamp": "2026-12-20T00:00:00Z"},
                            "spec": {"unschedulable": False},
                            "status": {
                                "conditions": [{"type": "Ready", "status": "True"}],
                                "nodeInfo": {"kubeletVersion": "v1.31.2", "osImage": "Ubuntu", "architecture": "amd64"},
                            },
                        }
                    ]
                },
            ),
            "/api/v1/namespaces/apps/events": FakeHTTPResponse(
                200,
                {
                    "items": [
                        {
                            "metadata": {"name": "evt-1", "namespace": "apps"},
                            "type": "Warning",
                            "reason": "BackOff",
                            "message": "Back-off restarting Authorization: Bearer secret-event-token",
                            "count": 4,
                            "involvedObject": {"kind": "Pod", "name": "api-0", "namespace": "apps"},
                        }
                    ]
                },
            ),
            "/api/v1/namespaces/apps/pods/api-0": FakeHTTPResponse(
                200,
                {
                    "metadata": {"name": "api-0", "namespace": "apps", "uid": "pod-uid-1"},
                    "spec": {"nodeName": "node-1"},
                    "status": {"phase": "Running", "startTime": "2026-12-22T00:00:00Z"},
                },
            ),
        }
        provider = KubernetesProvider(
            http_client_factory=lambda **kw: FakeHTTPClient(responses=responses, calls=calls)
        )
        with patch.dict(os.environ, _k8s_env(), clear=False):
            status = provider.status()
            self.assertEqual(status["state"], ProviderState.HEALTHY.value)
            self.assertTrue(status["connected"])

            resources = provider.list_resources(
                {"namespace": "apps", "resource_types": ["pod", "deployment", "node"], "limit": 50}
            )
            self.assertEqual(len(resources), 3)
            self.assertEqual(resources[0]["identity"]["cluster_id"], "prod-cluster")
            self.assertEqual(resources[1]["status"], "degraded")
            self.assertEqual(resources[2]["status"], "ready")

            pod = provider.get_resource("apps/api-0")
            self.assertEqual(pod["name"], "apps/api-0")

            events = provider.get_events(resource_id="apps/api-0")
            self.assertEqual(len(events), 1)
            self.assertNotIn("secret-event-token", events[0]["message"])
            self.assertIn("[REDACTED]", events[0]["message"])

        self.assertTrue(all(call["method"] == "GET" for call in calls))

    def test_rejects_invalid_namespace_and_resource_names(self):
        provider = KubernetesProvider()
        with patch.dict(os.environ, _k8s_env(), clear=False):
            with self.assertRaises(ProviderOperationError) as ns_err:
                provider.list_pods(namespace="../kube-system")
            self.assertEqual(ns_err.exception.status_code, 400)

            with self.assertRaises(ProviderOperationError) as name_err:
                provider.get_resource("apps/INVALID_NAME!")
            self.assertEqual(name_err.exception.status_code, 400)

    def test_api_routes_enforce_auth_and_graceful_disabled_state(self):
        with tempfile.TemporaryDirectory() as directory:
            db = IncidentDatabase(str(Path(directory) / "k8s-api.db"))
            previous_main = sys.modules.pop("main", None)
            env = {
                "APP_ENV": "local",
                "API_KEY": "k8s-route-key",
                "KUBERNETES_ENABLED": "false",
                "RATE_LIMIT_ENABLED": "false",
            }
            try:
                with patch.object(database_module, "IncidentDatabase", return_value=db):
                    with patch.dict(os.environ, env, clear=False):
                        main_module = importlib.import_module("main")
                        client = TestClient(main_module.app)

                        self.assertEqual(
                            client.get("/providers/kubernetes/pods").status_code, 401
                        )
                        hdr = {"X-API-Key": "k8s-route-key"}
                        status_resp = client.get("/providers/status", headers=hdr)
                        self.assertEqual(status_resp.status_code, 200)
                        k8s_entry = next(
                            p for p in status_resp.json()["providers"]
                            if p["provider"] == "kubernetes"
                        )
                        self.assertEqual(k8s_entry["state"], "disabled")

                        for route in (
                            "/providers/kubernetes/pods",
                            "/providers/kubernetes/deployments",
                            "/providers/kubernetes/nodes",
                            "/providers/kubernetes/events",
                        ):
                            resp = client.get(route, headers=hdr)
                            self.assertEqual(resp.status_code, 503, route)
            finally:
                sys.modules.pop("main", None)
                if previous_main is not None:
                    sys.modules["main"] = previous_main


if __name__ == "__main__":
    unittest.main()
