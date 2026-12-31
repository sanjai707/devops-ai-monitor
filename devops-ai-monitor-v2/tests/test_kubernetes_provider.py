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
from evidence_coverage import build_evidence_coverage
from evidence_engine import build_evidence_facts
from providers import (
    KubernetesProvider,
    ProviderCapability,
    ProviderOperationError,
    ProviderState,
)
from providers.kubernetes_provider import (
    _deployment_status_and_health,
    _node_status_and_health,
    _parse_cpu_millicores,
    _parse_memory_bytes,
    _pod_health_status,
    build_kubernetes_evidence_inventory,
)


class FakeHTTPResponse:
    def __init__(self, status_code=200, payload=None, text=None, content=None):
        self.status_code = status_code
        self._payload = payload if payload is not None else {}
        self.text = text if text is not None else ""
        self.content = content if content is not None else self.text.encode("utf-8")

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


def _sample_pod_item(
    name="api-0",
    namespace="apps",
    uid="pod-uid-1",
    labels=None,
    phase="Running",
    ready=True,
    restart_count=2,
):
    metadata = {"name": name, "namespace": namespace}
    if uid is not None:
        metadata["uid"] = uid
    if labels is not None:
        metadata["labels"] = labels
    metadata["annotations"] = {
        "kubectl.kubernetes.io/last-applied-configuration": "SENTINEL_ANNOTATION_SECRET"
    }
    return {
        "metadata": metadata,
        "spec": {
            "nodeName": "node-1",
            "imagePullSecrets": [{"name": "SENTINEL_PULL_SECRET"}],
            "containers": [
                {
                    "name": "api",
                    "env": [{"name": "APP_ENV_KEY", "value": "SENTINEL_ENV_MARKER"}],
                    "envFrom": [{"secretRef": {"name": "SENTINEL_ENVFROM_SECRET"}}],
                    "resources": {
                        "requests": {"cpu": "250m", "memory": "128Mi"},
                        "limits": {"cpu": "1", "memory": "512Mi"},
                    },
                }
            ],
        },
        "status": {
            "phase": phase,
            "startTime": "2026-12-31T05:55:00Z",
            "containerStatuses": [
                {
                    "name": "api",
                    "ready": ready,
                    "restartCount": restart_count,
                    "state": {"running": {"startedAt": "2026-12-31T05:55:10Z"}},
                }
            ],
            "conditions": [
                {"type": "Ready", "status": "True" if ready else "False", "reason": None}
            ],
        },
    }


def _sample_responses():
    return {
        "/version": FakeHTTPResponse(200, {"gitVersion": "v1.31.2"}),
        "/api/v1/namespaces/apps/pods": FakeHTTPResponse(
            200,
            {
                "items": [
                    _sample_pod_item(
                        labels={
                            "app.kubernetes.io/name": "api",
                            "app.kubernetes.io/instance": "shop",
                        }
                    )
                ]
            },
        ),
        "/apis/apps/v1/namespaces/apps/deployments": FakeHTTPResponse(
            200,
            {
                "items": [
                    {
                        "metadata": {
                            "name": "api",
                            "namespace": "apps",
                            "uid": "dep-uid-1",
                            "creationTimestamp": "2026-12-22T00:00:00Z",
                        },
                        "spec": {"replicas": 3},
                        "status": {
                            "readyReplicas": 2,
                            "availableReplicas": 2,
                            "updatedReplicas": 3,
                            "conditions": [{"type": "Available", "status": "True"}],
                        },
                    }
                ]
            },
        ),
        "/api/v1/nodes": FakeHTTPResponse(
            200,
            {
                "items": [
                    {
                        "metadata": {
                            "name": "node-1",
                            "uid": "node-uid-1",
                            "creationTimestamp": "2026-12-20T00:00:00Z",
                        },
                        "spec": {"unschedulable": False},
                        "status": {
                            "conditions": [{"type": "Ready", "status": "True"}],
                            "allocatable": {"cpu": "4", "memory": "8Gi"},
                            "capacity": {"cpu": "4", "memory": "10Gi"},
                            "nodeInfo": {
                                "kubeletVersion": "v1.31.2",
                                "osImage": "Ubuntu",
                                "architecture": "amd64",
                            },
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
                        "firstTimestamp": "2026-12-31T05:56:00Z",
                        "lastTimestamp": "2026-12-31T05:59:00Z",
                        "involvedObject": {
                            "kind": "Pod",
                            "name": "api-0",
                            "namespace": "apps",
                            "uid": "pod-uid-1",
                        },
                    }
                ]
            },
        ),
        "/api/v1/namespaces/apps/pods/api-0": FakeHTTPResponse(
            200,
            _sample_pod_item(
                labels={
                    "app.kubernetes.io/name": "api",
                    "app.kubernetes.io/instance": "shop",
                }
            ),
        ),
        "/apis/apps/v1/namespaces/apps/deployments/api": FakeHTTPResponse(
            200,
            {
                "metadata": {
                    "name": "api",
                    "namespace": "apps",
                    "uid": "dep-uid-1",
                    "creationTimestamp": "2026-12-22T00:00:00Z",
                },
                "spec": {"replicas": 3},
                "status": {
                    "readyReplicas": 2,
                    "availableReplicas": 2,
                    "updatedReplicas": 3,
                },
            },
        ),
        "/api/v1/nodes/node-1": FakeHTTPResponse(
            200,
            {
                "metadata": {
                    "name": "node-1",
                    "uid": "node-uid-1",
                    "creationTimestamp": "2026-12-20T00:00:00Z",
                },
                "spec": {"unschedulable": False},
                "status": {
                    "conditions": [{"type": "Ready", "status": "True"}],
                    "allocatable": {"cpu": "4000m", "memory": "8Gi"},
                    "capacity": {"cpu": "4", "memory": "10Gi"},
                    "nodeInfo": {"kubeletVersion": "v1.31.2", "architecture": "amd64"},
                },
            },
        ),
    }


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
            self.assertEqual(status["capability_details"]["metrics"], "unavailable")
            self.assertEqual(status["capability_details"]["logs"], "unavailable")
            self.assertNotIn(ProviderCapability.METRICS.value, status["capabilities"])
            self.assertNotIn(ProviderCapability.LOGS.value, status["capabilities"])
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
        provider = KubernetesProvider(
            http_client_factory=lambda **kw: FakeHTTPClient(responses=_sample_responses(), calls=calls)
        )
        with patch.dict(os.environ, _k8s_env(), clear=False):
            status = provider.status()
            self.assertEqual(status["state"], ProviderState.HEALTHY.value)
            self.assertTrue(status["connected"])
            self.assertTrue(provider.health()["healthy"])

            resources = provider.list_resources(
                {"namespace": "apps", "resource_types": ["pod", "deployment", "node"], "limit": 50}
            )
            self.assertEqual(len(resources), 3)
            self.assertEqual(resources[0]["identity"]["cluster_id"], "prod-cluster")
            self.assertEqual(resources[0]["resource_identity"]["namespace"], "apps")
            self.assertIn("stable_key", resources[0])
            self.assertEqual(resources[0]["identity_basis"], "label")
            self.assertEqual(resources[0]["metadata"]["health_status"], "healthy")
            self.assertEqual(resources[1]["status"], "degraded")
            self.assertEqual(resources[1]["metadata"]["health_status"], "degraded")
            self.assertEqual(resources[2]["status"], "ready")
            self.assertEqual(resources[2]["metadata"]["health_status"], "healthy")

            pod = provider.get_resource("apps/api-0")
            self.assertEqual(pod["name"], "apps/api-0")
            dep = provider.get_resource("deployment:apps/api")
            self.assertEqual(dep["resource_type"], "deployment")
            node = provider.get_resource("node:node-1")
            self.assertEqual(node["resource_type"], "node")

            events = provider.get_events(resource_id="apps/api-0")
            self.assertEqual(len(events), 1)
            self.assertEqual(events[0]["provider"], "kubernetes")
            self.assertEqual(events[0]["first_seen"], "2026-12-31T05:56:00Z")
            self.assertEqual(events[0]["last_seen"], "2026-12-31T05:59:00Z")
            self.assertEqual(events[0]["involved_object"]["uid"], "pod-uid-1")
            self.assertNotIn("secret-event-token", events[0]["message"])
            self.assertIn("[REDACTED]", events[0]["message"])

            with self.assertRaises(ProviderOperationError) as logs_err:
                provider.get_logs("apps/api-0")
            self.assertEqual(logs_err.exception.code, "unsupported_capability")

        self.assertTrue(all(call["method"] == "GET" for call in calls))

    def test_stable_identity_survives_recreate_and_isolates_peers_and_scopes(self):
        labels = {"app.kubernetes.io/name": "api", "app.kubernetes.io/instance": "shop"}
        provider = KubernetesProvider()
        with patch.dict(os.environ, _k8s_env(KUBERNETES_CLUSTER_ID=""), clear=False):
            with patch.dict(os.environ, {"KUBERNETES_CONTEXT": "ctx-alpha"}, clear=False):
                pod_old = provider._normalize_pod_item(
                    _sample_pod_item(name="api-0", namespace="apps", uid="uid-old", labels=labels)
                )
                pod_recreated = provider._normalize_pod_item(
                    _sample_pod_item(name="api-0", namespace="apps", uid="uid-new", labels=labels)
                )
                pod_no_uid = provider._normalize_pod_item(
                    _sample_pod_item(name="api-0", namespace="apps", uid=None, labels=labels)
                )
                pod_peer = provider._normalize_pod_item(
                    _sample_pod_item(name="api-1", namespace="apps", uid="uid-peer", labels=labels)
                )
                pod_other_ns = provider._normalize_pod_item(
                    _sample_pod_item(name="api-0", namespace="payments", uid="uid-other", labels=labels)
                )

        self.assertEqual(pod_old["stable"].cluster_id, "ctx-alpha")
        self.assertFalse(pod_old["record"]["uid_fallback"])
        self.assertTrue(pod_no_uid["record"]["uid_fallback"])
        self.assertEqual(pod_no_uid["stable"].native_id, "apps/api-0")
        self.assertEqual(pod_old["stable"].stable_key, pod_recreated["stable"].stable_key)
        self.assertEqual(pod_old["stable"].stable_key, pod_no_uid["stable"].stable_key)
        self.assertNotEqual(pod_old["stable"].stable_key, pod_peer["stable"].stable_key)
        self.assertNotEqual(pod_old["stable"].stable_key, pod_other_ns["stable"].stable_key)

    def test_health_and_quantity_mapping_helpers(self):
        self.assertEqual(_parse_cpu_millicores("500m"), 500)
        self.assertEqual(_parse_cpu_millicores("1.5"), 1500)
        self.assertEqual(_parse_cpu_millicores("bad"), None)
        self.assertEqual(_parse_memory_bytes("128Mi"), 128 * 1024 ** 2)
        self.assertEqual(_parse_memory_bytes("1Gi"), 1024 ** 3)
        self.assertEqual(_parse_memory_bytes("unknown"), None)

        self.assertEqual(
            _pod_health_status("Running", 2, 2, [{"type": "Ready", "status": "True"}], []),
            "healthy",
        )
        self.assertEqual(
            _pod_health_status("Running", 1, 2, [{"type": "Ready", "status": "False"}], []),
            "degraded",
        )
        self.assertEqual(
            _pod_health_status(
                "Running",
                0,
                1,
                [{"type": "Ready", "status": "False"}],
                [{"reason": "CrashLoopBackOff"}],
            ),
            "unhealthy",
        )
        self.assertEqual(_pod_health_status("Pending", 0, 1, [], []), "pending")
        self.assertEqual(_pod_health_status("Succeeded", 0, 1, [], []), "completed")
        self.assertEqual(_pod_health_status("Failed", 0, 1, [], []), "unhealthy")

        self.assertEqual(_deployment_status_and_health(3, 3, 3), ("ready", "healthy"))
        self.assertEqual(_deployment_status_and_health(3, 2, 1), ("degraded", "degraded"))
        self.assertEqual(_deployment_status_and_health(3, 0, 0), ("degraded", "unhealthy"))
        self.assertEqual(_deployment_status_and_health(0, 0, 0), ("scaled_to_zero", "scaled_to_zero"))

        self.assertEqual(_node_status_and_health("True", False), ("ready", "healthy"))
        self.assertEqual(_node_status_and_health("True", True), ("ready", "degraded"))
        self.assertEqual(_node_status_and_health("False", False), ("not_ready", "unhealthy"))
        self.assertEqual(_node_status_and_health("Unknown", False), ("unknown", "unknown"))

    def test_diagnostics_honest_metrics_and_evidence_coverage(self):
        provider = KubernetesProvider(
            http_client_factory=lambda **kw: FakeHTTPClient(responses=_sample_responses())
        )
        with patch.dict(os.environ, _k8s_env(), clear=False):
            diag = provider.collect_diagnostics("apps/api-0")
            self.assertEqual(diag["provider"], "kubernetes")
            self.assertEqual(diag["health_status"], "healthy")
            self.assertEqual(diag["restart_count"], 2)
            self.assertEqual(diag["resource_identity"]["namespace"], "apps")

            metrics = provider.get_metrics("apps/api-0")
            self.assertEqual(metrics["metrics_source"], "kubernetes_spec_status_only")
            self.assertFalse(metrics["metrics_server_available"])
            self.assertEqual(metrics["availability"], "partial")
            self.assertIsNone(metrics["cpu_percent"])
            self.assertIsNone(metrics["memory_usage_bytes"])
            self.assertIsNone(metrics["memory_percent"])
            self.assertEqual(metrics["resource_requests"]["cpu_millicores"], 250)
            self.assertEqual(metrics["resource_limits"]["cpu_millicores"], 1000)
            self.assertEqual(metrics["memory_limit_bytes"], 512 * 1024 ** 2)

            dep_metrics = provider.get_metrics("deployment:apps/api")
            self.assertEqual(dep_metrics["replicas"], 3)
            self.assertEqual(dep_metrics["available_replicas"], 2)
            self.assertIsNone(dep_metrics["cpu_percent"])

            node_metrics = provider.get_metrics("node:node-1")
            self.assertEqual(node_metrics["allocatable"]["cpu_millicores"], 4000)
            self.assertIsNone(node_metrics["cpu_percent"])

            events = provider.get_events("apps/api-0")
            inventory = build_kubernetes_evidence_inventory(
                resource_id="apps/api-0",
                diagnostics=diag,
                events=events,
                metrics=metrics,
                collection_timestamp="2026-12-31T06:00:00Z",
            )
            coverage = build_evidence_coverage(
                inventory,
                reference_time="2026-12-31T06:00:00Z",
                provider="kubernetes",
                provider_capabilities=provider.capabilities(),
            )
            by_src = {s["source_type"]: s for s in coverage["sources"]}
            self.assertEqual(by_src["inspection"]["state"], "collected")
            self.assertEqual(by_src["kubernetes_event"]["state"], "collected")
            self.assertEqual(by_src["docker_event"]["state"], "not_applicable")
            self.assertEqual(by_src["metric"]["state"], "not_supported")
            self.assertEqual(by_src["log"]["state"], "not_supported")

            facts = build_evidence_facts(inventory)
            fact_fields = {(f["source_type"], f["field"]) for f in facts}
            self.assertIn(("inspection", "health_status"), fact_fields)
            self.assertIn(("kubernetes_event", "reason"), fact_fields)
            self.assertIn(("kubernetes_event", "count"), fact_fields)

    def test_event_window_and_redaction_before_truncation(self):
        long_prefix = "x" * 485
        responses = {
            "/api/v1/namespaces/apps/events": FakeHTTPResponse(
                200,
                {
                    "items": [
                        {
                            "metadata": {"name": "evt-old", "namespace": "apps"},
                            "type": "Normal",
                            "reason": "Scheduled",
                            "message": "old event outside window",
                            "eventTime": "2026-12-31T04:00:00Z",
                            "involvedObject": {"kind": "Pod", "name": "api-0"},
                        },
                        {
                            "metadata": {"name": "evt-new", "namespace": "apps"},
                            "type": "Warning",
                            "reason": "Failed",
                            "message": f"{long_prefix} Authorization: Bearer mock-boundary-marker",
                            "eventTime": "2026-12-31T05:59:00Z",
                            "involvedObject": {"kind": "Pod", "name": "api-0"},
                        },
                    ]
                },
            )
        }
        provider = KubernetesProvider(
            http_client_factory=lambda **kw: FakeHTTPClient(responses=responses)
        )
        with patch.dict(os.environ, _k8s_env(), clear=False):
            events = provider.get_events(
                resource_id="apps/api-0",
                window={"limit": 10, "since": "2026-12-31T05:00:00Z"},
            )
        self.assertEqual(len(events), 1)
        self.assertTrue(events[0]["message_truncated"])
        self.assertLessEqual(len(events[0]["message"]), 500)
        self.assertNotIn("mock-boundary-marker", events[0]["message"])

    def test_read_only_allowlist_and_no_secret_or_env_leakage(self):
        calls = []
        provider = KubernetesProvider(
            http_client_factory=lambda **kw: FakeHTTPClient(responses=_sample_responses(), calls=calls)
        )
        with patch.dict(os.environ, _k8s_env(), clear=False):
            for forbidden in (
                "/api/v1/secrets",
                "/api/v1/namespaces/apps/secrets",
                "/api/v1/namespaces/apps/configmaps",
                "/api/v1/namespaces/apps/pods/api-0/exec",
                "/api/v1/namespaces/apps/pods/api-0/portforward",
                "/api/v1/namespaces/apps/pods/api-0/log",
            ):
                with self.assertRaises(ProviderOperationError) as err:
                    provider._get_json(forbidden, operation="forbidden_test")
                self.assertEqual(err.exception.code, "forbidden_read_path")
                self.assertEqual(err.exception.status_code, 403)
        self.assertEqual(calls, [])

        # Confirm env, envFrom, imagePullSecrets, and annotations never surface in any output.
        with patch.dict(os.environ, _k8s_env(), clear=False):
            outputs = [
                provider.list_pods(namespace="apps"),
                provider.list_resources({"namespace": "apps", "resource_types": ["pod"]}),
                provider.get_resource("apps/api-0"),
                provider.collect_diagnostics("apps/api-0"),
                provider.get_metrics("apps/api-0"),
            ]
        serialized = str(outputs)
        for sentinel in (
            "SENTINEL_ENV_MARKER",
            "SENTINEL_ENVFROM_SECRET",
            "SENTINEL_PULL_SECRET",
            "SENTINEL_ANNOTATION_SECRET",
        ):
            self.assertNotIn(sentinel, serialized)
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

            with self.assertRaises(ProviderOperationError) as kind_err:
                provider.get_resource("secret:apps/my-secret")
            self.assertEqual(kind_err.exception.status_code, 400)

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
                        self.assertEqual(
                            client.get("/providers/kubernetes/resources").status_code, 401
                        )
                        hdr = {"X-API-Key": "k8s-route-key"}
                        status_resp = client.get("/providers/status", headers=hdr)
                        self.assertEqual(status_resp.status_code, 200)
                        k8s_entry = next(
                            p for p in status_resp.json()["providers"]
                            if p["provider"] == "kubernetes"
                        )
                        self.assertEqual(k8s_entry["state"], "disabled")
                        self.assertEqual(k8s_entry["capability_details"]["metrics"], "unavailable")

                        for route in (
                            "/providers/kubernetes/pods",
                            "/providers/kubernetes/deployments",
                            "/providers/kubernetes/nodes",
                            "/providers/kubernetes/events",
                            "/providers/kubernetes/resources",
                            "/providers/kubernetes/diagnostics?resource_id=apps/api-0",
                            "/providers/kubernetes/metrics?resource_id=apps/api-0",
                        ):
                            resp = client.get(route, headers=hdr)
                            self.assertEqual(resp.status_code, 503, route)
                        self.assertEqual(
                            client.get("/providers/kubernetes/logs?resource_id=apps/api-0", headers=hdr).status_code,
                            501,
                        )
            finally:
                sys.modules.pop("main", None)
                if previous_main is not None:
                    sys.modules["main"] = previous_main

    def test_pod_metrics_fresh_stale_and_error_fallbacks(self):
        from datetime import datetime, timedelta, timezone

        now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        stale_iso = (datetime.now(timezone.utc) - timedelta(seconds=600)).strftime("%Y-%m-%dT%H:%M:%SZ")

        def _pm_responses(ts_iso, pm_status=200):
            resps = _sample_responses()
            resps["/apis/metrics.k8s.io/v1beta1/namespaces/apps/pods/api-0"] = FakeHTTPResponse(
                pm_status,
                {
                    "kind": "PodMetrics",
                    "timestamp": ts_iso,
                    "window": "15s",
                    "containers": [
                        {"name": "api", "usage": {"cpu": "250000000n", "memory": "128Mi"}}
                    ],
                },
            )
            return resps

        env = _k8s_env(KUBERNETES_METRICS_ENABLED="true", KUBERNETES_METRICS_STALE_SECONDS="120")

        # Fresh PodMetrics
        fresh_provider = KubernetesProvider(
            http_client_factory=lambda **kw: FakeHTTPClient(responses=_pm_responses(now_iso))
        )
        with patch.dict(os.environ, env, clear=False):
            self.assertIn(ProviderCapability.METRICS.value, fresh_provider.capabilities())
            m = fresh_provider.get_metrics("apps/api-0")
            self.assertTrue(m["metrics_server_available"])
            self.assertFalse(m["metrics_stale"])
            self.assertEqual(m["availability"], "collected")
            self.assertEqual(m["metrics_source"], "kubernetes_metrics_server")
            self.assertEqual(m["cpu_nanocores"], 250_000_000)
            self.assertEqual(m["cpu_millicores"], 250.0)
            self.assertEqual(m["cpu_percent"], 25.0)
            self.assertEqual(m["memory_usage_bytes"], 128 * 1024 ** 2)
            self.assertEqual(m["memory_percent"], 25.0)
            inv = build_kubernetes_evidence_inventory(
                resource_id="apps/api-0",
                metrics=m,
                collection_timestamp=now_iso,
            )
            cov = build_evidence_coverage(
                inv,
                reference_time=now_iso,
                provider="kubernetes",
                provider_capabilities=fresh_provider.capabilities(),
            )
            by_src = {s["source_type"]: s for s in cov["sources"]}
            self.assertEqual(by_src["metric"]["state"], "collected")

        # Stale PodMetrics
        stale_provider = KubernetesProvider(
            http_client_factory=lambda **kw: FakeHTTPClient(responses=_pm_responses(stale_iso))
        )
        with patch.dict(os.environ, env, clear=False):
            sm = stale_provider.get_metrics("apps/api-0")
            self.assertTrue(sm["metrics_server_available"])
            self.assertTrue(sm["metrics_stale"])
            self.assertEqual(sm["availability"], "stale")
            inv_stale = build_kubernetes_evidence_inventory(
                resource_id="apps/api-0",
                metrics=sm,
                collection_timestamp=now_iso,
            )
            cov_stale = build_evidence_coverage(
                inv_stale,
                reference_time=now_iso,
                provider="kubernetes",
                provider_capabilities=stale_provider.capabilities(),
            )
            by_src = {s["source_type"]: s for s in cov_stale["sources"]}
            self.assertEqual(by_src["metric"]["state"], "stale")

        # Forbidden / absent metrics-server falls back honestly without fabricated usage
        for err_status, expected_code in ((403, "unauthorized"), (404, "not_found")):
            err_provider = KubernetesProvider(
                http_client_factory=lambda st=err_status, **kw: FakeHTTPClient(responses=_pm_responses(now_iso, pm_status=st))
            )
            with patch.dict(os.environ, env, clear=False):
                em = err_provider.get_metrics("apps/api-0")
                self.assertFalse(em["metrics_server_available"])
                self.assertEqual(em["metrics_server_error"], expected_code)
                self.assertEqual(em["availability"], "partial")
                self.assertIsNone(em["cpu_percent"])
                self.assertIsNone(em["memory_usage_bytes"])
                self.assertIsNone(em["memory_percent"])
                inv_err = build_kubernetes_evidence_inventory(
                    resource_id="apps/api-0",
                    metrics=em,
                    collection_timestamp=now_iso,
                )
                cov_err = build_evidence_coverage(
                    inv_err,
                    reference_time=now_iso,
                    provider="kubernetes",
                    provider_capabilities=err_provider.capabilities(),
                )
                by_src = {s["source_type"]: s for s in cov_err["sources"]}
                self.assertEqual(by_src["metric"]["state"], "unavailable")

    def test_pod_logs_opt_in_bounded_redacted_and_allowlist_gated(self):
        long_lines = "\n".join(
            f"2026-12-31T06:00:{i:02d}Z line={i} Authorization: Bearer mock-phase9d-log-marker"
            for i in range(1, 15)
        )
        resps = _sample_responses()
        resps["/api/v1/namespaces/apps/pods/api-0/log"] = FakeHTTPResponse(200, text=long_lines)
        calls = []
        provider = KubernetesProvider(
            http_client_factory=lambda **kw: FakeHTTPClient(responses=resps, calls=calls)
        )

        # Disabled by default: raises unsupported and path blocked
        with patch.dict(os.environ, _k8s_env(KUBERNETES_LOGS_ENABLED="false"), clear=False):
            self.assertNotIn(ProviderCapability.LOGS.value, provider.capabilities())
            with self.assertRaises(ProviderOperationError) as err:
                provider.get_logs("apps/api-0")
            self.assertEqual(err.exception.code, "unsupported_capability")
            with self.assertRaises(ProviderOperationError) as path_err:
                provider._get_text("/api/v1/namespaces/apps/pods/api-0/log", operation="log_blocked")
            self.assertEqual(path_err.exception.code, "forbidden_read_path")

        # Opt-in enabled: redacts secrets, enforces tail and byte caps, flags truncation
        with patch.dict(os.environ, _k8s_env(KUBERNETES_LOGS_ENABLED="true"), clear=False):
            self.assertIn(ProviderCapability.LOGS.value, provider.capabilities())
            logs_tail = provider.get_logs("apps/api-0", {"tail": 5, "max_bytes": 20_000})
            self.assertTrue(logs_tail["redacted"])
            self.assertTrue(logs_tail["truncated"])
            self.assertEqual(logs_tail["line_count"], 5)
            self.assertNotIn("mock-phase9d-log-marker", logs_tail["logs"])
            self.assertIn("[REDACTED]", logs_tail["logs"])
            log_call = next(c for c in calls if c["url"].endswith("/pods/api-0/log"))
            self.assertIn("text/plain", log_call["headers"]["Accept"])
            self.assertIn("*/*", log_call["headers"]["Accept"])

            logs_bytes = provider.get_logs("apps/api-0", {"tail": 50, "max_bytes": 100})
            self.assertTrue(logs_bytes["truncated"])
            self.assertLessEqual(logs_bytes["byte_count"], 100)
            self.assertNotIn("mock-phase9d-log-marker", logs_bytes["logs"])

            # Non-pod rejected
            with self.assertRaises(ProviderOperationError) as kind_err:
                provider.get_logs("deployment:apps/api")
            self.assertEqual(kind_err.exception.status_code, 400)

            # Secrets remain blocked even when logs & metrics are enabled
            with patch.dict(os.environ, {"KUBERNETES_METRICS_ENABLED": "true"}, clear=False):
                with self.assertRaises(ProviderOperationError) as sec_err:
                    provider._get_json("/api/v1/namespaces/apps/secrets", operation="sec_blocked")
                self.assertEqual(sec_err.exception.code, "forbidden_read_path")

            inv = build_kubernetes_evidence_inventory(
                resource_id="apps/api-0",
                logs=logs_tail,
                collection_timestamp="2026-12-31T06:00:20Z",
            )
            cov = build_evidence_coverage(
                inv,
                reference_time="2026-12-31T06:00:20Z",
                provider="kubernetes",
                provider_capabilities=provider.capabilities(),
            )
            by_src = {s["source_type"]: s for s in cov["sources"]}
            self.assertEqual(by_src["log"]["state"], "partial")

        self.assertTrue(all(call["method"] == "GET" for call in calls))


if __name__ == "__main__":
    unittest.main()
