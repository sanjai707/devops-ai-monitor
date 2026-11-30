"""Experimental read-only Kubernetes API contract.

The router receives the provider instance used by /providers/status, avoiding
separate provider state and making the contract straightforward to test.
"""
from fastapi import APIRouter, HTTPException, Query

from providers.kubernetes_provider import KubernetesProvider, KubernetesProviderError


def create_kubernetes_router(provider: KubernetesProvider) -> APIRouter:
    router = APIRouter(
        prefix="/kubernetes",
        tags=["Kubernetes (experimental, read-only)"],
    )

    def run_provider_operation(operation, *args, **kwargs):
        try:
            return getattr(provider, operation)(*args, **kwargs)
        except KubernetesProviderError as exc:
            raise HTTPException(
                status_code=exc.status_code,
                detail={
                    "provider": "kubernetes",
                    "code": exc.code,
                    "message": str(exc),
                    "production_ready": False,
                    "cluster_request_made": False,
                },
            ) from exc

    @router.get("/status")
    def kubernetes_status():
        return provider.status()

    @router.get("/capabilities")
    def kubernetes_capabilities():
        return {
            "provider": "kubernetes",
            "stage": "api_contract_prepared",
            "production_ready": False,
            "connected": False,
            "implemented": ["status", "capabilities"],
            "planned_read_only": [
                "list_resources", "list_namespaces", "list_nodes", "list_pods",
                "pod_diagnostics", "pod_metrics", "pod_logs", "namespace_events",
                "incident_correlation", "ai_investigation_evidence",
            ],
            "write_operations": [],
            "security_prerequisites": [
                "dedicated read-only ServiceAccount",
                "least-privilege RBAC",
                "verified TLS",
                "explicit cluster selection",
                "bounded API and log timeouts",
                "credential rotation",
                "audit logging",
            ],
            "notes": [
                "Pod metrics require a metrics API such as metrics-server.",
                "No cluster credentials are accepted by this API contract.",
                "No cluster connection is attempted in this milestone.",
            ],
        }

    @router.get("/resources")
    def kubernetes_resources():
        return run_provider_operation("list_resources")

    @router.get("/namespaces")
    def kubernetes_namespaces():
        return run_provider_operation("list_namespaces")

    @router.get("/nodes")
    def kubernetes_nodes():
        return run_provider_operation("list_nodes")

    @router.get("/namespaces/{namespace}/pods")
    def kubernetes_pods(namespace: str):
        return run_provider_operation("list_pods", namespace)

    @router.get("/namespaces/{namespace}/pods/{pod_name}/diagnostics")
    def kubernetes_pod_diagnostics(namespace: str, pod_name: str):
        return run_provider_operation("pod_diagnostics", namespace, pod_name)

    @router.get("/namespaces/{namespace}/pods/{pod_name}/metrics")
    def kubernetes_pod_metrics(namespace: str, pod_name: str):
        return run_provider_operation("pod_metrics", namespace, pod_name)

    @router.get("/namespaces/{namespace}/pods/{pod_name}/logs")
    def kubernetes_pod_logs(
        namespace: str,
        pod_name: str,
        tail: int = Query(default=150, ge=1, le=1000),
    ):
        return run_provider_operation("pod_logs", namespace, pod_name, tail=tail)

    @router.get("/namespaces/{namespace}/events")
    def kubernetes_namespace_events(
        namespace: str,
        limit: int = Query(default=100, ge=1, le=500),
    ):
        return run_provider_operation("namespace_events", namespace, limit=limit)

    return router
