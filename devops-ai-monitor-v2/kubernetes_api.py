"""Kubernetes API surface prepared for future read-only cluster integration."""
from fastapi import APIRouter, HTTPException, Query

from providers.kubernetes_provider import KubernetesNotConfigured, KubernetesProvider

router = APIRouter(prefix="/kubernetes", tags=["Kubernetes (experimental)"])
provider = KubernetesProvider()


def _run(operation, *args, **kwargs):
    try:
        return getattr(provider, operation)(*args, **kwargs)
    except KubernetesNotConfigured as exc:
        status_code = 503 if "disabled" in str(exc).lower() else 501
        raise HTTPException(
            status_code=status_code,
            detail={
                "provider": "kubernetes",
                "code": "integration_disabled" if status_code == 503 else "adapter_not_implemented",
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
        "stage": "contract_prepared",
        "production_ready": False,
        "connected": False,
        "implemented": ["status"],
        "planned_read_only": [
            "list_namespaces", "list_nodes", "list_pods",
            "pod_diagnostics", "pod_metrics", "pod_logs", "namespace_events",
            "pod_log_analysis", "incident_correlation",
        ],
        "write_operations": [],
        "security_prerequisites": [
            "dedicated read-only ServiceAccount",
            "least-privilege RBAC",
            "TLS certificate verification",
            "explicit cluster selection",
            "bounded request timeouts",
            "credential rotation and audit logging",
        ],
    }


@router.get("/resources")
def kubernetes_resources():
    return _run("list_resources")


@router.get("/namespaces")
def kubernetes_namespaces():
    return _run("list_namespaces")


@router.get("/nodes")
def kubernetes_nodes():
    return _run("list_nodes")


@router.get("/namespaces/{namespace}/pods")
def kubernetes_pods(namespace: str):
    return _run("list_pods", namespace)


@router.get("/namespaces/{namespace}/pods/{pod_name}/diagnostics")
def kubernetes_pod_diagnostics(namespace: str, pod_name: str):
    return _run("pod_diagnostics", namespace, pod_name)


@router.get("/namespaces/{namespace}/pods/{pod_name}/metrics")
def kubernetes_pod_metrics(namespace: str, pod_name: str):
    return _run("pod_metrics", namespace, pod_name)


@router.get("/namespaces/{namespace}/pods/{pod_name}/logs")
def kubernetes_pod_logs(
    namespace: str,
    pod_name: str,
    tail: int = Query(default=150, ge=1, le=1000),
):
    return _run("pod_logs", namespace, pod_name, tail=tail)


@router.get("/namespaces/{namespace}/events")
def kubernetes_namespace_events(
    namespace: str,
    limit: int = Query(default=100, ge=1, le=500),
):
    return _run("namespace_events", namespace, limit=limit)
