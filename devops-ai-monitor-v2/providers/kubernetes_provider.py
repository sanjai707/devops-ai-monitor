"""Optional, strictly read-only Kubernetes API provider (default disabled)."""

import os
import re
from pathlib import Path
from typing import Optional
from urllib.parse import quote, urlsplit

import httpx

from ai_investigator import redact_log_secrets
from providers.base import (
    InfrastructureProvider,
    ProviderCapability,
    ProviderOperationError,
    ProviderResource,
    ProviderState,
    ProviderStatus,
    ResourceIdentity,
)

IN_CLUSTER_TOKEN_PATH = "/var/run/secrets/kubernetes.io/serviceaccount/token"
IN_CLUSTER_CA_PATH = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
_DNS_LABEL_PATTERN = re.compile(r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$")
_K8S_NAME_PATTERN = re.compile(r"^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$")
_MAX_LIST_LIMIT = 200


def _truthy(value: Optional[str]) -> bool:
    return (value or "").strip().lower() in {"1", "true", "yes", "on"}


def _validate_namespace(namespace: Optional[str]) -> Optional[str]:
    if namespace is None:
        return None
    clean = namespace.strip()
    if not clean:
        return None
    if not _DNS_LABEL_PATTERN.match(clean):
        raise ProviderOperationError(
            provider="kubernetes",
            operation="validate_namespace",
            code="invalid_namespace",
            message="Invalid Kubernetes namespace format.",
            status_code=400,
        )
    return clean


def _validate_name(name: str, label: str = "resource") -> str:
    clean = (name or "").strip()
    if not _K8S_NAME_PATTERN.match(clean):
        raise ProviderOperationError(
            provider="kubernetes",
            operation="validate_name",
            code="invalid_resource_name",
            message=f"Invalid Kubernetes {label} name format.",
            status_code=400,
        )
    return clean


def _bound_limit(limit: Optional[int], default: int = 100) -> int:
    if limit is None:
        return default
    try:
        value = int(limit)
    except (TypeError, ValueError):
        return default
    return max(1, min(_MAX_LIST_LIMIT, value))


def _resolve_api_server() -> Optional[str]:
    explicit = os.getenv("KUBERNETES_API_SERVER", "").strip().rstrip("/")
    if explicit:
        parsed = urlsplit(explicit)
        if parsed.scheme in {"http", "https"} and parsed.hostname:
            return explicit
        return None
    host = os.getenv("KUBERNETES_SERVICE_HOST", "").strip()
    port = os.getenv("KUBERNETES_SERVICE_PORT", "443").strip()
    if host and port.isdigit():
        return f"https://{host}:{port}"
    return None


def _resolve_bearer_token() -> Optional[str]:
    inline = os.getenv("KUBERNETES_BEARER_TOKEN", "").strip()
    if inline:
        return inline
    token_path = os.getenv("KUBERNETES_BEARER_TOKEN_FILE", "").strip() or IN_CLUSTER_TOKEN_PATH
    try:
        path = Path(token_path)
        if path.is_file():
            token = path.read_text(encoding="utf-8").strip()
            return token or None
    except OSError:
        return None
    return None


def _resolve_tls_verify():
    if not _truthy(os.getenv("KUBERNETES_VERIFY_TLS", "true")):
        return False
    ca_path = os.getenv("KUBERNETES_CA_CERT_PATH", "").strip()
    if ca_path:
        return ca_path if Path(ca_path).is_file() else True
    if Path(IN_CLUSTER_CA_PATH).is_file():
        return IN_CLUSTER_CA_PATH
    return True


def _timeout_seconds() -> float:
    raw = os.getenv("KUBERNETES_REQUEST_TIMEOUT_SECONDS", "10").strip()
    try:
        return float(max(1, min(60, int(raw))))
    except ValueError:
        return 10.0


class KubernetesProvider(InfrastructureProvider):
    """Read-only Kubernetes REST API provider (GET-only, no cluster mutations)."""

    def __init__(self, http_client_factory=None):
        self.http_client_factory = http_client_factory

    def name(self):
        return "kubernetes"

    def capabilities(self):
        return (
            ProviderCapability.RESOURCE_INVENTORY.value,
            ProviderCapability.RESOURCE_LOOKUP.value,
            ProviderCapability.EVENTS.value,
            ProviderCapability.DIAGNOSTICS.value,
        )

    def is_enabled(self) -> bool:
        return _truthy(os.getenv("KUBERNETES_ENABLED", "false"))

    def _default_namespace(self) -> Optional[str]:
        raw = os.getenv("KUBERNETES_NAMESPACE", "").strip()
        return _validate_namespace(raw) if raw else None

    def _identity(self, resource_type: str, resource_id: str) -> ResourceIdentity:
        return ResourceIdentity(
            organization_id=os.getenv("ORGANIZATION_ID", "default"),
            environment_id=os.getenv("ENVIRONMENT_ID", "local"),
            provider=self.name(),
            resource_type=resource_type,
            resource_id=resource_id,
            cluster_id=os.getenv("KUBERNETES_CLUSTER_ID", "default").strip() or "default",
        )

    def _require_config(self) -> tuple[str, str]:
        if not self.is_enabled():
            raise ProviderOperationError(
                provider=self.name(),
                operation="connect",
                code="provider_disabled",
                message="Kubernetes integration is disabled (set KUBERNETES_ENABLED=true).",
                status_code=503,
            )
        api_server = _resolve_api_server()
        if not api_server:
            raise ProviderOperationError(
                provider=self.name(),
                operation="connect",
                code="configuration_missing",
                message="Kubernetes API server URL is missing or invalid.",
                status_code=503,
            )
        token = _resolve_bearer_token()
        if not token:
            raise ProviderOperationError(
                provider=self.name(),
                operation="connect",
                code="configuration_missing",
                message="Kubernetes bearer token is missing.",
                status_code=503,
            )
        return api_server, token

    def _get_json(self, path: str, params: Optional[dict] = None, operation: str = "read") -> dict:
        """Issue a strictly read-only HTTP GET request to the Kubernetes API server."""
        api_server, token = self._require_config()
        url = f"{api_server}{path}"
        headers = {
            "Accept": "application/json",
            "Authorization": f"Bearer {token}",
        }
        verify = _resolve_tls_verify()
        timeout = _timeout_seconds()
        try:
            if self.http_client_factory is not None:
                client = self.http_client_factory(timeout=timeout, verify=verify)
            else:
                client = httpx.Client(timeout=timeout, verify=verify)
            with client as http:
                response = http.get(url, headers=headers, params=params)
        except httpx.HTTPError as exc:
            raise ProviderOperationError(
                provider=self.name(),
                operation=operation,
                code="provider_unreachable",
                message=f"Kubernetes API server could not be reached ({type(exc).__name__}).",
                status_code=503,
                retryable=True,
            ) from exc

        if response.status_code in (401, 403):
            raise ProviderOperationError(
                provider=self.name(),
                operation=operation,
                code="unauthorized",
                message="Kubernetes API rejected the configured credentials or RBAC permissions.",
                status_code=502,
            )
        if response.status_code == 404:
            raise ProviderOperationError(
                provider=self.name(),
                operation=operation,
                code="not_found",
                message="Kubernetes resource was not found.",
                status_code=404,
            )
        if response.status_code >= 400:
            raise ProviderOperationError(
                provider=self.name(),
                operation=operation,
                code="api_error",
                message=f"Kubernetes API returned HTTP {response.status_code}.",
                status_code=502,
                retryable=response.status_code >= 500,
            )
        try:
            payload = response.json()
        except ValueError as exc:
            raise ProviderOperationError(
                provider=self.name(),
                operation=operation,
                code="invalid_response",
                message="Kubernetes API returned invalid JSON.",
                status_code=502,
            ) from exc
        if not isinstance(payload, dict):
            raise ProviderOperationError(
                provider=self.name(),
                operation=operation,
                code="invalid_response",
                message="Kubernetes API returned an unexpected payload type.",
                status_code=502,
            )
        return payload

    def status(self):
        if not self.is_enabled():
            return ProviderStatus(
                provider=self.name(),
                state=ProviderState.DISABLED,
                enabled=False,
                connected=False,
                capabilities=self.capabilities(),
                message="Kubernetes integration is disabled.",
            ).to_dict()
        try:
            version_info = self._get_json("/version", operation="status")
            git_version = str(version_info.get("gitVersion") or "unknown")[:40]
            return ProviderStatus(
                provider=self.name(),
                state=ProviderState.HEALTHY,
                enabled=True,
                connected=True,
                capabilities=self.capabilities(),
                message=f"Connected to Kubernetes API ({git_version}).",
            ).to_dict()
        except ProviderOperationError as exc:
            state_map = {
                "configuration_missing": ProviderState.MISCONFIGURED,
                "unauthorized": ProviderState.UNAUTHORIZED,
                "provider_unreachable": ProviderState.UNREACHABLE,
            }
            return ProviderStatus(
                provider=self.name(),
                state=state_map.get(exc.code, ProviderState.DEGRADED),
                enabled=True,
                connected=False,
                capabilities=self.capabilities(),
                error=exc.code,
                message=str(exc),
            ).to_dict()

    def list_pods(self, namespace: Optional[str] = None, limit: int = 100) -> list[dict]:
        ns = _validate_namespace(namespace) if namespace is not None else self._default_namespace()
        bounded = _bound_limit(limit)
        path = (
            f"/api/v1/namespaces/{quote(ns, safe='')}/pods"
            if ns
            else "/api/v1/pods"
        )
        data = self._get_json(path, params={"limit": bounded}, operation="list_pods")
        pods = []
        for item in (data.get("items") or [])[:bounded]:
            if not isinstance(item, dict):
                continue
            meta = item.get("metadata") or {}
            spec = item.get("spec") or {}
            status = item.get("status") or {}
            container_statuses = status.get("containerStatuses") or []
            ready_count = sum(1 for cs in container_statuses if isinstance(cs, dict) and cs.get("ready"))
            restart_count = sum(
                int(cs.get("restartCount") or 0)
                for cs in container_statuses
                if isinstance(cs, dict)
            )
            conditions = [
                {
                    "type": str(cond.get("type") or ""),
                    "status": str(cond.get("status") or ""),
                    "reason": cond.get("reason"),
                }
                for cond in (status.get("conditions") or [])
                if isinstance(cond, dict)
            ]
            pod_ns = str(meta.get("namespace") or ns or "default")
            pod_name = str(meta.get("name") or "")
            pods.append({
                "namespace": pod_ns,
                "name": pod_name,
                "uid": meta.get("uid"),
                "node_name": spec.get("nodeName"),
                "phase": status.get("phase") or "Unknown",
                "ready_containers": ready_count,
                "total_containers": len(container_statuses) or len(spec.get("containers") or []),
                "restart_count": restart_count,
                "start_time": status.get("startTime"),
                "conditions": conditions,
            })
        return pods

    def list_deployments(self, namespace: Optional[str] = None, limit: int = 100) -> list[dict]:
        ns = _validate_namespace(namespace) if namespace is not None else self._default_namespace()
        bounded = _bound_limit(limit)
        path = (
            f"/apis/apps/v1/namespaces/{quote(ns, safe='')}/deployments"
            if ns
            else "/apis/apps/v1/deployments"
        )
        data = self._get_json(path, params={"limit": bounded}, operation="list_deployments")
        deployments = []
        for item in (data.get("items") or [])[:bounded]:
            if not isinstance(item, dict):
                continue
            meta = item.get("metadata") or {}
            spec = item.get("spec") or {}
            status = item.get("status") or {}
            deployments.append({
                "namespace": str(meta.get("namespace") or ns or "default"),
                "name": str(meta.get("name") or ""),
                "uid": meta.get("uid"),
                "replicas": int(spec.get("replicas") or 0),
                "ready_replicas": int(status.get("readyReplicas") or 0),
                "available_replicas": int(status.get("availableReplicas") or 0),
                "updated_replicas": int(status.get("updatedReplicas") or 0),
                "created_at": meta.get("creationTimestamp"),
            })
        return deployments

    def list_nodes(self, limit: int = 100) -> list[dict]:
        bounded = _bound_limit(limit)
        data = self._get_json("/api/v1/nodes", params={"limit": bounded}, operation="list_nodes")
        nodes = []
        for item in (data.get("items") or [])[:bounded]:
            if not isinstance(item, dict):
                continue
            meta = item.get("metadata") or {}
            spec = item.get("spec") or {}
            status = item.get("status") or {}
            node_info = status.get("nodeInfo") or {}
            conditions = status.get("conditions") or []
            ready_status = next(
                (
                    str(cond.get("status") or "Unknown")
                    for cond in conditions
                    if isinstance(cond, dict) and cond.get("type") == "Ready"
                ),
                "Unknown",
            )
            nodes.append({
                "name": str(meta.get("name") or ""),
                "uid": meta.get("uid"),
                "ready_status": ready_status,
                "unschedulable": bool(spec.get("unschedulable", False)),
                "kubelet_version": node_info.get("kubeletVersion"),
                "os_image": node_info.get("osImage"),
                "architecture": node_info.get("architecture"),
                "created_at": meta.get("creationTimestamp"),
            })
        return nodes

    def get_events(self, resource_id: Optional[str] = None, window=None, namespace: Optional[str] = None, limit: int = 100) -> list[dict]:
        ns = _validate_namespace(namespace) if namespace is not None else self._default_namespace()
        bounded = _bound_limit(limit)
        params = {"limit": bounded}
        if resource_id:
            if "/" in resource_id:
                rid_ns, rid_name = resource_id.split("/", 1)
                ns = _validate_namespace(rid_ns)
                clean_name = _validate_name(rid_name, "event target")
            else:
                clean_name = _validate_name(resource_id, "event target")
            params["fieldSelector"] = f"involvedObject.name={clean_name}"
        path = (
            f"/api/v1/namespaces/{quote(ns, safe='')}/events"
            if ns
            else "/api/v1/events"
        )
        data = self._get_json(path, params=params, operation="get_events")
        events = []
        for item in (data.get("items") or [])[:bounded]:
            if not isinstance(item, dict):
                continue
            meta = item.get("metadata") or {}
            involved = item.get("involvedObject") or {}
            raw_message = str(item.get("message") or "")
            events.append({
                "namespace": str(meta.get("namespace") or ns or "default"),
                "name": str(meta.get("name") or ""),
                "type": str(item.get("type") or "Normal"),
                "reason": str(item.get("reason") or ""),
                "message": redact_log_secrets(raw_message[:500]),
                "count": int(item.get("count") or 1),
                "first_timestamp": item.get("firstTimestamp"),
                "last_timestamp": item.get("lastTimestamp") or item.get("eventTime"),
                "involved_object": {
                    "kind": involved.get("kind"),
                    "name": involved.get("name"),
                    "namespace": involved.get("namespace"),
                },
            })
        return events

    def list_resources(self, scope=None):
        namespace = None
        resource_types = ("pod",)
        limit = 100
        if scope is not None:
            if not isinstance(scope, dict):
                raise ValueError("Kubernetes resource scope must be an object")
            unsupported = set(scope) - {"namespace", "resource_types", "limit"}
            if unsupported:
                raise ValueError(
                    "Unsupported Kubernetes scope fields: "
                    + ", ".join(sorted(unsupported))
                )
            namespace = scope.get("namespace")
            limit = _bound_limit(scope.get("limit"))
            req_types = scope.get("resource_types")
            if req_types is not None:
                allowed_types = {"pod", "deployment", "node"}
                if (
                    not isinstance(req_types, list)
                    or not req_types
                    or any(t not in allowed_types for t in req_types)
                ):
                    raise ValueError(
                        "scope.resource_types must contain only pod, deployment, or node"
                    )
                resource_types = tuple(dict.fromkeys(req_types))

        resources = []
        if "pod" in resource_types:
            for pod in self.list_pods(namespace=namespace, limit=limit):
                rid = pod["uid"] or f"{pod['namespace']}/{pod['name']}"
                resources.append(
                    ProviderResource(
                        identity=self._identity("pod", str(rid)),
                        name=f"{pod['namespace']}/{pod['name']}",
                        status=str(pod["phase"]).lower(),
                        observed_at=pod["start_time"],
                        metadata={
                            "namespace": pod["namespace"],
                            "node_name": pod["node_name"],
                            "ready_containers": pod["ready_containers"],
                            "total_containers": pod["total_containers"],
                            "restart_count": pod["restart_count"],
                        },
                    ).to_dict()
                )
        if "deployment" in resource_types:
            for dep in self.list_deployments(namespace=namespace, limit=limit):
                rid = dep["uid"] or f"{dep['namespace']}/{dep['name']}"
                dep_status = (
                    "ready"
                    if dep["replicas"] > 0 and dep["ready_replicas"] >= dep["replicas"]
                    else "degraded"
                    if dep["replicas"] > 0
                    else "scaled_to_zero"
                )
                resources.append(
                    ProviderResource(
                        identity=self._identity("deployment", str(rid)),
                        name=f"{dep['namespace']}/{dep['name']}",
                        status=dep_status,
                        observed_at=dep["created_at"],
                        metadata={
                            "namespace": dep["namespace"],
                            "replicas": dep["replicas"],
                            "ready_replicas": dep["ready_replicas"],
                            "available_replicas": dep["available_replicas"],
                        },
                    ).to_dict()
                )
        if "node" in resource_types:
            for node in self.list_nodes(limit=limit):
                rid = node["uid"] or node["name"]
                node_status = (
                    "ready"
                    if node["ready_status"] == "True"
                    else "not_ready"
                    if node["ready_status"] == "False"
                    else "unknown"
                )
                resources.append(
                    ProviderResource(
                        identity=self._identity("node", str(rid)),
                        name=node["name"],
                        status=node_status,
                        observed_at=node["created_at"],
                        metadata={
                            "unschedulable": node["unschedulable"],
                            "kubelet_version": node["kubelet_version"],
                            "architecture": node["architecture"],
                        },
                    ).to_dict()
                )
        return resources

    def get_resource(self, resource_id: str):
        if "/" in resource_id:
            ns_part, name_part = resource_id.split("/", 1)
            ns = _validate_namespace(ns_part)
            pod_name = _validate_name(name_part, "pod")
        else:
            ns = self._default_namespace() or "default"
            pod_name = _validate_name(resource_id, "pod")
        item = self._get_json(
            f"/api/v1/namespaces/{quote(ns, safe='')}/pods/{quote(pod_name, safe='')}",
            operation="get_resource",
        )
        meta = item.get("metadata") or {}
        spec = item.get("spec") or {}
        status = item.get("status") or {}
        rid = str(meta.get("uid") or f"{ns}/{pod_name}")
        return ProviderResource(
            identity=self._identity("pod", rid),
            name=f"{ns}/{pod_name}",
            status=str(status.get("phase") or "Unknown").lower(),
            observed_at=status.get("startTime"),
            metadata={
                "namespace": ns,
                "node_name": spec.get("nodeName"),
            },
        ).to_dict()
