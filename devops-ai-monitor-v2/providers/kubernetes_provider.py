"""Optional, strictly read-only Kubernetes API provider (default disabled).

Implements the Phase 9A InfrastructureProvider contract for pods, deployments,
nodes, normalised diagnostics, honestly bounded spec/status metrics, and
redacted/bounded events. Never reads Secrets or container env vars, never runs
exec/port-forward, and never performs mutating HTTP calls.

Limitations:
- metrics-server CPU/memory usage is NOT collected in this slice; `metrics`
  capability is intentionally omitted from `capabilities()` and marked
  ``unavailable`` in `capability_details()`.
- Pod logs and follow-up evidence collection are NOT implemented in this slice.
- Validated against mocked/fake Kubernetes API clients only (no live cluster yet).
"""

import os
import re
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Optional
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
    build_stable_resource_identity,
)

IN_CLUSTER_TOKEN_PATH = "/var/run/secrets/kubernetes.io/serviceaccount/token"
IN_CLUSTER_CA_PATH = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
_DNS_LABEL_PATTERN = re.compile(r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$")
_K8S_NAME_PATTERN = re.compile(r"^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$")
_MAX_LIST_LIMIT = 200
_MAX_EVENT_MESSAGE_RAW = 4000
_MAX_EVENT_MESSAGE_LEN = 500
_UNHEALTHY_WAIT_REASONS = frozenset({
    "CrashLoopBackOff",
    "ErrImagePull",
    "ImagePullBackOff",
    "CreateContainerConfigError",
    "CreateContainerError",
    "RunContainerError",
    "InvalidImageName",
})
_ALLOWED_RESOURCE_KINDS = frozenset({"pod", "deployment", "node"})
_DEFAULT_LOG_TAIL = 150
_MAX_LOG_TAIL = 300
_DEFAULT_LOG_BYTES = 20_000
_MAX_LOG_BYTES = 20_000
_MAX_RAW_LOG_BYTES = 100_000
_DEFAULT_METRICS_STALE_SECONDS = 120

_DNS_SEG = r"[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?"
_NAME_SEG = r"[a-z0-9](?:[-a-z0-9.]{0,251}[a-z0-9])?"
_ALLOWED_GET_PATH_PATTERNS = (
    re.compile(r"^/version$"),
    re.compile(r"^/api/v1/pods$"),
    re.compile(rf"^/api/v1/namespaces/{_DNS_SEG}/pods$"),
    re.compile(rf"^/api/v1/namespaces/{_DNS_SEG}/pods/{_NAME_SEG}$"),
    re.compile(r"^/apis/apps/v1/deployments$"),
    re.compile(rf"^/apis/apps/v1/namespaces/{_DNS_SEG}/deployments$"),
    re.compile(rf"^/apis/apps/v1/namespaces/{_DNS_SEG}/deployments/{_NAME_SEG}$"),
    re.compile(r"^/api/v1/nodes$"),
    re.compile(rf"^/api/v1/nodes/{_NAME_SEG}$"),
    re.compile(r"^/api/v1/events$"),
    re.compile(rf"^/api/v1/namespaces/{_DNS_SEG}/events$"),
)
_ALLOWED_METRICS_PATH_PATTERNS = (
    re.compile(rf"^/apis/metrics\.k8s\.io/v1beta1/namespaces/{_DNS_SEG}/pods$"),
    re.compile(rf"^/apis/metrics\.k8s\.io/v1beta1/namespaces/{_DNS_SEG}/pods/{_NAME_SEG}$"),
)
_ALLOWED_LOG_PATH_PATTERNS = (
    re.compile(rf"^/api/v1/namespaces/{_DNS_SEG}/pods/{_NAME_SEG}/log$"),
)

_MEMORY_MULTIPLIERS = {
    "": 1,
    "K": 1000,
    "M": 1000 ** 2,
    "G": 1000 ** 3,
    "T": 1000 ** 4,
    "P": 1000 ** 5,
    "Ki": 1024,
    "Mi": 1024 ** 2,
    "Gi": 1024 ** 3,
    "Ti": 1024 ** 4,
    "Pi": 1024 ** 5,
}
_MEMORY_PATTERN = re.compile(r"^([0-9]+(?:\.[0-9]+)?)(Ki|Mi|Gi|Ti|Pi|K|M|G|T|P)?$")
_CPU_PATTERN = re.compile(r"^([0-9]+(?:\.[0-9]+)?)(n|u|m)?$")


def _truthy(value: Optional[str]) -> bool:
    return (value or "").strip().lower() in {"1", "true", "yes", "on"}


def _is_allowed_read_path(
    path: str,
    *,
    allow_metrics: bool = False,
    allow_logs: bool = False,
) -> bool:
    if not isinstance(path, str) or ".." in path or "?" in path or "#" in path:
        return False
    if any(pattern.match(path) for pattern in _ALLOWED_GET_PATH_PATTERNS):
        return True
    if allow_metrics and any(pattern.match(path) for pattern in _ALLOWED_METRICS_PATH_PATTERNS):
        return True
    if allow_logs and any(pattern.match(path) for pattern in _ALLOWED_LOG_PATH_PATTERNS):
        return True
    return False


def _metrics_stale_seconds() -> int:
    raw = os.getenv("KUBERNETES_METRICS_STALE_SECONDS", str(_DEFAULT_METRICS_STALE_SECONDS)).strip()
    try:
        return max(10, min(3600, int(raw)))
    except ValueError:
        return _DEFAULT_METRICS_STALE_SECONDS


def _parse_cpu_nanocores(raw: Any) -> Optional[int]:
    if raw is None or isinstance(raw, bool):
        return None
    match = _CPU_PATTERN.match(str(raw).strip())
    if not match:
        return None
    try:
        num = Decimal(match.group(1))
    except InvalidOperation:
        return None
    unit = match.group(2) or ""
    if unit == "n":
        return int(num)
    if unit == "u":
        return int(num * Decimal(1_000))
    if unit == "m":
        return int(num * Decimal(1_000_000))
    return int(num * Decimal(1_000_000_000))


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


def _resolve_cluster_id() -> str:
    return (
        os.getenv("KUBERNETES_CLUSTER_ID", "").strip()
        or os.getenv("KUBERNETES_CONTEXT", "").strip()
        or "default"
    )


def _parse_cpu_millicores(raw: Any) -> Optional[int]:
    if raw is None or isinstance(raw, bool):
        return None
    match = _CPU_PATTERN.match(str(raw).strip())
    if not match:
        return None
    try:
        num = Decimal(match.group(1))
    except InvalidOperation:
        return None
    unit = match.group(2) or ""
    if unit == "n":
        return int(num / Decimal(1_000_000))
    if unit == "u":
        return int(num / Decimal(1_000))
    if unit == "m":
        return int(num)
    return int(num * Decimal(1000))


def _parse_memory_bytes(raw: Any) -> Optional[int]:
    if raw is None or isinstance(raw, bool):
        return None
    match = _MEMORY_PATTERN.match(str(raw).strip())
    if not match:
        return None
    try:
        num = Decimal(match.group(1))
    except InvalidOperation:
        return None
    multiplier = _MEMORY_MULTIPLIERS.get(match.group(2) or "")
    if multiplier is None:
        return None
    return int(num * Decimal(multiplier))


def _aggregate_container_resources(containers: list[Any]) -> dict[str, dict[str, Optional[int]]]:
    req_cpu = req_mem = lim_cpu = lim_mem = None
    for container in containers or []:
        if not isinstance(container, dict):
            continue
        resources = container.get("resources")
        if not isinstance(resources, dict):
            continue
        requests = resources.get("requests") if isinstance(resources.get("requests"), dict) else {}
        limits = resources.get("limits") if isinstance(resources.get("limits"), dict) else {}
        rc = _parse_cpu_millicores(requests.get("cpu"))
        rm = _parse_memory_bytes(requests.get("memory"))
        lc = _parse_cpu_millicores(limits.get("cpu"))
        lm = _parse_memory_bytes(limits.get("memory"))
        if rc is not None:
            req_cpu = (req_cpu or 0) + rc
        if rm is not None:
            req_mem = (req_mem or 0) + rm
        if lc is not None:
            lim_cpu = (lim_cpu or 0) + lc
        if lm is not None:
            lim_mem = (lim_mem or 0) + lm
    return {
        "requests": {"cpu_millicores": req_cpu, "memory_bytes": req_mem},
        "limits": {"cpu_millicores": lim_cpu, "memory_bytes": lim_mem},
    }


def _extract_conditions(raw_conditions: Any) -> list[dict[str, Any]]:
    conditions = []
    for cond in raw_conditions or []:
        if not isinstance(cond, dict):
            continue
        entry = {
            "type": str(cond.get("type") or ""),
            "status": str(cond.get("status") or ""),
            "reason": cond.get("reason"),
        }
        if cond.get("lastTransitionTime"):
            entry["last_transition_time"] = cond.get("lastTransitionTime")
        conditions.append(entry)
    return conditions


def _extract_container_statuses(raw_statuses: Any) -> list[dict[str, Any]]:
    """Extract only safe runtime fields from containerStatuses (never env/args/secrets)."""
    parsed = []
    for cs in raw_statuses or []:
        if not isinstance(cs, dict):
            continue
        state_obj = cs.get("state") if isinstance(cs.get("state"), dict) else {}
        last_state = cs.get("lastState") if isinstance(cs.get("lastState"), dict) else {}
        state_name = "unknown"
        reason = None
        exit_code = None
        oom_killed = False
        started_at = None
        finished_at = None
        if isinstance(state_obj.get("running"), dict):
            state_name = "running"
            started_at = state_obj["running"].get("startedAt")
        elif isinstance(state_obj.get("waiting"), dict):
            state_name = "waiting"
            reason = state_obj["waiting"].get("reason")
        elif isinstance(state_obj.get("terminated"), dict):
            term = state_obj["terminated"]
            state_name = "terminated"
            reason = term.get("reason")
            exit_code = term.get("exitCode")
            oom_killed = reason == "OOMKilled"
            started_at = term.get("startedAt")
            finished_at = term.get("finishedAt")
        if not oom_killed and isinstance(last_state.get("terminated"), dict):
            last_term = last_state["terminated"]
            if last_term.get("reason") == "OOMKilled":
                oom_killed = True
            if exit_code is None:
                exit_code = last_term.get("exitCode")
        parsed.append({
            "name": str(cs.get("name") or ""),
            "ready": bool(cs.get("ready", False)),
            "restart_count": int(cs.get("restartCount") or 0),
            "state": state_name,
            "reason": reason,
            "exit_code": exit_code,
            "oom_killed": oom_killed,
            "started_at": started_at,
            "finished_at": finished_at,
        })
    return parsed


def _pod_health_status(
    phase: str,
    ready_count: int,
    total_count: int,
    conditions: list[dict[str, Any]],
    container_statuses: list[dict[str, Any]],
) -> str:
    norm_phase = str(phase or "Unknown").strip()
    if norm_phase == "Failed":
        return "unhealthy"
    if norm_phase == "Succeeded":
        return "completed"
    if norm_phase == "Pending":
        if any(cs.get("reason") in _UNHEALTHY_WAIT_REASONS for cs in container_statuses):
            return "unhealthy"
        return "pending"
    if norm_phase == "Running":
        if any(cs.get("reason") in _UNHEALTHY_WAIT_REASONS for cs in container_statuses):
            return "unhealthy"
        ready_cond = next((c for c in conditions if c.get("type") == "Ready"), None)
        if total_count > 0 and ready_count == 0:
            return "unhealthy"
        if ready_cond is not None and ready_cond.get("status") == "False":
            return "degraded" if ready_count > 0 else "unhealthy"
        if total_count > 0 and ready_count < total_count:
            return "degraded"
        return "healthy"
    return "unknown"


def _deployment_status_and_health(desired: int, ready: int, available: int) -> tuple[str, str]:
    if desired <= 0:
        return "scaled_to_zero", "scaled_to_zero"
    if available >= desired and ready >= desired:
        return "ready", "healthy"
    if available > 0:
        return "degraded", "degraded"
    return "degraded", "unhealthy"


def _node_status_and_health(ready_status: str, unschedulable: bool) -> tuple[str, str]:
    if ready_status == "True":
        return "ready", ("degraded" if unschedulable else "healthy")
    if ready_status == "False":
        return "not_ready", "unhealthy"
    return "unknown", "unknown"


def _parse_timestamp(value: Any) -> Optional[datetime]:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        try:
            return datetime.fromtimestamp(float(value), tz=timezone.utc)
        except (OSError, OverflowError, ValueError):
            return None
    if isinstance(value, str) and value.strip():
        try:
            parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            return parsed.astimezone(timezone.utc)
        except ValueError:
            return None
    return None


def _parse_resource_ref(resource_id: str, default_namespace: Optional[str]) -> tuple[str, Optional[str], str]:
    """Parse ``[kind:][namespace/]name`` into ``(kind, namespace, name)``."""
    raw = str(resource_id or "").strip()
    kind = "pod"
    if ":" in raw:
        kind_part, remainder = raw.split(":", 1)
        norm_kind = kind_part.strip().lower()
        if norm_kind not in _ALLOWED_RESOURCE_KINDS:
            raise ProviderOperationError(
                provider="kubernetes",
                operation="parse_resource_id",
                code="invalid_resource_kind",
                message="Unsupported Kubernetes resource kind (allowed: pod, deployment, node).",
                status_code=400,
            )
        kind = norm_kind
        raw = remainder.strip()

    if kind == "node":
        return kind, None, _validate_name(raw, "node")

    if "/" in raw:
        ns_part, name_part = raw.split("/", 1)
        ns = _validate_namespace(ns_part) or (default_namespace or "default")
        name = _validate_name(name_part, kind)
    else:
        ns = default_namespace or "default"
        name = _validate_name(raw, kind)
    return kind, ns, name


def _safe_redact_and_truncate(raw_message: str, max_len: int = _MAX_EVENT_MESSAGE_LEN) -> tuple[str, bool]:
    bounded_raw = raw_message[:_MAX_EVENT_MESSAGE_RAW]
    redacted = redact_log_secrets(bounded_raw)
    truncated = len(raw_message) > _MAX_EVENT_MESSAGE_RAW or len(redacted) > max_len
    return redacted[:max_len], truncated


def build_kubernetes_evidence_inventory(
    *,
    resource_id: str,
    diagnostics: Optional[dict[str, Any]] = None,
    events: Optional[list[dict[str, Any]]] = None,
    metrics: Optional[dict[str, Any]] = None,
    logs: Optional[dict[str, Any]] = None,
    collection_timestamp: Optional[str] = None,
) -> list[dict[str, Any]]:
    """Convert normalised Kubernetes snapshots into evidence_inventory entries.

    Honestly emits `metric` as `unavailable` when live metrics-server usage is
    not collected, preserves timestamp freshness when stale, and records `log`
    truncation explicitly when bounded logs are supplied.
    """
    collected_at = collection_timestamp or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    inventory: list[dict[str, Any]] = []

    if isinstance(diagnostics, dict):
        inventory.append({
            "id": f"K8S-INSP-{resource_id}",
            "source_type": "inspection",
            "status": "collected",
            "event_timestamp": diagnostics.get("observed_at") or collected_at,
            "collection_timestamp": collected_at,
            "payload": {
                "provider": "kubernetes",
                "kind": diagnostics.get("kind"),
                "status": diagnostics.get("status"),
                "health_status": diagnostics.get("health_status"),
                "running": diagnostics.get("running"),
                "phase": diagnostics.get("phase"),
                "ready_containers": diagnostics.get("ready_containers"),
                "total_containers": diagnostics.get("total_containers"),
                "restart_count": diagnostics.get("restart_count"),
                "replicas": diagnostics.get("replicas"),
                "ready_replicas": diagnostics.get("ready_replicas"),
                "available_replicas": diagnostics.get("available_replicas"),
                "unschedulable": diagnostics.get("unschedulable"),
                "resource_identity": diagnostics.get("resource_identity"),
            },
        })

    if isinstance(metrics, dict):
        has_live_usage = bool(metrics.get("metrics_server_available"))
        metric_reason = None
        if not has_live_usage:
            limitations = metrics.get("limitations") or []
            metric_reason = (
                str(limitations[0])[:300]
                if limitations
                else "metrics-server CPU/memory usage is not collected; only declared requests/limits and status counts are available."
            )
        elif metrics.get("metrics_stale"):
            age_s = metrics.get("metrics_age_seconds")
            metric_reason = (
                f"metrics-server sample is stale ({int(age_s)}s old)."
                if isinstance(age_s, (int, float))
                else "metrics-server sample is stale."
            )
        inventory.append({
            "id": f"K8S-METRIC-{resource_id}",
            "source_type": "metric",
            "status": "collected" if has_live_usage else "unavailable",
            "event_timestamp": metrics.get("metrics_timestamp") or metrics.get("observed_at") or collected_at,
            "collection_timestamp": collected_at,
            "payload": {
                "provider": "kubernetes",
                "metrics_source": metrics.get("metrics_source", "kubernetes_spec_status_only"),
                "metrics_server_available": has_live_usage,
                "metrics_stale": bool(metrics.get("metrics_stale", False)),
                "reason": metric_reason,
                "cpu_nanocores": metrics.get("cpu_nanocores"),
                "cpu_millicores": metrics.get("cpu_millicores"),
                "cpu_percent": metrics.get("cpu_percent"),
                "memory_usage_bytes": metrics.get("memory_usage_bytes"),
                "memory_percent": metrics.get("memory_percent"),
                "memory_limit_bytes": metrics.get("memory_limit_bytes"),
                "restart_count": metrics.get("restart_count"),
                "resource_requests": metrics.get("resource_requests"),
                "resource_limits": metrics.get("resource_limits"),
                "replicas": metrics.get("replicas"),
                "ready_replicas": metrics.get("ready_replicas"),
                "available_replicas": metrics.get("available_replicas"),
            },
        })

    if isinstance(logs, dict):
        log_text = str(logs.get("logs") or "")
        is_truncated = bool(logs.get("truncated"))
        inventory.append({
            "id": f"K8S-LOG-{resource_id}",
            "source_type": "log",
            "status": "collected" if log_text else "unavailable",
            "event_timestamp": collected_at,
            "collection_timestamp": collected_at,
            "payload": {
                "provider": "kubernetes",
                "line": log_text,
                "tail": logs.get("tail"),
                "max_bytes": logs.get("max_bytes"),
                "line_count": logs.get("line_count"),
                "byte_count": logs.get("byte_count"),
                "redacted": bool(logs.get("redacted", True)),
                "truncated": is_truncated,
                "result": {"possibly_truncated": is_truncated},
                "reason": (
                    "Pod log tail truncated by configured line/byte caps."
                    if is_truncated
                    else (None if log_text else "Pod returned no log output.")
                ),
            },
        })

    for idx, event in enumerate(events or []):
        if not isinstance(event, dict):
            continue
        involved = event.get("involved_object") if isinstance(event.get("involved_object"), dict) else {}
        evt_ts = event.get("last_seen") or event.get("last_timestamp") or event.get("first_seen") or collected_at
        inventory.append({
            "id": f"K8S-EVT-{idx + 1}",
            "source_type": "kubernetes_event",
            "status": "collected",
            "event_timestamp": evt_ts,
            "collection_timestamp": collected_at,
            "payload": {
                "provider": "kubernetes",
                "namespace": event.get("namespace"),
                "type": event.get("type"),
                "reason": event.get("reason"),
                "message": event.get("message"),
                "message_truncated": bool(event.get("message_truncated")),
                "count": event.get("count"),
                "first_seen": event.get("first_seen"),
                "last_seen": event.get("last_seen"),
                "involved_kind": involved.get("kind"),
                "involved_name": involved.get("name"),
                "involved_object": involved,
            },
        })

    return inventory


class KubernetesProvider(InfrastructureProvider):
    """Read-only Kubernetes REST API provider (allowlisted GET-only, no mutations or Secrets)."""

    def __init__(self, http_client_factory=None):
        self.http_client_factory = http_client_factory

    def name(self):
        return "kubernetes"

    def is_metrics_enabled(self) -> bool:
        return _truthy(os.getenv("KUBERNETES_METRICS_ENABLED", "false"))

    def is_logs_enabled(self) -> bool:
        return _truthy(os.getenv("KUBERNETES_LOGS_ENABLED", "false"))

    def capabilities(self):
        # METRICS and LOGS are opt-in (default OFF) so evidence_coverage only
        # declares them when explicitly enabled and configured with read-only RBAC.
        caps = [
            ProviderCapability.RESOURCE_INVENTORY.value,
            ProviderCapability.RESOURCE_LOOKUP.value,
            ProviderCapability.EVENTS.value,
            ProviderCapability.DIAGNOSTICS.value,
        ]
        if self.is_metrics_enabled():
            caps.append(ProviderCapability.METRICS.value)
        if self.is_logs_enabled():
            caps.append(ProviderCapability.LOGS.value)
        return tuple(caps)

    def capability_details(self) -> dict[str, str]:
        return {
            ProviderCapability.RESOURCE_INVENTORY.value: "available",
            ProviderCapability.RESOURCE_LOOKUP.value: "available",
            ProviderCapability.DIAGNOSTICS.value: "available",
            ProviderCapability.EVENTS.value: "available",
            ProviderCapability.METRICS.value: "available" if self.is_metrics_enabled() else "unavailable",
            ProviderCapability.LOGS.value: "available" if self.is_logs_enabled() else "unavailable",
            ProviderCapability.FOLLOWUP_EVIDENCE.value: "unavailable",
        }

    def is_enabled(self) -> bool:
        return _truthy(os.getenv("KUBERNETES_ENABLED", "false"))

    def _default_namespace(self) -> Optional[str]:
        raw = os.getenv("KUBERNETES_NAMESPACE", "").strip()
        return _validate_namespace(raw) if raw else None

    def _identities(
        self,
        resource_type: str,
        namespace: Optional[str],
        resource_name: str,
        uid: Optional[str],
        labels: Optional[dict[str, Any]] = None,
    ) -> tuple[ResourceIdentity, Any, bool]:
        cluster_id = _resolve_cluster_id()
        org = os.getenv("ORGANIZATION_ID", "default")
        env = os.getenv("ENVIRONMENT_ID", "local")
        display_name = f"{namespace}/{resource_name}" if namespace else resource_name
        clean_uid = str(uid).strip() if isinstance(uid, str) and uid.strip() else None
        native_id = clean_uid or display_name
        uid_fallback = clean_uid is None

        legacy = ResourceIdentity(
            organization_id=org,
            environment_id=env,
            provider=self.name(),
            resource_type=resource_type,
            resource_id=native_id,
            cluster_id=cluster_id,
        )
        stable = build_stable_resource_identity(
            provider=self.name(),
            kind=resource_type,
            native_id=native_id,
            display_name=display_name,
            labels=labels if isinstance(labels, dict) else None,
            organization_id=org,
            environment_id=env,
            cluster_id=cluster_id,
            namespace=namespace,
        )
        return legacy, stable, uid_fallback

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

    def _raw_get(
        self,
        path: str,
        *,
        accept: str,
        params: Optional[dict] = None,
        operation: str = "read",
    ):
        """Issue a strictly read-only, allowlisted HTTP GET request."""
        if not _is_allowed_read_path(
            path,
            allow_metrics=self.is_metrics_enabled(),
            allow_logs=self.is_logs_enabled(),
        ):
            raise ProviderOperationError(
                provider=self.name(),
                operation=operation,
                code="forbidden_read_path",
                message="Requested Kubernetes API path is blocked by the read-only allowlist.",
                status_code=403,
            )
        api_server, token = self._require_config()
        url = f"{api_server}{path}"
        headers = {
            "Accept": accept,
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
        return response

    def _get_json(self, path: str, params: Optional[dict] = None, operation: str = "read") -> dict:
        """Issue a strictly read-only, allowlisted HTTP GET JSON request."""
        response = self._raw_get(path, accept="application/json", params=params, operation=operation)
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

    def _get_text(self, path: str, params: Optional[dict] = None, operation: str = "read") -> tuple[str, bool]:
        """Issue a strictly read-only, allowlisted HTTP GET text request capped by bytes."""
        # Kubernetes apiserver can return HTTP 406 for bare Accept: text/plain on pod/log.
        response = self._raw_get(
            path,
            accept="text/plain, application/json;q=0.9, */*;q=0.8",
            params=params,
            operation=operation,
        )
        raw_content = getattr(response, "content", None)
        if isinstance(raw_content, (bytes, bytearray)):
            raw_bytes = bytes(raw_content)
        else:
            raw_text = getattr(response, "text", "")
            raw_bytes = str(raw_text or "").encode("utf-8", errors="replace")
        raw_truncated = len(raw_bytes) > _MAX_RAW_LOG_BYTES
        if raw_truncated:
            raw_bytes = raw_bytes[-_MAX_RAW_LOG_BYTES:]
        return raw_bytes.decode("utf-8", errors="replace"), raw_truncated

    def status(self):
        details = self.capability_details()
        if not self.is_enabled():
            return ProviderStatus(
                provider=self.name(),
                state=ProviderState.DISABLED,
                enabled=False,
                connected=False,
                capabilities=self.capabilities(),
                capability_details=details,
                message="Kubernetes integration is disabled.",
            ).to_dict()
        try:
            version_info = self._get_json("/version", operation="status")
            git_version = str(version_info.get("gitVersion") or "unknown")[:40]
            metrics_note = (
                "metrics-server enabled."
                if self.is_metrics_enabled()
                else "metrics-server usage not collected."
            )
            return ProviderStatus(
                provider=self.name(),
                state=ProviderState.HEALTHY,
                enabled=True,
                connected=True,
                capabilities=self.capabilities(),
                capability_details=details,
                message=f"Connected to Kubernetes API ({git_version}). {metrics_note}",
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
                capability_details=details,
                error=exc.code,
                message=str(exc),
            ).to_dict()

    def _normalize_pod_item(self, item: dict[str, Any], default_ns: Optional[str] = None) -> dict[str, Any]:
        meta = item.get("metadata") or {}
        spec = item.get("spec") or {}
        status = item.get("status") or {}
        raw_statuses = status.get("containerStatuses") or []
        container_statuses = _extract_container_statuses(raw_statuses)
        ready_count = sum(1 for cs in container_statuses if cs["ready"])
        total_containers = len(container_statuses) or len(spec.get("containers") or [])
        restart_count = sum(cs["restart_count"] for cs in container_statuses)
        conditions = _extract_conditions(status.get("conditions"))
        phase = str(status.get("phase") or "Unknown")
        health_status = _pod_health_status(phase, ready_count, total_containers, conditions, container_statuses)
        resources = _aggregate_container_resources(spec.get("containers") or [])

        pod_ns = str(meta.get("namespace") or default_ns or "default")
        pod_name = str(meta.get("name") or "")
        labels = meta.get("labels") if isinstance(meta.get("labels"), dict) else None
        legacy, stable, uid_fallback = self._identities("pod", pod_ns, pod_name, meta.get("uid"), labels)

        return {
            "record": {
                "provider": self.name(),
                "cluster_id": stable.cluster_id,
                "namespace": pod_ns,
                "name": pod_name,
                "uid": None if uid_fallback else legacy.resource_id,
                "uid_fallback": uid_fallback,
                "node_name": spec.get("nodeName"),
                "phase": phase,
                "health_status": health_status,
                "ready_containers": ready_count,
                "total_containers": total_containers,
                "restart_count": restart_count,
                "start_time": status.get("startTime"),
                "conditions": conditions,
                "container_statuses": container_statuses,
                "resource_requests": resources["requests"],
                "resource_limits": resources["limits"],
                "stable_key": stable.stable_key,
                "identity_basis": stable.identity_basis,
                "resource_identity": stable.to_dict(),
            },
            "legacy": legacy,
            "stable": stable,
            "status_value": phase.lower(),
            "observed_at": status.get("startTime"),
        }

    def _normalize_deployment_item(self, item: dict[str, Any], default_ns: Optional[str] = None) -> dict[str, Any]:
        meta = item.get("metadata") or {}
        spec = item.get("spec") or {}
        status = item.get("status") or {}
        desired = int(spec.get("replicas") or 0)
        ready = int(status.get("readyReplicas") or 0)
        available = int(status.get("availableReplicas") or 0)
        updated = int(status.get("updatedReplicas") or 0)
        dep_status, health_status = _deployment_status_and_health(desired, ready, available)
        conditions = _extract_conditions(status.get("conditions"))

        dep_ns = str(meta.get("namespace") or default_ns or "default")
        dep_name = str(meta.get("name") or "")
        labels = meta.get("labels") if isinstance(meta.get("labels"), dict) else None
        legacy, stable, uid_fallback = self._identities("deployment", dep_ns, dep_name, meta.get("uid"), labels)

        return {
            "record": {
                "provider": self.name(),
                "cluster_id": stable.cluster_id,
                "namespace": dep_ns,
                "name": dep_name,
                "uid": None if uid_fallback else legacy.resource_id,
                "uid_fallback": uid_fallback,
                "replicas": desired,
                "ready_replicas": ready,
                "available_replicas": available,
                "updated_replicas": updated,
                "status": dep_status,
                "health_status": health_status,
                "conditions": conditions,
                "created_at": meta.get("creationTimestamp"),
                "stable_key": stable.stable_key,
                "identity_basis": stable.identity_basis,
                "resource_identity": stable.to_dict(),
            },
            "legacy": legacy,
            "stable": stable,
            "status_value": dep_status,
            "observed_at": meta.get("creationTimestamp"),
        }

    def _normalize_node_item(self, item: dict[str, Any]) -> dict[str, Any]:
        meta = item.get("metadata") or {}
        spec = item.get("spec") or {}
        status = item.get("status") or {}
        node_info = status.get("nodeInfo") or {}
        conditions = _extract_conditions(status.get("conditions"))
        ready_status = next(
            (str(cond["status"] or "Unknown") for cond in conditions if cond["type"] == "Ready"),
            "Unknown",
        )
        unschedulable = bool(spec.get("unschedulable", False))
        node_status, health_status = _node_status_and_health(ready_status, unschedulable)
        allocatable = status.get("allocatable") if isinstance(status.get("allocatable"), dict) else {}
        capacity = status.get("capacity") if isinstance(status.get("capacity"), dict) else {}

        node_name = str(meta.get("name") or "")
        labels = meta.get("labels") if isinstance(meta.get("labels"), dict) else None
        legacy, stable, uid_fallback = self._identities("node", None, node_name, meta.get("uid"), labels)

        return {
            "record": {
                "provider": self.name(),
                "cluster_id": stable.cluster_id,
                "name": node_name,
                "uid": None if uid_fallback else legacy.resource_id,
                "uid_fallback": uid_fallback,
                "ready_status": ready_status,
                "status": node_status,
                "health_status": health_status,
                "unschedulable": unschedulable,
                "kubelet_version": node_info.get("kubeletVersion"),
                "os_image": node_info.get("osImage"),
                "architecture": node_info.get("architecture"),
                "conditions": conditions,
                "allocatable": {
                    "cpu_millicores": _parse_cpu_millicores(allocatable.get("cpu")),
                    "memory_bytes": _parse_memory_bytes(allocatable.get("memory")),
                },
                "capacity": {
                    "cpu_millicores": _parse_cpu_millicores(capacity.get("cpu")),
                    "memory_bytes": _parse_memory_bytes(capacity.get("memory")),
                },
                "created_at": meta.get("creationTimestamp"),
                "stable_key": stable.stable_key,
                "identity_basis": stable.identity_basis,
                "resource_identity": stable.to_dict(),
            },
            "legacy": legacy,
            "stable": stable,
            "status_value": node_status,
            "observed_at": meta.get("creationTimestamp"),
        }

    def list_pods(self, namespace: Optional[str] = None, limit: int = 100) -> list[dict]:
        ns = _validate_namespace(namespace) if namespace is not None else self._default_namespace()
        bounded = _bound_limit(limit)
        path = f"/api/v1/namespaces/{quote(ns, safe='')}/pods" if ns else "/api/v1/pods"
        data = self._get_json(path, params={"limit": bounded}, operation="list_pods")
        return [
            self._normalize_pod_item(item, default_ns=ns)["record"]
            for item in (data.get("items") or [])[:bounded]
            if isinstance(item, dict)
        ]

    def list_deployments(self, namespace: Optional[str] = None, limit: int = 100) -> list[dict]:
        ns = _validate_namespace(namespace) if namespace is not None else self._default_namespace()
        bounded = _bound_limit(limit)
        path = f"/apis/apps/v1/namespaces/{quote(ns, safe='')}/deployments" if ns else "/apis/apps/v1/deployments"
        data = self._get_json(path, params={"limit": bounded}, operation="list_deployments")
        return [
            self._normalize_deployment_item(item, default_ns=ns)["record"]
            for item in (data.get("items") or [])[:bounded]
            if isinstance(item, dict)
        ]

    def list_nodes(self, limit: int = 100) -> list[dict]:
        bounded = _bound_limit(limit)
        data = self._get_json("/api/v1/nodes", params={"limit": bounded}, operation="list_nodes")
        return [
            self._normalize_node_item(item)["record"]
            for item in (data.get("items") or [])[:bounded]
            if isinstance(item, dict)
        ]

    def _fetch_normalized(self, resource_id: str, operation: str) -> dict[str, Any]:
        kind, ns, name = _parse_resource_ref(resource_id, self._default_namespace())
        if kind == "pod":
            path = f"/api/v1/namespaces/{quote(ns or 'default', safe='')}/pods/{quote(name, safe='')}"
            item = self._get_json(path, operation=operation)
            return self._normalize_pod_item(item, default_ns=ns)
        if kind == "deployment":
            path = f"/apis/apps/v1/namespaces/{quote(ns or 'default', safe='')}/deployments/{quote(name, safe='')}"
            item = self._get_json(path, operation=operation)
            return self._normalize_deployment_item(item, default_ns=ns)
        path = f"/api/v1/nodes/{quote(name, safe='')}"
        item = self._get_json(path, operation=operation)
        return self._normalize_node_item(item)

    def _to_provider_resource(self, normalized: dict[str, Any]) -> dict[str, Any]:
        rec = normalized["record"]
        stable = normalized["stable"]
        kind = stable.kind
        if kind == "pod":
            metadata = {
                "cluster_id": rec["cluster_id"],
                "namespace": rec["namespace"],
                "uid": rec["uid"],
                "uid_fallback": rec["uid_fallback"],
                "node_name": rec["node_name"],
                "phase": rec["phase"],
                "health_status": rec["health_status"],
                "ready_containers": rec["ready_containers"],
                "total_containers": rec["total_containers"],
                "restart_count": rec["restart_count"],
                "conditions": rec["conditions"],
                "resource_requests": rec["resource_requests"],
                "resource_limits": rec["resource_limits"],
            }
        elif kind == "deployment":
            metadata = {
                "cluster_id": rec["cluster_id"],
                "namespace": rec["namespace"],
                "uid": rec["uid"],
                "uid_fallback": rec["uid_fallback"],
                "replicas": rec["replicas"],
                "ready_replicas": rec["ready_replicas"],
                "available_replicas": rec["available_replicas"],
                "updated_replicas": rec["updated_replicas"],
                "health_status": rec["health_status"],
                "conditions": rec["conditions"],
            }
        else:
            metadata = {
                "cluster_id": rec["cluster_id"],
                "uid": rec["uid"],
                "uid_fallback": rec["uid_fallback"],
                "ready_status": rec["ready_status"],
                "health_status": rec["health_status"],
                "unschedulable": rec["unschedulable"],
                "kubelet_version": rec["kubelet_version"],
                "architecture": rec["architecture"],
                "conditions": rec["conditions"],
            }
        return ProviderResource(
            identity=normalized["legacy"],
            name=stable.display_name,
            status=normalized["status_value"],
            observed_at=normalized["observed_at"],
            metadata=metadata,
            stable_identity=stable,
        ).to_dict()

    def get_events(
        self,
        resource_id: Optional[str] = None,
        window=None,
        namespace: Optional[str] = None,
        limit: int = 100,
    ) -> list[dict]:
        ns = _validate_namespace(namespace) if namespace is not None else self._default_namespace()
        bounded = _bound_limit(limit)
        since_dt = until_dt = None
        if isinstance(window, dict):
            if isinstance(window.get("limit"), int):
                bounded = _bound_limit(window["limit"])
            since_dt = _parse_timestamp(window.get("since"))
            until_dt = _parse_timestamp(window.get("until"))

        params: dict[str, Any] = {"limit": bounded}
        if resource_id:
            if ":" in resource_id:
                kind, ref_ns, clean_name = _parse_resource_ref(resource_id, ns)
                if kind != "node":
                    ns = ref_ns
            elif "/" in resource_id:
                rid_ns, rid_name = resource_id.split("/", 1)
                ns = _validate_namespace(rid_ns)
                clean_name = _validate_name(rid_name, "event target")
            else:
                clean_name = _validate_name(resource_id, "event target")
            params["fieldSelector"] = f"involvedObject.name={clean_name}"

        path = f"/api/v1/namespaces/{quote(ns, safe='')}/events" if ns else "/api/v1/events"
        data = self._get_json(path, params=params, operation="get_events")
        cluster_id = _resolve_cluster_id()
        events = []
        for item in data.get("items") or []:
            if not isinstance(item, dict):
                continue
            meta = item.get("metadata") or {}
            involved = item.get("involvedObject") or {}
            series = item.get("series") if isinstance(item.get("series"), dict) else {}
            first_seen = item.get("firstTimestamp") or item.get("eventTime") or meta.get("creationTimestamp")
            last_seen = (
                item.get("lastTimestamp")
                or series.get("lastObservedTime")
                or item.get("eventTime")
                or meta.get("creationTimestamp")
            )
            event_dt = _parse_timestamp(last_seen) or _parse_timestamp(first_seen)
            if since_dt is not None and event_dt is not None and event_dt < since_dt:
                continue
            if until_dt is not None and event_dt is not None and event_dt > until_dt:
                continue
            raw_message = str(item.get("message") or "")
            safe_message, message_truncated = _safe_redact_and_truncate(raw_message)
            events.append({
                "provider": self.name(),
                "cluster_id": cluster_id,
                "namespace": str(meta.get("namespace") or ns or "default"),
                "name": str(meta.get("name") or ""),
                "type": str(item.get("type") or "Normal"),
                "reason": str(item.get("reason") or ""),
                "message": safe_message,
                "message_truncated": message_truncated,
                "count": int(item.get("count") or 1),
                "first_seen": first_seen,
                "last_seen": last_seen,
                "first_timestamp": item.get("firstTimestamp"),
                "last_timestamp": item.get("lastTimestamp") or item.get("eventTime"),
                "involved_object": {
                    "kind": involved.get("kind"),
                    "name": involved.get("name"),
                    "namespace": involved.get("namespace"),
                    "uid": involved.get("uid"),
                },
            })
            if len(events) >= bounded:
                break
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
                if (
                    not isinstance(req_types, list)
                    or not req_types
                    or any(t not in _ALLOWED_RESOURCE_KINDS for t in req_types)
                ):
                    raise ValueError(
                        "scope.resource_types must contain only pod, deployment, or node"
                    )
                resource_types = tuple(dict.fromkeys(req_types))

        resources = []
        if "pod" in resource_types:
            ns = _validate_namespace(namespace) if namespace is not None else self._default_namespace()
            path = f"/api/v1/namespaces/{quote(ns, safe='')}/pods" if ns else "/api/v1/pods"
            data = self._get_json(path, params={"limit": limit}, operation="list_pods")
            for item in (data.get("items") or [])[:limit]:
                if isinstance(item, dict):
                    resources.append(self._to_provider_resource(self._normalize_pod_item(item, default_ns=ns)))
        if "deployment" in resource_types:
            ns = _validate_namespace(namespace) if namespace is not None else self._default_namespace()
            path = f"/apis/apps/v1/namespaces/{quote(ns, safe='')}/deployments" if ns else "/apis/apps/v1/deployments"
            data = self._get_json(path, params={"limit": limit}, operation="list_deployments")
            for item in (data.get("items") or [])[:limit]:
                if isinstance(item, dict):
                    resources.append(self._to_provider_resource(self._normalize_deployment_item(item, default_ns=ns)))
        if "node" in resource_types:
            data = self._get_json("/api/v1/nodes", params={"limit": limit}, operation="list_nodes")
            for item in (data.get("items") or [])[:limit]:
                if isinstance(item, dict):
                    resources.append(self._to_provider_resource(self._normalize_node_item(item)))
        return resources

    def get_resource(self, resource_id: str):
        return self._to_provider_resource(self._fetch_normalized(resource_id, operation="get_resource"))

    def collect_diagnostics(self, resource_id: str):
        normalized = self._fetch_normalized(resource_id, operation="collect_diagnostics")
        rec = normalized["record"]
        stable = normalized["stable"]
        kind = stable.kind
        snapshot: dict[str, Any] = {
            "provider": self.name(),
            "kind": kind,
            "resource_type": kind,
            "id": stable.native_id,
            "name": stable.display_name,
            "namespace": stable.namespace,
            "cluster_id": stable.cluster_id,
            "status": normalized["status_value"],
            "health_status": rec["health_status"],
            "conditions": rec["conditions"],
            "observed_at": normalized["observed_at"],
            "resource_identity": stable.to_dict(),
            "limitations": [
                "Container environment variables, Secrets, and pod logs are not collected.",
            ],
        }
        if kind == "pod":
            snapshot.update({
                "phase": rec["phase"],
                "running": rec["phase"] == "Running",
                "ready_containers": rec["ready_containers"],
                "total_containers": rec["total_containers"],
                "restart_count": rec["restart_count"],
                "node_name": rec["node_name"],
                "container_statuses": rec["container_statuses"],
                "resource_requests": rec["resource_requests"],
                "resource_limits": rec["resource_limits"],
            })
        elif kind == "deployment":
            snapshot.update({
                "running": rec["available_replicas"] > 0,
                "replicas": rec["replicas"],
                "ready_replicas": rec["ready_replicas"],
                "available_replicas": rec["available_replicas"],
                "updated_replicas": rec["updated_replicas"],
            })
        else:
            snapshot.update({
                "running": rec["ready_status"] == "True",
                "ready_status": rec["ready_status"],
                "unschedulable": rec["unschedulable"],
                "kubelet_version": rec["kubelet_version"],
                "os_image": rec["os_image"],
                "architecture": rec["architecture"],
            })
        return snapshot

    def _parse_pod_metrics_item(self, item: dict[str, Any]) -> dict[str, Any]:
        containers_out = []
        total_cpu_nc = 0
        total_mem_bytes = 0
        has_cpu = False
        has_mem = False
        for entry in item.get("containers") or []:
            if not isinstance(entry, dict):
                continue
            usage = entry.get("usage") if isinstance(entry.get("usage"), dict) else {}
            cpu_nc = _parse_cpu_nanocores(usage.get("cpu"))
            mem_b = _parse_memory_bytes(usage.get("memory"))
            if cpu_nc is not None:
                total_cpu_nc += cpu_nc
                has_cpu = True
            if mem_b is not None:
                total_mem_bytes += mem_b
                has_mem = True
            containers_out.append({
                "name": str(entry.get("name") or ""),
                "cpu_nanocores": cpu_nc,
                "cpu_millicores": round(cpu_nc / 1_000_000, 3) if cpu_nc is not None else None,
                "memory_usage_bytes": mem_b,
            })
        timestamp = item.get("timestamp")
        ts_dt = _parse_timestamp(timestamp)
        age_seconds = None
        stale = False
        if ts_dt is not None:
            age_seconds = max(0.0, round((datetime.now(timezone.utc) - ts_dt).total_seconds(), 1))
            stale = age_seconds > _metrics_stale_seconds()
        return {
            "timestamp": timestamp,
            "window": item.get("window"),
            "age_seconds": age_seconds,
            "stale": stale,
            "cpu_nanocores": total_cpu_nc if has_cpu else None,
            "cpu_millicores": round(total_cpu_nc / 1_000_000, 3) if has_cpu else None,
            "memory_usage_bytes": total_mem_bytes if has_mem else None,
            "containers": containers_out,
        }

    def get_metrics(self, resource_id: str, window=None):
        """Return declared/status quantities plus live PodMetrics when enabled.

        Never fabricates CPU/memory usage. When `KUBERNETES_METRICS_ENABLED` is
        false or `metrics-server` is absent/forbidden/unreachable, usage fields
        remain `None` and `metrics_server_available` is `False`.
        """
        normalized = self._fetch_normalized(resource_id, operation="get_metrics")
        rec = normalized["record"]
        stable = normalized["stable"]
        kind = stable.kind
        snapshot: dict[str, Any] = {
            "provider": self.name(),
            "kind": kind,
            "id": stable.native_id,
            "name": stable.display_name,
            "namespace": stable.namespace,
            "cluster_id": stable.cluster_id,
            "metrics_source": "kubernetes_spec_status_only",
            "metrics_server_available": False,
            "metrics_stale": False,
            "metrics_timestamp": None,
            "metrics_window": None,
            "metrics_age_seconds": None,
            "availability": "partial",
            "cpu_nanocores": None,
            "cpu_millicores": None,
            "cpu_percent": None,
            "memory_usage_bytes": None,
            "memory_percent": None,
            "observed_at": normalized["observed_at"],
            "resource_identity": stable.to_dict(),
            "limitations": [],
        }
        if kind == "pod":
            snapshot.update({
                "memory_limit_bytes": rec["resource_limits"]["memory_bytes"],
                "resource_requests": rec["resource_requests"],
                "resource_limits": rec["resource_limits"],
                "restart_count": rec["restart_count"],
                "ready_containers": rec["ready_containers"],
                "total_containers": rec["total_containers"],
            })
            if not self.is_metrics_enabled():
                snapshot["limitations"].append(
                    "metrics-server collection is disabled (set KUBERNETES_METRICS_ENABLED=true with read-only metrics.k8s.io RBAC)."
                )
            else:
                ns = rec["namespace"]
                pod_name = rec["name"]
                metrics_path = (
                    f"/apis/metrics.k8s.io/v1beta1/namespaces/{quote(ns, safe='')}/pods/{quote(pod_name, safe='')}"
                )
                try:
                    raw_pm = self._get_json(metrics_path, operation="get_pod_metrics")
                    parsed = self._parse_pod_metrics_item(raw_pm)
                    snapshot["metrics_source"] = "kubernetes_metrics_server"
                    snapshot["metrics_server_available"] = True
                    snapshot["metrics_timestamp"] = parsed["timestamp"]
                    snapshot["metrics_window"] = parsed["window"]
                    snapshot["metrics_age_seconds"] = parsed["age_seconds"]
                    snapshot["metrics_stale"] = parsed["stale"]
                    snapshot["cpu_nanocores"] = parsed["cpu_nanocores"]
                    snapshot["cpu_millicores"] = parsed["cpu_millicores"]
                    snapshot["memory_usage_bytes"] = parsed["memory_usage_bytes"]
                    snapshot["container_usage"] = parsed["containers"]
                    if parsed["timestamp"]:
                        snapshot["observed_at"] = parsed["timestamp"]
                    lim_cpu = rec["resource_limits"]["cpu_millicores"]
                    lim_mem = rec["resource_limits"]["memory_bytes"]
                    if parsed["cpu_millicores"] is not None and lim_cpu and lim_cpu > 0:
                        snapshot["cpu_percent"] = round((parsed["cpu_millicores"] / lim_cpu) * 100.0, 2)
                    if parsed["memory_usage_bytes"] is not None and lim_mem and lim_mem > 0:
                        snapshot["memory_percent"] = round((parsed["memory_usage_bytes"] / lim_mem) * 100.0, 2)
                    if parsed["stale"]:
                        snapshot["availability"] = "stale"
                        snapshot["limitations"].append(
                            f"metrics-server sample is stale ({int(parsed['age_seconds'] or 0)}s old)."
                        )
                    else:
                        snapshot["availability"] = "collected"
                except ProviderOperationError as exc:
                    snapshot["metrics_server_error"] = exc.code
                    snapshot["limitations"].append(
                        f"metrics-server usage unavailable ({exc.code}); returning declared requests/limits and status counts only."
                    )
        elif kind == "deployment":
            snapshot.update({
                "replicas": rec["replicas"],
                "ready_replicas": rec["ready_replicas"],
                "available_replicas": rec["available_replicas"],
                "updated_replicas": rec["updated_replicas"],
            })
            snapshot["limitations"].append(
                "Deployment-level aggregated PodMetrics usage is not collected; only replica counts are returned."
            )
        else:
            snapshot.update({
                "memory_limit_bytes": rec["allocatable"]["memory_bytes"],
                "allocatable": rec["allocatable"],
                "capacity": rec["capacity"],
            })
            snapshot["limitations"].append(
                "Cluster-scoped node metrics (metrics.k8s.io/nodes) are not collected in this namespace-scoped slice."
            )
        return snapshot

    def get_logs(self, resource_id: str, window=None):
        """Fetch bounded, timestamped, secret-redacted pod logs (opt-in default OFF).

        Requires ``KUBERNETES_LOGS_ENABLED=true`` and namespace-scoped
        ``pods/log`` ``get`` RBAC permission.
        """
        if not self.is_logs_enabled():
            self._raise_unsupported("get_logs")
        kind, ns, pod_name = _parse_resource_ref(resource_id, self._default_namespace())
        if kind != "pod":
            raise ProviderOperationError(
                provider=self.name(),
                operation="get_logs",
                code="unsupported_resource_kind",
                message="Kubernetes logs are only supported for pods.",
                status_code=400,
            )

        tail = _DEFAULT_LOG_TAIL
        max_bytes = _DEFAULT_LOG_BYTES
        container = None
        since_seconds = None
        previous = False
        if isinstance(window, dict):
            if isinstance(window.get("tail"), int) and not isinstance(window.get("tail"), bool):
                tail = max(1, min(_MAX_LOG_TAIL, window["tail"]))
            if isinstance(window.get("max_bytes"), int) and not isinstance(window.get("max_bytes"), bool):
                max_bytes = max(1, min(_MAX_LOG_BYTES, window["max_bytes"]))
            if isinstance(window.get("since_seconds"), int) and not isinstance(window.get("since_seconds"), bool):
                since_seconds = max(1, min(3600, window["since_seconds"]))
            if isinstance(window.get("previous"), bool):
                previous = window["previous"]
            raw_container = window.get("container")
            if isinstance(raw_container, str) and raw_container.strip():
                container = _validate_name(raw_container, "container")

        params: dict[str, Any] = {
            "tailLines": tail,
            "timestamps": "true",
            "previous": "true" if previous else "false",
        }
        if container:
            params["container"] = container
        if since_seconds is not None:
            params["sinceSeconds"] = since_seconds

        resolved_ns = ns or "default"
        path = f"/api/v1/namespaces/{quote(resolved_ns, safe='')}/pods/{quote(pod_name, safe='')}/log"
        raw_text, raw_truncated = self._get_text(path, params=params, operation="get_logs")

        redacted = redact_log_secrets(raw_text)
        lines = redacted.splitlines()
        line_truncated = len(lines) > tail
        limited_text = "\n".join(lines[-tail:])
        encoded = limited_text.encode("utf-8", errors="replace")
        byte_truncated = len(encoded) > max_bytes
        bounded = (
            encoded[-max_bytes:].decode("utf-8", errors="replace")
            if byte_truncated
            else limited_text
        )
        return {
            "provider": self.name(),
            "kind": "pod",
            "name": f"{resolved_ns}/{pod_name}",
            "namespace": resolved_ns,
            "pod": pod_name,
            "container": container,
            "tail": tail,
            "max_bytes": max_bytes,
            "logs": bounded,
            "line_count": len(bounded.splitlines()) if bounded else 0,
            "byte_count": len(bounded.encode("utf-8", errors="replace")),
            "redacted": True,
            "truncated": raw_truncated or line_truncated or byte_truncated,
            "previous": previous,
        }
