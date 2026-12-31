import hashlib
import json
import os
from abc import ABC, abstractmethod
from dataclasses import asdict, dataclass
from enum import Enum
from typing import Any, Optional


class ProviderState(str, Enum):
    DISABLED = "disabled"
    MISCONFIGURED = "misconfigured"
    UNREACHABLE = "unreachable"
    UNAUTHORIZED = "unauthorized"
    UNSUPPORTED = "unsupported"
    DEGRADED = "degraded"
    HEALTHY = "healthy"


class ProviderCapability(str, Enum):
    RESOURCE_INVENTORY = "resource_inventory"
    RESOURCE_LOOKUP = "resource_lookup"
    METRICS = "metrics"
    EVENTS = "events"
    LOGS = "logs"
    DIAGNOSTICS = "diagnostics"
    FOLLOWUP_EVIDENCE = "followup_evidence"


@dataclass(frozen=True)
class ResourceIdentity:
    organization_id: str
    environment_id: str
    provider: str
    resource_type: str
    resource_id: str
    account_id: Optional[str] = None
    cluster_id: Optional[str] = None

    def __post_init__(self):
        required = (
            "organization_id",
            "environment_id",
            "provider",
            "resource_type",
            "resource_id",
        )
        for field in required:
            value = getattr(self, field)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{field} must not be empty")

    @property
    def canonical_id(self):
        return "resource:v1:" + json.dumps(
            asdict(self),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        )


def _sha256_prefix(value: str, length: int = 16) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:length]


def normalize_display_name(name: Optional[str], fallback: str = "") -> str:
    cleaned = str(name or "").strip().lstrip("/")
    return cleaned or str(fallback or "").strip()


def extract_stable_label_spec(
    provider: str,
    labels: Optional[dict[str, Any]],
    resource_name: Optional[str] = None,
) -> Optional[dict[str, str]]:
    """Extract deterministic provider labels that survive container/pod recreation.

    Explicitly includes replica/container-number discriminators so scaled peers
    never silently merge into one identity.
    """
    if not isinstance(labels, dict) or not labels:
        return None
    explicit_key = labels.get("devops-ai-monitor.resource-key")
    if isinstance(explicit_key, str) and explicit_key.strip():
        return {"resource_key": explicit_key.strip()[:200]}

    if provider == "docker":
        project = labels.get("com.docker.compose.project")
        service = labels.get("com.docker.compose.service")
        if isinstance(project, str) and project.strip() and isinstance(service, str) and service.strip():
            spec = {
                "compose_project": project.strip()[:120],
                "compose_service": service.strip()[:120],
            }
            container_number = labels.get("com.docker.compose.container-number")
            if container_number is not None and str(container_number).strip():
                spec["container_number"] = str(container_number).strip()[:20]
            return spec
        return None

    if provider == "kubernetes":
        instance = labels.get("app.kubernetes.io/instance")
        app_name = labels.get("app.kubernetes.io/name")
        if isinstance(instance, str) and instance.strip() and isinstance(app_name, str) and app_name.strip():
            spec = {
                "app_instance": instance.strip()[:120],
                "app_name": app_name.strip()[:120],
            }
            if isinstance(resource_name, str) and resource_name.strip():
                spec["resource_name"] = resource_name.strip()[:253]
            return spec
        return None

    return None


@dataclass(frozen=True)
class StableResourceIdentity:
    """Collision-safe resource identity designed to survive recreation where supported."""

    provider: str
    kind: str
    native_id: str
    display_name: str
    stable_key: str
    identity_basis: str
    canonical_id: str
    organization_id: str
    environment_id: str
    cluster_id: Optional[str] = None
    account_id: Optional[str] = None
    namespace: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def build_stable_resource_identity(
    *,
    provider: str,
    kind: str,
    native_id: str,
    display_name: Optional[str] = None,
    labels: Optional[dict[str, Any]] = None,
    organization_id: Optional[str] = None,
    environment_id: Optional[str] = None,
    cluster_id: Optional[str] = None,
    account_id: Optional[str] = None,
    namespace: Optional[str] = None,
) -> StableResourceIdentity:
    """Build a deterministic, collision-safe StableResourceIdentity.

    Precedence for ``stable_key`` (scoped by org/env/cluster/account and optional namespace):
    1. ``label``: explicit ``devops-ai-monitor.resource-key`` or compose/k8s app labels
       (includes replica/resource-name discriminator so distinct peers never merge).
    2. ``name_fallback``: non-empty display name distinct from native_id.
    3. ``native_id``: provider-native ID when no label or distinct name exists.
    """
    norm_provider = str(provider or "").strip().lower()
    norm_kind = str(kind or "").strip().lower()
    norm_native = str(native_id or "").strip()
    org = str(organization_id or os.getenv("ORGANIZATION_ID", "default")).strip() or "default"
    env = str(environment_id or os.getenv("ENVIRONMENT_ID", "local")).strip() or "local"
    norm_cluster = str(cluster_id).strip() if isinstance(cluster_id, str) and cluster_id.strip() else None
    norm_account = str(account_id).strip() if isinstance(account_id, str) and account_id.strip() else None
    norm_namespace = str(namespace).strip() if isinstance(namespace, str) and namespace.strip() else None

    # Validate required fields via existing ResourceIdentity contract.
    base_identity = ResourceIdentity(
        organization_id=org,
        environment_id=env,
        provider=norm_provider,
        resource_type=norm_kind,
        resource_id=norm_native,
        account_id=norm_account,
        cluster_id=norm_cluster,
    )
    resolved_name = normalize_display_name(display_name, fallback=norm_native)
    label_spec = extract_stable_label_spec(
        norm_provider,
        labels,
        resource_name=resolved_name if norm_provider == "kubernetes" else None,
    )

    scope_dict = {
        "organization_id": org,
        "environment_id": env,
        "provider": norm_provider,
        "kind": norm_kind,
        "cluster_id": norm_cluster,
        "account_id": norm_account,
    }
    if norm_namespace is not None:
        scope_dict["namespace"] = norm_namespace
    if label_spec is not None:
        basis = "label"
        payload = {**scope_dict, "basis": basis, "labels": label_spec}
    elif resolved_name and resolved_name != norm_native:
        basis = "name_fallback"
        payload = {**scope_dict, "basis": basis, "display_name": resolved_name}
    else:
        basis = "native_id"
        payload = {**scope_dict, "basis": basis, "native_id": norm_native}

    digest = _sha256_prefix(
        json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True),
        length=16,
    )
    stable_key = f"{norm_provider}:{norm_kind}:{basis}:{digest}"

    return StableResourceIdentity(
        provider=norm_provider,
        kind=norm_kind,
        native_id=norm_native,
        display_name=resolved_name,
        stable_key=stable_key,
        identity_basis=basis,
        canonical_id=base_identity.canonical_id,
        organization_id=org,
        environment_id=env,
        cluster_id=norm_cluster,
        account_id=norm_account,
        namespace=norm_namespace,
    )


def build_legacy_docker_identity(container_id: str, container_name: Optional[str] = None) -> dict[str, Any]:
    """Additive read-time identity enrichment for pre-9A SQLite Docker records."""
    return build_stable_resource_identity(
        provider="docker",
        kind="container",
        native_id=str(container_id or "unknown"),
        display_name=container_name,
    ).to_dict()


SOURCE_CAPABILITY_REQUIREMENTS = {
    "inspection": ProviderCapability.DIAGNOSTICS.value,
    "metric": ProviderCapability.METRICS.value,
    "docker_event": ProviderCapability.EVENTS.value,
    "kubernetes_event": ProviderCapability.EVENTS.value,
    "log": ProviderCapability.LOGS.value,
}


@dataclass(frozen=True)
class ProviderResource:
    identity: ResourceIdentity
    name: str
    status: str
    observed_at: Optional[str] = None
    metadata: Optional[dict[str, Any]] = None
    stable_identity: Optional[StableResourceIdentity] = None

    def to_dict(self):
        result = {
            "provider": self.identity.provider,
            "id": self.identity.resource_id,
            "name": self.name,
            "status": self.status,
            "resource_type": self.identity.resource_type,
            "canonical_resource_id": self.identity.canonical_id,
            "identity": asdict(self.identity),
            "observed_at": self.observed_at,
            "metadata": self.metadata or {},
        }
        if self.stable_identity is not None:
            result["stable_key"] = self.stable_identity.stable_key
            result["identity_basis"] = self.stable_identity.identity_basis
            result["display_name"] = self.stable_identity.display_name
            result["resource_identity"] = self.stable_identity.to_dict()
        return result


@dataclass(frozen=True)
class ProviderStatus:
    provider: str
    state: ProviderState
    enabled: bool
    connected: bool
    capabilities: tuple[str, ...] = ()
    error: Optional[str] = None
    message: Optional[str] = None
    capability_details: Optional[dict[str, str]] = None

    def to_dict(self):
        result = asdict(self)
        result["state"] = self.state.value
        result["capabilities"] = list(self.capabilities)
        if self.capability_details is None:
            result.pop("capability_details", None)
        return result


class ProviderOperationError(RuntimeError):
    def __init__(
        self,
        provider: str,
        operation: str,
        code: str,
        message: str,
        status_code: int = 501,
        retryable: bool = False,
    ):
        super().__init__(message)
        self.provider = provider
        self.operation = operation
        self.code = code
        self.status_code = status_code
        self.retryable = retryable


class InfrastructureProvider(ABC):
    @abstractmethod
    def name(self):
        raise NotImplementedError

    @abstractmethod
    def status(self):
        raise NotImplementedError

    @abstractmethod
    def list_resources(self, scope=None):
        raise NotImplementedError

    def capabilities(self):
        return ()

    def health(self):
        """Return structured provider health derived from status()."""
        current = self.status()
        return {
            "provider": current.get("provider", self.name()),
            "healthy": current.get("state") == ProviderState.HEALTHY.value,
            "state": current.get("state"),
            "connected": bool(current.get("connected")),
            "error": current.get("error"),
            "message": current.get("message"),
        }

    def get_resource(self, resource_id):
        self._raise_unsupported("get_resource")

    def get_metrics(self, resource_id, window=None):
        self._raise_unsupported("get_metrics")

    def get_events(self, resource_id, window=None):
        self._raise_unsupported("get_events")

    def get_logs(self, resource_id, window=None):
        self._raise_unsupported("get_logs")

    def collect_diagnostics(self, resource_id):
        self._raise_unsupported("collect_diagnostics")

    def _raise_unsupported(self, operation):
        raise ProviderOperationError(
            provider=self.name(),
            operation=operation,
            code="unsupported_capability",
            message=f"{self.name()} does not support {operation}.",
        )


def unconfigured_provider_status(provider: str, enabled: bool):
    state = ProviderState.MISCONFIGURED if enabled else ProviderState.DISABLED
    return ProviderStatus(
        provider=provider,
        state=state,
        enabled=enabled,
        connected=False,
        error="configuration_missing" if enabled else None,
        message=(
            f"{provider} is enabled but has no configured connector."
            if enabled
            else f"{provider} integration is disabled."
        ),
    ).to_dict()
