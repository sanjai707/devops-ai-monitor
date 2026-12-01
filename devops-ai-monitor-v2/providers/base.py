import json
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


@dataclass(frozen=True)
class ProviderResource:
    identity: ResourceIdentity
    name: str
    status: str
    observed_at: Optional[str] = None
    metadata: Optional[dict[str, Any]] = None

    def to_dict(self):
        return {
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


@dataclass(frozen=True)
class ProviderStatus:
    provider: str
    state: ProviderState
    enabled: bool
    connected: bool
    capabilities: tuple[str, ...] = ()
    error: Optional[str] = None
    message: Optional[str] = None

    def to_dict(self):
        result = asdict(self)
        result["state"] = self.state.value
        result["capabilities"] = list(self.capabilities)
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
