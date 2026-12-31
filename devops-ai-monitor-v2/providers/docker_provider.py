"""Docker Engine implementation of the shared InfrastructureProvider contract.

Provides parity for inventory, lookup, diagnostics, metrics, bounded events,
and bounded secret-redacted logs using the existing read-only Docker SDK path.
"""

import os
from datetime import datetime, timedelta, timezone

import docker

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

DEFAULT_EVENT_ALLOWLIST = ("stop", "die", "kill", "oom", "restart", "health_status")


def container_image_name(container):
    attrs = getattr(container, "attrs", None) or {}
    config = attrs.get("Config") or {}
    return config.get("Image") or attrs.get("Image") or "unknown"


def diagnostic_snapshot_for_container(container):
    """Build the canonical Docker diagnostics snapshot without mutating the container."""
    attrs = getattr(container, "attrs", None) or {}
    state = attrs.get("State") or {}
    host_config = attrs.get("HostConfig") or {}
    restart_policy = host_config.get("RestartPolicy") or {}
    health = state.get("Health") or {}
    return {
        "id": container.short_id,
        "name": container.name,
        "image": container_image_name(container),
        "status": state.get("Status", container.status),
        "running": state.get("Running"),
        "paused": state.get("Paused"),
        "restarting": state.get("Restarting"),
        "health_status": health.get("Status"),
        "health_failing_streak": health.get("FailingStreak", 0),
        "exit_code": state.get("ExitCode"),
        "oom_killed": state.get("OOMKilled"),
        "error": state.get("Error"),
        "restart_count": attrs.get("RestartCount", 0),
        "restart_policy": restart_policy.get("Name"),
        "started_at": state.get("StartedAt"),
        "finished_at": state.get("FinishedAt"),
    }


def metrics_snapshot_for_container(container):
    """Compute a read-only CPU, memory, and cumulative network snapshot."""
    stats = container.stats(stream=False)
    if isinstance(stats, list):
        stats = stats[0]

    cpu_stats = stats.get("cpu_stats", {})
    precpu_stats = stats.get("precpu_stats", {})
    cpu_usage = cpu_stats.get("cpu_usage", {})
    precpu_usage = precpu_stats.get("cpu_usage", {})

    cpu_delta = cpu_usage.get("total_usage", 0) - precpu_usage.get("total_usage", 0)
    system_delta = (
        cpu_stats.get("system_cpu_usage", 0) - precpu_stats.get("system_cpu_usage", 0)
    )
    online_cpus = cpu_stats.get("online_cpus")
    if not online_cpus:
        online_cpus = len(cpu_usage.get("percpu_usage") or []) or 1

    cpu_percent = 0.0
    if cpu_delta > 0 and system_delta > 0:
        cpu_percent = (cpu_delta / system_delta) * online_cpus * 100.0

    memory_stats = stats.get("memory_stats", {})
    usage = memory_stats.get("usage", 0)
    cache = memory_stats.get("stats", {}).get("cache", 0)
    if cache:
        usage = max(0, usage - cache)
    limit = memory_stats.get("limit", 0)
    memory_percent = (usage / limit * 100.0) if limit else 0.0

    networks = stats.get("networks", {}) or {}
    network_rx_bytes = sum(iface.get("rx_bytes", 0) for iface in networks.values())
    network_tx_bytes = sum(iface.get("tx_bytes", 0) for iface in networks.values())

    return {
        "id": container.short_id,
        "name": container.name,
        "cpu_percent": round(cpu_percent, 2),
        "memory_usage_bytes": usage,
        "memory_limit_bytes": limit,
        "memory_percent": round(memory_percent, 2),
        "network_rx_bytes": network_rx_bytes,
        "network_tx_bytes": network_tx_bytes,
        "network_interfaces": sorted(networks),
    }


def _identity_for_container(container):
    attrs = getattr(container, "attrs", None) or {}
    config = attrs.get("Config") or {}
    labels = config.get("Labels") if isinstance(config.get("Labels"), dict) else None
    raw_id = getattr(container, "id", None)
    native_id = (
        raw_id
        if isinstance(raw_id, str) and raw_id.strip()
        else str(getattr(container, "short_id", "unknown"))
    )
    raw_name = getattr(container, "name", None)
    display_name = raw_name if isinstance(raw_name, str) and raw_name.strip() else native_id
    org = os.getenv("ORGANIZATION_ID", "default")
    env = os.getenv("ENVIRONMENT_ID", "local")
    legacy = ResourceIdentity(
        organization_id=org,
        environment_id=env,
        provider="docker",
        resource_type="container",
        resource_id=native_id,
    )
    stable = build_stable_resource_identity(
        provider="docker",
        kind="container",
        native_id=native_id,
        display_name=display_name,
        labels=labels,
        organization_id=org,
        environment_id=env,
    )
    return legacy, stable


class DockerProvider(InfrastructureProvider):
    def __init__(self, client_factory=None):
        self.client_factory = client_factory

    def _new_client(self):
        return self.client_factory() if self.client_factory else docker.from_env()

    def name(self):
        return "docker"

    def capabilities(self):
        return (
            ProviderCapability.RESOURCE_INVENTORY.value,
            ProviderCapability.RESOURCE_LOOKUP.value,
            ProviderCapability.METRICS.value,
            ProviderCapability.EVENTS.value,
            ProviderCapability.LOGS.value,
            ProviderCapability.DIAGNOSTICS.value,
            ProviderCapability.FOLLOWUP_EVIDENCE.value,
        )

    def status(self):
        client = None
        try:
            client = self._new_client()
            client.ping()
            return ProviderStatus(
                provider=self.name(),
                state=ProviderState.HEALTHY,
                enabled=True,
                connected=True,
                capabilities=self.capabilities(),
            ).to_dict()
        except Exception as exc:
            return ProviderStatus(
                provider=self.name(),
                state=ProviderState.UNREACHABLE,
                enabled=True,
                connected=False,
                capabilities=self.capabilities(),
                error=type(exc).__name__,
                message="Docker Engine could not be reached.",
            ).to_dict()
        finally:
            if client is not None:
                client.close()

    def _get_container(self, client, resource_id, operation):
        try:
            container = client.containers.get(resource_id)
            container.reload()
            return container
        except docker.errors.NotFound as exc:
            raise ProviderOperationError(
                provider=self.name(),
                operation=operation,
                code="not_found",
                message="Container not found",
                status_code=404,
            ) from exc

    def list_resources(self, scope=None):
        resource_ids = None
        if scope is not None:
            if not isinstance(scope, dict):
                raise ValueError("Docker resource scope must be an object")
            unsupported = set(scope) - {"resource_ids"}
            if unsupported:
                raise ValueError(
                    "Unsupported Docker scope fields: "
                    + ", ".join(sorted(unsupported))
                )
            requested_ids = scope.get("resource_ids")
            if requested_ids is not None:
                if not isinstance(requested_ids, list) or not all(
                    isinstance(item, str) and item for item in requested_ids
                ):
                    raise ValueError("scope.resource_ids must be a string array")
                resource_ids = set(requested_ids)

        client = self._new_client()
        try:
            client.ping()
            resources = []
            for container in client.containers.list(all=True):
                if resource_ids is not None and not (
                    container.id in resource_ids
                    or container.short_id in resource_ids
                ):
                    continue
                identity, stable = _identity_for_container(container)
                resources.append(
                    ProviderResource(
                        identity=identity,
                        name=container.name,
                        status=container.status,
                        stable_identity=stable,
                    ).to_dict()
                )
            return resources
        finally:
            client.close()

    def get_resource(self, resource_id):
        client = self._new_client()
        try:
            client.ping()
            container = self._get_container(client, resource_id, "get_resource")
            identity, stable = _identity_for_container(container)
            return ProviderResource(
                identity=identity,
                name=container.name,
                status=container.status,
                stable_identity=stable,
            ).to_dict()
        finally:
            client.close()

    def collect_diagnostics(self, resource_id):
        client = self._new_client()
        try:
            client.ping()
            container = self._get_container(client, resource_id, "collect_diagnostics")
            snapshot = diagnostic_snapshot_for_container(container)
            _, stable = _identity_for_container(container)
            snapshot["provider"] = self.name()
            snapshot["resource_identity"] = stable.to_dict()
            return snapshot
        except ProviderOperationError:
            raise
        except docker.errors.APIError as exc:
            raise ProviderOperationError(
                provider=self.name(),
                operation="collect_diagnostics",
                code="provider_unavailable",
                message=f"Docker diagnostics unavailable ({type(exc).__name__})",
                status_code=503,
                retryable=True,
            ) from exc
        finally:
            client.close()

    def get_metrics(self, resource_id, window=None):
        client = self._new_client()
        try:
            client.ping()
            container = self._get_container(client, resource_id, "get_metrics")
            if container.status != "running":
                raise ProviderOperationError(
                    provider=self.name(),
                    operation="get_metrics",
                    code="resource_not_running",
                    message="Metrics are unavailable because the container is not running",
                    status_code=409,
                )
            snapshot = metrics_snapshot_for_container(container)
            snapshot["provider"] = self.name()
            return snapshot
        except ProviderOperationError:
            raise
        except docker.errors.APIError as exc:
            raise ProviderOperationError(
                provider=self.name(),
                operation="get_metrics",
                code="provider_unavailable",
                message=f"Docker metrics unavailable ({type(exc).__name__})",
                status_code=503,
                retryable=True,
            ) from exc
        finally:
            client.close()

    def get_events(self, resource_id, window=None):
        limit = 100
        since = int((datetime.now(timezone.utc) - timedelta(hours=1)).timestamp())
        until = int(datetime.now(timezone.utc).timestamp())
        if isinstance(window, dict):
            if isinstance(window.get("limit"), int):
                limit = max(1, min(100, window["limit"]))
            if isinstance(window.get("since"), int):
                since = window["since"]
            if isinstance(window.get("until"), int):
                until = window["until"]
        client = self._new_client()
        try:
            client.ping()
            container = self._get_container(client, resource_id, "get_events")
            events = []
            for event in client.events(
                decode=True,
                filters={"container": [container.id], "event": list(DEFAULT_EVENT_ALLOWLIST)},
                since=since,
                until=until,
            ):
                events.append(event)
                if len(events) >= limit:
                    break
            return events
        except ProviderOperationError:
            raise
        except docker.errors.APIError as exc:
            raise ProviderOperationError(
                provider=self.name(),
                operation="get_events",
                code="provider_unavailable",
                message=f"Docker events unavailable ({type(exc).__name__})",
                status_code=503,
                retryable=True,
            ) from exc
        finally:
            client.close()

    def get_logs(self, resource_id, window=None):
        tail = 150
        max_bytes = 20_000
        if isinstance(window, dict):
            if isinstance(window.get("tail"), int):
                tail = max(1, min(300, window["tail"]))
            if isinstance(window.get("max_bytes"), int):
                max_bytes = max(1, min(20_000, window["max_bytes"]))
        client = self._new_client()
        try:
            client.ping()
            container = self._get_container(client, resource_id, "get_logs")
            raw = container.logs(tail=tail, timestamps=True, stdout=True, stderr=True)
            if isinstance(raw, bytes):
                raw = raw.decode("utf-8", errors="replace")
            elif not isinstance(raw, str):
                raw = str(raw or "")
            from ai_investigator import redact_log_secrets

            redacted = redact_log_secrets(raw)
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
                "container": container.name,
                "tail": tail,
                "logs": bounded,
                "redacted": True,
                "truncated": line_truncated or byte_truncated,
            }
        except ProviderOperationError:
            raise
        except docker.errors.APIError as exc:
            raise ProviderOperationError(
                provider=self.name(),
                operation="get_logs",
                code="provider_unavailable",
                message=f"Docker logs unavailable ({type(exc).__name__})",
                status_code=503,
                retryable=True,
            ) from exc
        finally:
            client.close()
