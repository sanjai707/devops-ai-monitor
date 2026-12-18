import os

import docker

from providers.base import (
    InfrastructureProvider,
    ProviderCapability,
    ProviderOperationError,
    ProviderResource,
    ProviderState,
    ProviderStatus,
    ResourceIdentity,
)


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
                identity = ResourceIdentity(
                    organization_id=os.getenv("ORGANIZATION_ID", "default"),
                    environment_id=os.getenv("ENVIRONMENT_ID", "local"),
                    provider=self.name(),
                    resource_type="container",
                    resource_id=container.id,
                )
                resources.append(
                    ProviderResource(
                        identity=identity,
                        name=container.name,
                        status=container.status,
                    ).to_dict()
                )
            return resources
        except docker.errors.DockerException as exc:
            raise ProviderOperationError(
                provider=self.name(),
                operation="list_resources",
                code="provider_unavailable",
                message=f"Docker inventory unavailable ({type(exc).__name__}).",
                status_code=503,
                retryable=True,
            ) from exc
        finally:
            client.close()

    def get_resource(self, resource_id):
        client = self._new_client()
        try:
            client.ping()
            container = client.containers.get(resource_id)
            container.reload()
            identity = ResourceIdentity(
                organization_id=os.getenv("ORGANIZATION_ID", "default"),
                environment_id=os.getenv("ENVIRONMENT_ID", "local"),
                provider=self.name(),
                resource_type="container",
                resource_id=container.id,
            )
            return ProviderResource(
                identity=identity,
                name=container.name,
                status=container.status,
            ).to_dict()
        except docker.errors.NotFound as exc:
            raise ProviderOperationError(
                provider=self.name(),
                operation="get_resource",
                code="resource_not_found",
                message="Provider resource not found.",
                status_code=404,
            ) from exc
        except docker.errors.DockerException as exc:
            raise ProviderOperationError(
                provider=self.name(),
                operation="get_resource",
                code="provider_unavailable",
                message=f"Docker lookup unavailable ({type(exc).__name__}).",
                status_code=503,
                retryable=True,
            ) from exc
        finally:
            client.close()
