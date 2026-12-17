"""Small registry for infrastructure adapters.

The registry deliberately only owns adapter discovery/status. Monitoring, incident
persistence and AI evidence ingestion are not silently routed through it until an
adapter advertises and implements the required capabilities.
"""
from typing import Iterable

from providers.base import InfrastructureProvider, ProviderState, ProviderStatus


class ProviderRegistry:
    def __init__(self, providers: Iterable[InfrastructureProvider] = ()):
        self._providers = {}
        for provider in providers:
            self.register(provider)

    def register(self, provider: InfrastructureProvider):
        if not isinstance(provider, InfrastructureProvider):
            raise TypeError("provider must implement InfrastructureProvider")
        name = provider.name()
        if not isinstance(name, str) or not name.strip():
            raise ValueError("provider name must not be empty")
        if name in self._providers:
            raise ValueError(f"provider {name!r} is already registered")
        self._providers[name] = provider
        return provider

    def get(self, name: str):
        return self._providers.get(name)

    def names(self):
        return tuple(sorted(self._providers))

    def statuses(self):
        """Return adapter status snapshots without allowing one adapter to break the list."""
        snapshots = []
        for name in self.names():
            provider = self._providers[name]
            try:
                snapshot = provider.status()
                if not isinstance(snapshot, dict) or snapshot.get("provider") != name:
                    raise ValueError("provider returned an invalid status snapshot")
                snapshots.append(snapshot)
            except Exception as exc:
                try:
                    capabilities = tuple(provider.capabilities())
                except Exception:
                    capabilities = ()
                snapshots.append(
                    ProviderStatus(
                        provider=name,
                        state=ProviderState.DEGRADED,
                        enabled=True,
                        connected=False,
                        capabilities=capabilities,
                        error=type(exc).__name__,
                        message="Provider status collection failed.",
                    ).to_dict()
                )
        return snapshots
