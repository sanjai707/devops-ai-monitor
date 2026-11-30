"""Read-only Kubernetes provider contract.

No Kubernetes SDK is imported and no cluster connection is attempted in this
phase. Methods define the future Docker-provider parity surface and fail
explicitly until the connector is implemented and configured.
"""
import os

from providers.base import InfrastructureProvider


class KubernetesNotConfigured(RuntimeError):
    """Raised when Kubernetes operations are requested before connector setup."""


class KubernetesProvider(InfrastructureProvider):
    @property
    def enabled(self):
        return os.getenv("KUBERNETES_ENABLED", "false").strip().lower() in {
            "1", "true", "yes", "on",
        }

    def name(self):
        return "kubernetes"

    def status(self):
        return {
            "provider": "kubernetes",
            "enabled": self.enabled,
            "connected": False,
            "integration_stage": "contract_prepared",
            "production_ready": False,
            "error": "connector_not_implemented",
            "message": "No Kubernetes client, credentials, or cluster connection is configured.",
            "read_only": True,
            "write_operations_enabled": False,
            "autonomous_remediation": False,
        }

    def _not_configured(self):
        if not self.enabled:
            raise KubernetesNotConfigured("Kubernetes integration is disabled")
        raise KubernetesNotConfigured(
            "Kubernetes adapter is not implemented; no cluster request was made"
        )

    def list_resources(self):
        self._not_configured()

    def list_namespaces(self):
        self._not_configured()

    def list_nodes(self):
        self._not_configured()

    def list_pods(self, namespace):
        self._not_configured()

    def pod_diagnostics(self, namespace, pod_name):
        self._not_configured()

    def pod_metrics(self, namespace, pod_name):
        self._not_configured()

    def pod_logs(self, namespace, pod_name, tail=150):
        self._not_configured()

    def namespace_events(self, namespace, limit=100):
        self._not_configured()
