"""Experimental Kubernetes provider contract.

This milestone prepares a read-only provider beside Docker. It deliberately
does not load a Kubernetes SDK, kubeconfig, service-account token, or make
cluster network calls.
"""
import os

from providers.base import InfrastructureProvider


class KubernetesProviderError(RuntimeError):
    """Typed provider error translated to a stable API response."""

    def __init__(self, code, message, status_code=501):
        super().__init__(message)
        self.code = code
        self.status_code = status_code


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
            "provider": self.name(),
            "enabled": self.enabled,
            "connected": False,
            "integration_stage": "api_contract_prepared",
            "connection_mode": "not_configured",
            "configuration_present": False,
            "production_ready": False,
            "read_only": True,
            "write_operations_enabled": False,
            "autonomous_remediation": False,
            "error": "connector_not_implemented",
            "message": (
                "The Kubernetes API contract is prepared, but no cluster client "
                "or credentials are configured. No cluster connection is attempted."
            ),
        }

    def _require_connector(self):
        if not self.enabled:
            raise KubernetesProviderError(
                "integration_disabled",
                "Kubernetes integration is disabled by KUBERNETES_ENABLED.",
                status_code=503,
            )
        raise KubernetesProviderError(
            "connector_not_implemented",
            "The Kubernetes connector is not implemented in this milestone. No cluster request was made.",
            status_code=501,
        )

    def list_resources(self):
        self._require_connector()

    def list_namespaces(self):
        self._require_connector()

    def list_nodes(self):
        self._require_connector()

    def list_pods(self, namespace):
        self._require_connector()

    def pod_diagnostics(self, namespace, pod_name):
        self._require_connector()

    def pod_metrics(self, namespace, pod_name):
        self._require_connector()

    def pod_logs(self, namespace, pod_name, tail=150):
        self._require_connector()

    def namespace_events(self, namespace, limit=100):
        self._require_connector()
