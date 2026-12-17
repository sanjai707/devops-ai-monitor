import unittest
from unittest.mock import Mock

from providers import DockerProvider
from providers.base import InfrastructureProvider, ProviderState
from provider_registry import ProviderRegistry


class ProviderRegistryTests(unittest.TestCase):
    def test_register_and_lookup_provider(self):
        provider = DockerProvider(client_factory=Mock())
        registry = ProviderRegistry([provider])
        self.assertIs(registry.get("docker"), provider)
        self.assertEqual(registry.names(), ("docker",))

    def test_duplicate_provider_names_are_rejected(self):
        first = DockerProvider(client_factory=Mock())
        second = DockerProvider(client_factory=Mock())
        registry = ProviderRegistry([first])
        with self.assertRaisesRegex(ValueError, "already registered"):
            registry.register(second)

    def test_bad_provider_status_is_isolated_and_degraded(self):
        provider = Mock(spec=InfrastructureProvider)
        provider.name.return_value = "broken"
        provider.capabilities.return_value = ("resource_inventory",)
        provider.status.side_effect = RuntimeError("internal connector details")
        registry = ProviderRegistry([provider])

        result = registry.statuses()
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["provider"], "broken")
        self.assertEqual(result[0]["state"], ProviderState.DEGRADED.value)
        self.assertEqual(result[0]["error"], "RuntimeError")
        self.assertNotIn("internal connector details", result[0]["message"])


if __name__ == "__main__":
    unittest.main()
