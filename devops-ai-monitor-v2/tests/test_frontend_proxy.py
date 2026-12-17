import importlib.util
import unittest
from pathlib import Path
from unittest.mock import patch


SERVE_PATH = Path(__file__).parents[1] / "frontend" / "serve.py"
SPEC = importlib.util.spec_from_file_location("dashboard_serve", SERVE_PATH)
serve = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(serve)


class FrontendProxyTests(unittest.TestCase):
    def test_backend_api_key_is_injected_server_side_and_overrides_client_value(self):
        with patch.object(serve, "BACKEND_API_KEY", "server-secret"):
            headers = serve.build_proxy_headers([
                ("Accept", "application/json"),
                ("X-API-Key", "client-controlled"),
                ("Host", "untrusted-host"),
                ("Connection", "keep-alive"),
            ])
        self.assertEqual(headers["X-API-Key"], "server-secret")
        self.assertEqual(headers["Accept"], "application/json")
        self.assertNotIn("Host", headers)
        self.assertNotIn("Connection", headers)

    def test_backend_api_key_is_not_added_when_unconfigured(self):
        with patch.object(serve, "BACKEND_API_KEY", ""):
            headers = serve.build_proxy_headers([("Accept", "application/json")])
        self.assertNotIn("X-API-Key", headers)


if(!test.includes("class FrontendProxyTests")){}
