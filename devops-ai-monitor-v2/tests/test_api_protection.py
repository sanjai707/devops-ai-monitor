import importlib
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

import database as database_module
from api_protection import SlidingWindowRateLimiter, fingerprint_api_key
from database import IncidentDatabase


def _load_main(env_overrides, db):
    previous_main = sys.modules.pop("main", None)
    env = {
        "APP_ENV": "local",
        "API_KEY": "phase4-test-key",
        "OTEL_ENABLED": "false",
        "RATE_LIMIT_ENABLED": "true",
        "RATE_LIMIT_WINDOW_SECONDS": "60",
        "RATE_LIMIT_DEFAULT_PER_MINUTE": "120",
        "RATE_LIMIT_EXPENSIVE_PER_MINUTE": "15",
        "RATE_LIMIT_AUTH_FAIL_PER_MINUTE": "20",
    }
    env.update(env_overrides)
    with patch.object(database_module, "IncidentDatabase", return_value=db):
        with patch.dict(os.environ, env, clear=False):
            main_module = importlib.import_module("main")
    return main_module, previous_main


def _restore_main(previous_main):
    sys.modules.pop("main", None)
    if previous_main is not None:
        sys.modules["main"] = previous_main


class RateLimiterUnitTests(unittest.TestCase):
    def test_limit_hit_recovery_and_per_client_isolation(self):
        now = [100.0]
        limiter = SlidingWindowRateLimiter(clock=lambda: now[0])
        env = {
            "RATE_LIMIT_ENABLED": "true",
            "RATE_LIMIT_WINDOW_SECONDS": "60",
            "RATE_LIMIT_DEFAULT_PER_MINUTE": "2",
            "RATE_LIMIT_EXPENSIVE_PER_MINUTE": "1",
            "RATE_LIMIT_AUTH_FAIL_PER_MINUTE": "2",
        }
        with patch.dict(os.environ, env, clear=False):
            self.assertEqual(limiter.allow_request("default", "1.1.1.1", "fp-a"), (True, 0))
            self.assertEqual(limiter.allow_request("default", "1.1.1.1", "fp-a"), (True, 0))
            allowed, retry_after = limiter.allow_request("default", "1.1.1.1", "fp-a")
            self.assertFalse(allowed)
            self.assertGreaterEqual(retry_after, 1)

            # Separate client IP or key fingerprint is isolated.
            self.assertEqual(limiter.allow_request("default", "2.2.2.2", "fp-a"), (True, 0))
            self.assertEqual(limiter.allow_request("default", "1.1.1.1", "fp-b"), (True, 0))

            # Advance clock past the window -> client recovers.
            now[0] += 61.0
            self.assertEqual(limiter.allow_request("default", "1.1.1.1", "fp-a"), (True, 0))

            # Expensive tier uses stricter limit.
            self.assertEqual(limiter.allow_request("expensive", "3.3.3.3", "fp-c"), (True, 0))
            self.assertFalse(limiter.allow_request("expensive", "3.3.3.3", "fp-c")[0])

    def test_fingerprint_never_exposes_raw_key(self):
        raw = "super-sensitive-api-key-value"
        fp = fingerprint_api_key(raw)
        self.assertEqual(len(fp), 12)
        self.assertNotIn(raw, fp)
        self.assertEqual(fingerprint_api_key(""), "anon")


class ApiProtectionIntegrationTests(unittest.TestCase):
    def test_rate_limit_exemptions_and_auth_failure_throttling(self):
        with tempfile.TemporaryDirectory() as directory:
            db = IncidentDatabase(str(Path(directory) / "rl.db"))
            env = {
                "APP_ENV": "local",
                "API_KEY": "secret-phase4-key",
                "RATE_LIMIT_ENABLED": "true",
                "RATE_LIMIT_WINDOW_SECONDS": "60",
                "RATE_LIMIT_DEFAULT_PER_MINUTE": "2",
                "RATE_LIMIT_EXPENSIVE_PER_MINUTE": "1",
                "RATE_LIMIT_AUTH_FAIL_PER_MINUTE": "2",
            }
            main_module, prev = _load_main(env, db)
            try:
                client = TestClient(main_module.app)
                with patch.dict(os.environ, env, clear=False):
                    hdr = {"X-API-Key": "secret-phase4-key"}
                    self.assertEqual(client.get("/incidents", headers=hdr).status_code, 200)
                    self.assertEqual(client.get("/incidents", headers=hdr).status_code, 200)
                    limited = client.get("/incidents", headers=hdr)
                    self.assertEqual(limited.status_code, 429)
                    self.assertEqual(limited.json()["error"]["code"], "rate_limited")
                    self.assertIn("Retry-After", limited.headers)

                    # Health and ready remain exempt even after client hits 429.
                    self.assertEqual(client.get("/health").status_code, 200)
                    self.assertEqual(client.get("/ready").status_code, 200)

                    # Repeated auth failures trigger 429 with Retry-After.
                    bad_hdr = {"X-API-Key": "wrong-key-value"}
                    self.assertEqual(client.get("/incidents", headers=bad_hdr).status_code, 401)
                    self.assertEqual(client.get("/incidents", headers=bad_hdr).status_code, 401)
                    throttled = client.get("/incidents", headers=bad_hdr)
                    self.assertEqual(throttled.status_code, 429)
                    self.assertIn("Retry-After", throttled.headers)
            finally:
                _restore_main(prev)

    def test_audit_trail_persistence_and_protected_endpoint(self):
        with tempfile.TemporaryDirectory() as directory:
            db = IncidentDatabase(str(Path(directory) / "audit.db"))
            env = {
                "APP_ENV": "local",
                "API_KEY": "secret-audit-key",
                "RATE_LIMIT_ENABLED": "true",
                "RATE_LIMIT_DEFAULT_PER_MINUTE": "50",
                "RATE_LIMIT_AUTH_FAIL_PER_MINUTE": "10",
            }
            main_module, prev = _load_main(env, db)
            try:
                client = TestClient(main_module.app)
                with patch.dict(os.environ, env, clear=False):
                    hdr = {"X-API-Key": "secret-audit-key"}
                    # Unauth access to /audit/security is blocked and audited.
                    self.assertEqual(client.get("/audit/security").status_code, 401)
                    # Trigger a mutating request (404 still audited as mutation failed).
                    self.assertEqual(
                        client.post("/incidents/999/acknowledge", headers=hdr).status_code,
                        404,
                    )

                    resp = client.get("/audit/security?limit=20", headers=hdr)
                    self.assertEqual(resp.status_code, 200)
                    body = resp.json()
                    self.assertGreaterEqual(body["count"], 3)
                    raw_json = json.dumps(body)
                    self.assertNotIn("secret-audit-key", raw_json)

                    types = {item["event_type"] for item in body["events"]}
                    self.assertIn("auth_failure", types)
                    self.assertIn("auth_success", types)
                    self.assertIn("mutation", types)

                    # Pagination cap and event_type filter validation.
                    self.assertEqual(
                        client.get("/audit/security?limit=501", headers=hdr).status_code,
                        422,
                    )
                    self.assertEqual(
                        client.get("/audit/security?event_type=invalid", headers=hdr).status_code,
                        400,
                    )
                    filtered = client.get(
                        "/audit/security?event_type=auth_failure", headers=hdr
                    )
                    self.assertEqual(filtered.status_code, 200)
                    self.assertTrue(
                        all(e["event_type"] == "auth_failure" for e in filtered.json()["events"])
                    )
            finally:
                _restore_main(prev)

    def test_prometheus_metrics_auth_format_and_low_cardinality(self):
        with tempfile.TemporaryDirectory() as directory:
            db = IncidentDatabase(str(Path(directory) / "metrics.db"))
            env = {
                "APP_ENV": "local",
                "API_KEY": "secret-metrics-key",
                "RATE_LIMIT_ENABLED": "true",
                "RATE_LIMIT_DEFAULT_PER_MINUTE": "50",
            }
            main_module, prev = _load_main(env, db)
            try:
                client = TestClient(main_module.app)
                with patch.dict(os.environ, env, clear=False):
                    self.assertEqual(client.get("/metrics").status_code, 401)

                    hdr = {"X-API-Key": "secret-metrics-key"}
                    client.get("/incidents/99999", headers=hdr)
                    resp = client.get("/metrics", headers=hdr)
                    self.assertEqual(resp.status_code, 200)
                    self.assertIn("text/plain", resp.headers.get("content-type", ""))
                    text = resp.text
                    self.assertIn("devops_monitor_http_requests_total", text)
                    self.assertIn("devops_monitor_http_request_duration_seconds_bucket", text)
                    self.assertIn("devops_monitor_auth_failures_total", text)
                    self.assertIn("devops_monitor_rate_limit_hits_total", text)
                    self.assertIn("devops_monitor_security_audit_events_total", text)
                    self.assertIn("devops_monitor_investigations_total", text)
                    # Route template used; raw ID and raw API key never appear.
                    self.assertIn('route="/incidents/{incident_id}"', text)
                    self.assertNotIn("99999", text)
                    self.assertNotIn("secret-metrics-key", text)
            finally:
                _restore_main(prev)


if __name__ == "__main__":
    unittest.main()
