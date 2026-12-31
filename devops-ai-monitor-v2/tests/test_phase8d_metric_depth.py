import importlib
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient

import database as database_module
from ai_investigator import IncidentInvestigator
from database import IncidentDatabase
from evidence_engine import build_evidence_facts
from metric_analytics import (
    BASELINE_SCHEMA_VERSION,
    ROLLUP_SCHEMA_VERSION,
    compute_metric_rollup,
    compute_shadow_baseline,
)


def _load_main(env_overrides, db):
    previous_main = sys.modules.pop("main", None)
    env = {
        "APP_ENV": "local",
        "API_KEY": "phase8d-test-key",
        "OTEL_ENABLED": "false",
        "RATE_LIMIT_ENABLED": "false",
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


def _sample(ts, cpu, mem, rx=0, tx=0, reset=0):
    return {
        "container_id": "ctr-1",
        "container_name": "api",
        "observed_at": ts,
        "cpu_percent": cpu,
        "memory_usage_bytes": 100,
        "memory_limit_bytes": 1000,
        "memory_percent": mem,
        "network_rx_bytes": rx,
        "network_tx_bytes": tx,
        "network_rx_rate_bytes_per_sec": None,
        "network_tx_rate_bytes_per_sec": None,
        "counter_reset": reset,
        "running": 1,
        "restart_count": 0,
        "health_status": "healthy",
    }


class MetricAnalyticsUnitTests(unittest.TestCase):
    def test_rollup_stats_p95_gap_and_counter_reset(self):
        samples = [
            _sample("2026-12-31T05:00:00Z", 10.0, 30.0, rx=100, tx=50),
            _sample("2026-12-31T05:00:10Z", 20.0, 35.0, rx=200, tx=100),
            # 120s sampling gap (> 30s threshold) + counter reset
            _sample("2026-12-31T05:02:10Z", 95.0, 80.0, rx=50, tx=20, reset=1),
        ]
        samples[1]["network_rx_rate_bytes_per_sec"] = 10.0
        rollup = compute_metric_rollup(
            samples,
            window={"start": "2026-12-31T05:00:00Z", "end": "2026-12-31T05:03:00Z"},
            poll_interval_seconds=10,
        )
        self.assertEqual(rollup["schema_version"], ROLLUP_SCHEMA_VERSION)
        self.assertEqual(rollup["sample_count"], 3)
        self.assertEqual(rollup["interpolation"], "none")
        cpu = rollup["metrics"]["cpu_percent"]
        self.assertEqual(cpu["min"], 10.0)
        self.assertEqual(cpu["max"], 95.0)
        self.assertEqual(cpu["avg"], 41.667)
        self.assertEqual(cpu["p95"], 95.0)
        self.assertEqual(cpu["last"], 95.0)
        self.assertEqual(rollup["gap_count"], 1)
        self.assertTrue(rollup["gaps"][0]["rate_suppressed"])
        self.assertEqual(rollup["gaps"][0]["elapsed_seconds"], 120.0)
        self.assertEqual(rollup["counter_resets"], 1)

    def test_shadow_baseline_insufficient_history_and_spike_detection(self):
        short = [_sample(f"2026-12-31T05:00:{i * 10:02d}Z", 20.0, 40.0) for i in range(4)]
        res_short = compute_shadow_baseline(short, min_samples=6)
        self.assertEqual(res_short["schema_version"], BASELINE_SCHEMA_VERSION)
        self.assertEqual(res_short["mode"], "shadow_only")
        self.assertFalse(res_short["affects_alerting"])
        self.assertEqual(res_short["status"], "insufficient_history")

        series = [
            _sample(f"2026-12-31T05:00:{i * 10:02d}Z", 20.0 + (i % 3), 40.0)
            for i in range(6)
        ]
        series.append(_sample("2026-12-31T05:01:00Z", 92.0, 40.0))
        res = compute_shadow_baseline(series, min_samples=6)
        self.assertEqual(res["status"], "evaluated")
        self.assertEqual(res["mode"], "shadow_only")
        self.assertFalse(res["affects_alerting"])
        self.assertTrue(res["any_would_flag"])
        self.assertTrue(res["fields"]["cpu_percent"]["would_flag"])
        self.assertFalse(res["fields"]["memory_percent"]["would_flag"])

    def test_shadow_baseline_flat_mad_zero_shift(self):
        series = [_sample(f"2026-12-31T05:00:{i * 10:02d}Z", 15.0, 30.0) for i in range(6)]
        series.append(_sample("2026-12-31T05:01:00Z", 40.0, 32.0))
        res = compute_shadow_baseline(series, min_samples=6)
        self.assertIsNone(res["fields"]["cpu_percent"]["modified_z"])
        self.assertTrue(res["fields"]["cpu_percent"]["would_flag"])
        self.assertFalse(res["fields"]["memory_percent"]["would_flag"])

    def test_evidence_engine_extracts_metric_rollup_typed_facts(self):
        samples = [_sample(f"2026-12-31T05:00:{i * 10:02d}Z", 20.0 + i, 50.0) for i in range(7)]
        rollup = compute_metric_rollup(samples, poll_interval_seconds=10)
        shadow = compute_shadow_baseline(samples)
        inventory = [{
            "id": "EVD-001",
            "source_type": "metric_rollup",
            "status": "collected",
            "payload": {"summary_type": "window_rollup", "rollup": rollup, "baseline_shadow": shadow},
        }]
        facts = build_evidence_facts(inventory)
        keys = {(f["field"], f["evidence_id"]) for f in facts}
        self.assertIn(("cpu_p95", "EVD-001"), keys)
        self.assertIn(("cpu_avg", "EVD-001"), keys)
        self.assertIn(("gap_count", "EVD-001"), keys)
        self.assertIn(("counter_resets", "EVD-001"), keys)
        self.assertIn(("shadow_cpu_would_flag", "EVD-001"), keys)


class MetricGapDatabaseAndApiTests(unittest.TestCase):
    def test_database_suppresses_rate_across_sampling_gap_and_flags_reset(self):
        with tempfile.TemporaryDirectory() as directory:
            db = IncidentDatabase(str(Path(directory) / "gap.db"))
            with patch.dict(os.environ, {"MONITOR_POLL_INTERVAL_SECONDS": "10"}, clear=False):
                db.record_metric_sample(_sample("2026-12-31T05:00:00Z", 10.0, 20.0, rx=1000, tx=500))
                # Normal 10s step -> rate computed
                db.record_metric_sample(_sample("2026-12-31T05:00:10Z", 12.0, 21.0, rx=1500, tx=700))
                # 120s gap -> rate MUST be suppressed (no silent interpolation)
                db.record_metric_sample(_sample("2026-12-31T05:02:10Z", 30.0, 25.0, rx=9500, tx=4700))
                # Counter reset after gap -> counter_reset=1 and rate=None
                db.record_metric_sample(_sample("2026-12-31T05:02:20Z", 15.0, 22.0, rx=100, tx=50))

            rows = db.metric_history("ctr-1", "2026-12-31T04:59:00Z", "2026-12-31T05:05:00Z")
            self.assertEqual(len(rows), 4)
            self.assertEqual(rows[1]["network_rx_rate_bytes_per_sec"], 50.0)
            self.assertIsNone(rows[2]["network_rx_rate_bytes_per_sec"])
            self.assertIsNone(rows[2]["network_tx_rate_bytes_per_sec"])
            self.assertEqual(rows[2]["counter_reset"], 0)
            self.assertEqual(rows[3]["counter_reset"], 1)
            self.assertIsNone(rows[3]["network_rx_rate_bytes_per_sec"])

    def test_fleet_snapshot_and_metric_history_rollup_endpoints(self):
        with tempfile.TemporaryDirectory() as directory:
            db = IncidentDatabase(str(Path(directory) / "api.db"))
            for i in range(7):
                db.record_metric_sample(
                    _sample(f"2026-12-31T05:00:{i * 10:02d}Z", 20.0 + i * 2, 40.0, rx=100 * i, tx=50 * i)
                )

            fake_running = MagicMock()
            fake_running.short_id = "run111111111"
            fake_running.name = "api-run"
            fake_running.status = "running"
            fake_running.attrs = {
                "Config": {"Image": "api:1"},
                "State": {"Status": "running", "Running": True, "Paused": False, "Restarting": False, "Health": {"Status": "healthy", "FailingStreak": 0}, "ExitCode": 0, "OOMKilled": False},
                "HostConfig": {"RestartPolicy": {"Name": "always"}},
                "RestartCount": 0,
            }
            fake_running.stats.return_value = {
                "cpu_stats": {"cpu_usage": {"total_usage": 200}, "system_cpu_usage": 1000, "online_cpus": 1},
                "precpu_stats": {"cpu_usage": {"total_usage": 100}, "system_cpu_usage": 500},
                "memory_stats": {"usage": 256, "limit": 1024, "stats": {"cache": 0}},
                "networks": {"eth0": {"rx_bytes": 100, "tx_bytes": 50}},
            }
            fake_stopped = MagicMock()
            fake_stopped.short_id = "stp222222222"
            fake_stopped.name = "old-job"
            fake_stopped.status = "exited"
            fake_stopped.attrs = {
                "Config": {"Image": "job:1"},
                "State": {"Status": "exited", "Running": False, "Paused": False, "Restarting": False, "ExitCode": 0, "OOMKilled": False},
                "HostConfig": {"RestartPolicy": {"Name": "no"}},
                "RestartCount": 1,
            }
            fake_client = MagicMock()
            fake_client.containers.list.return_value = [fake_running, fake_stopped]

            main_module, prev = _load_main({"API_KEY": "phase8d-key"}, db)
            try:
                client = TestClient(main_module.app)
                hdr = {"X-API-Key": "phase8d-key"}
                with patch.object(main_module, "docker_client", return_value=fake_client):
                    resp = client.get("/containers/fleet-snapshot?all=true", headers=hdr)
                self.assertEqual(resp.status_code, 200)
                body = resp.json()
                self.assertEqual(len(body["containers"]), 2)
                self.assertEqual(body["diagnostics"]["run111111111"]["health_status"], "healthy")
                self.assertEqual(body["metrics"]["run111111111"]["cpu_percent"], 20.0)
                self.assertIsNone(body["metrics"]["stp222222222"])
                self.assertEqual(body["errors"], {})

                hist_resp = client.get("/containers/ctr-1/metric-history?minutes=10080", headers=hdr)
                self.assertEqual(hist_resp.status_code, 200)
                hist = hist_resp.json()
                self.assertIn("rollup", hist)
                self.assertIn("baseline_shadow", hist)
                self.assertEqual(hist["baseline_shadow"]["mode"], "shadow_only")
                self.assertFalse(hist["baseline_shadow"]["affects_alerting"])
            finally:
                _restore_main(prev)


if __name__ == "__main__":
    unittest.main()
