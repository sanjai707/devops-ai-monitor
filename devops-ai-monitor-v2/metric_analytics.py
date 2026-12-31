"""Deterministic metric rollups, gap-aware rates, and shadow-mode baseline scoring.

All functions are pure, stdlib-only, and never mutate monitoring thresholds or
incident alerting behavior.
"""

import math
import os
from datetime import datetime, timezone

ROLLUP_SCHEMA_VERSION = "metric-rollup-v1"
BASELINE_SCHEMA_VERSION = "baseline-shadow-v1"

ROLLUP_METRIC_FIELDS = (
    "cpu_percent",
    "memory_percent",
    "network_rx_rate_bytes_per_sec",
    "network_tx_rate_bytes_per_sec",
)
BASELINE_METRIC_FIELDS = ("cpu_percent", "memory_percent")


def _parse_iso(value):
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    except ValueError:
        return None


def _numeric_values(samples, field):
    values = []
    for sample in samples:
        if not isinstance(sample, dict):
            continue
        val = sample.get(field)
        if isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(val):
            values.append(float(val))
    return values


def _nearest_rank_p95(values):
    if not values:
        return None
    ordered = sorted(values)
    idx = max(0, min(len(ordered) - 1, math.ceil(0.95 * len(ordered)) - 1))
    return round(ordered[idx], 3)


def _median(values):
    if not values:
        return None
    ordered = sorted(values)
    mid = len(ordered) // 2
    if len(ordered) % 2 == 1:
        return ordered[mid]
    return (ordered[mid - 1] + ordered[mid]) / 2.0


def gap_threshold_seconds(poll_interval_seconds=None, gap_factor=3.0):
    """Return the minimum elapsed interval treated as a sampling gap."""
    if poll_interval_seconds is None:
        poll_interval_seconds = float(os.getenv("MONITOR_POLL_INTERVAL_SECONDS", "10"))
    safe_poll = max(1.0, float(poll_interval_seconds))
    return max(30.0, round(safe_poll * max(1.5, float(gap_factor)), 2))


def compute_metric_rollup(
    samples,
    window=None,
    poll_interval_seconds=None,
    gap_factor=3.0,
):
    """Compute deterministic min/max/avg/p95/last rollups plus explicit gap & reset counts."""
    safe_poll = max(
        1,
        int(poll_interval_seconds if poll_interval_seconds is not None else os.getenv("MONITOR_POLL_INTERVAL_SECONDS", "10")),
    )
    threshold = gap_threshold_seconds(safe_poll, gap_factor=gap_factor)
    ordered = sorted(
        (s for s in (samples or []) if isinstance(s, dict)),
        key=lambda s: str(s.get("observed_at") or ""),
    )

    metrics = {}
    for field in ROLLUP_METRIC_FIELDS:
        values = _numeric_values(ordered, field)
        if not values:
            metrics[field] = None
            continue
        metrics[field] = {
            "min": round(min(values), 3),
            "max": round(max(values), 3),
            "avg": round(sum(values) / len(values), 3),
            "p95": _nearest_rank_p95(values),
            "last": round(values[-1], 3),
            "sample_count": len(values),
        }

    gaps = []
    counter_resets = 0
    for prev, curr in zip(ordered, ordered[1:]):
        prev_dt = _parse_iso(prev.get("observed_at"))
        curr_dt = _parse_iso(curr.get("observed_at"))
        if prev_dt is not None and curr_dt is not None:
            elapsed = (curr_dt - prev_dt).total_seconds()
            if elapsed > threshold:
                missed = max(0, int(round(elapsed / safe_poll)) - 1)
                gaps.append({
                    "from_timestamp": prev.get("observed_at"),
                    "to_timestamp": curr.get("observed_at"),
                    "elapsed_seconds": round(elapsed, 2),
                    "expected_interval_seconds": safe_poll,
                    "missed_samples_estimate": missed,
                    "rate_suppressed": True,
                })
        # Count persisted reset markers as well as raw counter decreases.
        reset_flagged = bool(curr.get("counter_reset"))
        raw_reset = False
        for counter_field in ("network_rx_bytes", "network_tx_bytes"):
            p_val = prev.get(counter_field)
            c_val = curr.get(counter_field)
            if (
                isinstance(p_val, (int, float)) and not isinstance(p_val, bool)
                and isinstance(c_val, (int, float)) and not isinstance(c_val, bool)
                and c_val < p_val
            ):
                raw_reset = True
        if reset_flagged or raw_reset:
            counter_resets += 1

    if ordered and bool(ordered[0].get("counter_reset")):
        counter_resets += 1

    return {
        "schema_version": ROLLUP_SCHEMA_VERSION,
        "window": dict(window) if isinstance(window, dict) else None,
        "sample_count": len(ordered),
        "poll_interval_seconds": safe_poll,
        "gap_threshold_seconds": threshold,
        "first_sample_at": ordered[0].get("observed_at") if ordered else None,
        "last_sample_at": ordered[-1].get("observed_at") if ordered else None,
        "metrics": metrics,
        "gaps": gaps[:20],
        "gap_count": len(gaps),
        "counter_resets": counter_resets,
        "interpolation": "none",
    }


def compute_shadow_baseline(
    samples,
    min_samples=6,
    z_threshold=3.5,
    flat_shift_threshold=15.0,
):
    """Compute a shadow-only rolling median/MAD baseline deviation assessment.

    Why median/MAD instead of mean/std or EWMA: median/MAD resists being pulled
    up by the incident spike inside short rolling windows (6-60 samples), needs
    no persistent cross-restart state, and stays deterministic.

    Never modifies alerting or incident thresholds.
    """
    ordered = sorted(
        (s for s in (samples or []) if isinstance(s, dict)),
        key=lambda s: str(s.get("observed_at") or ""),
    )
    safe_min = max(3, int(min_samples))
    if len(ordered) < safe_min + 1:
        return {
            "schema_version": BASELINE_SCHEMA_VERSION,
            "method": "rolling_median_mad",
            "mode": "shadow_only",
            "affects_alerting": False,
            "status": "insufficient_history",
            "sample_count": len(ordered),
            "min_samples_required": safe_min + 1,
            "fields": {},
            "any_would_flag": False,
        }

    history = ordered[:-1]
    latest = ordered[-1]
    fields = {}
    any_would_flag = False
    for field in BASELINE_METRIC_FIELDS:
        hist_vals = _numeric_values(history, field)
        latest_val = latest.get(field)
        if (
            len(hist_vals) < safe_min
            or not isinstance(latest_val, (int, float))
            or isinstance(latest_val, bool)
            or not math.isfinite(latest_val)
        ):
            fields[field] = {"status": "insufficient_history", "would_flag": False}
            continue
        med = _median(hist_vals)
        abs_devs = [abs(v - med) for v in hist_vals]
        mad = _median(abs_devs)
        delta = float(latest_val) - med
        if mad > 0:
            modified_z = round(0.6745 * delta / mad, 3)
            would_flag = abs(modified_z) >= float(z_threshold)
        else:
            modified_z = None
            would_flag = abs(delta) >= float(flat_shift_threshold)
        if would_flag:
            any_would_flag = True
        fields[field] = {
            "status": "evaluated",
            "baseline_sample_count": len(hist_vals),
            "median": round(med, 3),
            "mad": round(mad, 3),
            "latest": round(float(latest_val), 3),
            "delta": round(delta, 3),
            "modified_z": modified_z,
            "z_threshold": float(z_threshold),
            "would_flag": would_flag,
        }

    return {
        "schema_version": BASELINE_SCHEMA_VERSION,
        "method": "rolling_median_mad",
        "mode": "shadow_only",
        "affects_alerting": False,
        "status": "evaluated",
        "sample_count": len(ordered),
        "latest_observed_at": latest.get("observed_at"),
        "min_samples_required": safe_min + 1,
        "fields": fields,
        "any_would_flag": any_would_flag,
    }
