"""Stdlib-only API rate limiting, key fingerprinting, and Prometheus metrics."""

import hashlib
import math
import os
import re
import threading
import time
from collections import deque


EXPENSIVE_PATH_PATTERNS = (
    re.compile(r"^/analyze$"),
    re.compile(r"^/evaluation/run$"),
    re.compile(r"^/incidents/[^/]+/investigate$"),
    re.compile(r"^/incidents/[^/]+/investigation-followups$"),
)
HISTOGRAM_BUCKETS = (0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0)
INVESTIGATION_DURATION_BUCKETS = (0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0, 120.0, 300.0)
INVESTIGATION_QUEUE_WAIT_BUCKETS = (0.1, 0.5, 1.0, 5.0, 10.0, 30.0, 60.0, 120.0, 300.0)
ALLOWED_INVESTIGATION_OUTCOMES = frozenset({"completed", "failed", "retrying"})
ALLOWED_INVESTIGATION_ERROR_CATEGORIES = frozenset({
    "none",
    "timeout",
    "connection_error",
    "http_error",
    "invalid_json",
    "validation_error",
    "missing_incident",
    "internal_error",
})


def _int_env(name: str, default: int, minimum: int = 1, maximum: int = 100_000) -> int:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw.strip())
    except ValueError:
        return default
    return max(minimum, min(maximum, value))


def _bool_env(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def fingerprint_api_key(api_key: str) -> str:
    """Return a short non-reversible SHA-256 fingerprint; never store raw keys."""
    value = (api_key or "").strip()
    if not value:
        return "anon"
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:12]


def resolve_client_ip(request) -> str:
    """Use direct peer address unless proxy headers are explicitly trusted."""
    if _bool_env("RATE_LIMIT_TRUST_PROXY_HEADERS", False):
        forwarded = (request.headers.get("x-forwarded-for") or "").strip()
        if forwarded:
            first_hop = forwarded.split(",")[0].strip()[:64]
            if first_hop:
                return first_hop
    client = getattr(request, "client", None)
    host = getattr(client, "host", None)
    return str(host)[:64] if host else "unknown"


def is_expensive_route(method: str, path: str) -> bool:
    if method.upper() != "POST":
        return False
    return any(pattern.match(path) for pattern in EXPENSIVE_PATH_PATTERNS)


def route_template_for_request(request) -> str:
    """Return a low-cardinality route template (never raw IDs or query strings)."""
    route = request.scope.get("route")
    template = getattr(route, "path", None)
    if isinstance(template, str) and template.startswith("/"):
        return template
    return "unmatched"


def _escape_prom_label(value: str) -> str:
    return (
        str(value)
        .replace("\\", "\\\\")
        .replace("\n", " ")
        .replace('"', '\\"')
    )


class SlidingWindowRateLimiter:
    """Thread-safe in-memory sliding-window rate limiter with bounded key space."""

    def __init__(self, clock=time.monotonic, max_keys: int = 10_000):
        self._clock = clock
        self._max_keys = max_keys
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = {}
        self._checks = 0

    def config(self) -> dict:
        return {
            "enabled": _bool_env("RATE_LIMIT_ENABLED", True),
            "window_seconds": _int_env("RATE_LIMIT_WINDOW_SECONDS", 60, minimum=1, maximum=3600),
            "default_per_window": _int_env("RATE_LIMIT_DEFAULT_PER_MINUTE", 120, minimum=1),
            "expensive_per_window": _int_env("RATE_LIMIT_EXPENSIVE_PER_MINUTE", 15, minimum=1),
            "auth_fail_per_window": _int_env("RATE_LIMIT_AUTH_FAIL_PER_MINUTE", 20, minimum=1),
        }

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()
            self._checks = 0

    def _prune_stale(self, now: float, window_seconds: int) -> None:
        cutoff = now - window_seconds
        stale_keys = []
        for key, dq in self._buckets.items():
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if not dq:
                stale_keys.append(key)
        for key in stale_keys:
            self._buckets.pop(key, None)

    def _check_bucket(
        self, bucket_key: str, limit: int, window_seconds: int, consume: bool
    ) -> tuple[bool, int]:
        now = self._clock()
        cutoff = now - window_seconds
        with self._lock:
            self._checks += 1
            if self._checks % 256 == 0 or len(self._buckets) >= self._max_keys:
                self._prune_stale(now, window_seconds)
            if bucket_key not in self._buckets and len(self._buckets) >= self._max_keys:
                # Evict oldest bucket deterministically when saturated.
                oldest_key = min(
                    self._buckets,
                    key=lambda k: self._buckets[k][-1] if self._buckets[k] else 0.0,
                )
                self._buckets.pop(oldest_key, None)

            dq = self._buckets.setdefault(bucket_key, deque())
            while dq and dq[0] <= cutoff:
                dq.popleft()

            if len(dq) >= limit:
                retry_after = max(1, int(math.ceil(window_seconds - (now - dq[0]))))
                return False, retry_after

            if consume:
                dq.append(now)
            return True, 0

    def allow_request(self, tier: str, client_ip: str, key_fingerprint: str) -> tuple[bool, int]:
        cfg = self.config()
        if not cfg["enabled"]:
            return True, 0
        limit = (
            cfg["expensive_per_window"]
            if tier == "expensive"
            else cfg["default_per_window"]
        )
        bucket_key = f"{tier}:{client_ip}:{key_fingerprint}"
        return self._check_bucket(bucket_key, limit, cfg["window_seconds"], consume=True)

    def record_auth_failure(self, client_ip: str) -> tuple[bool, int]:
        """Record an auth failure and report whether further attempts are throttled."""
        cfg = self.config()
        if not cfg["enabled"]:
            return True, 0
        bucket_key = f"auth_failure:{client_ip}"
        return self._check_bucket(
            bucket_key,
            cfg["auth_fail_per_window"],
            cfg["window_seconds"],
            consume=True,
        )

    def is_auth_throttled(self, client_ip: str) -> tuple[bool, int]:
        cfg = self.config()
        if not cfg["enabled"]:
            return False, 0
        bucket_key = f"auth_failure:{client_ip}"
        allowed, retry_after = self._check_bucket(
            bucket_key,
            cfg["auth_fail_per_window"],
            cfg["window_seconds"],
            consume=False,
        )
        return (not allowed), retry_after


class MetricsRegistry:
    """Thread-safe Prometheus text exposition registry with low-cardinality labels."""

    def __init__(self):
        self._lock = threading.Lock()
        self._http_requests: dict[tuple[str, str, str], int] = {}
        self._duration_buckets: dict[tuple[str, str], list[int]] = {}
        self._duration_sum: dict[tuple[str, str], float] = {}
        self._duration_count: dict[tuple[str, str], int] = {}
        self._auth_failures: dict[str, int] = {}
        self._rate_limit_hits: dict[str, int] = {}
        self._audit_events: dict[tuple[str, str], int] = {}
        self._inv_outcomes: dict[tuple[str, str], int] = {}
        self._inv_tokens: dict[str, int] = {}
        self._inv_inf_buckets: list[int] = [0] * len(INVESTIGATION_DURATION_BUCKETS)
        self._inv_inf_sum: float = 0.0
        self._inv_inf_count: int = 0
        self._inv_wait_buckets: list[int] = [0] * len(INVESTIGATION_QUEUE_WAIT_BUCKETS)
        self._inv_wait_sum: float = 0.0
        self._inv_wait_count: int = 0

    def reset(self) -> None:
        with self._lock:
            self._http_requests.clear()
            self._duration_buckets.clear()
            self._duration_sum.clear()
            self._duration_count.clear()
            self._auth_failures.clear()
            self._rate_limit_hits.clear()
            self._audit_events.clear()
            self._inv_outcomes.clear()
            self._inv_tokens.clear()
            self._inv_inf_buckets = [0] * len(INVESTIGATION_DURATION_BUCKETS)
            self._inv_inf_sum = 0.0
            self._inv_inf_count = 0
            self._inv_wait_buckets = [0] * len(INVESTIGATION_QUEUE_WAIT_BUCKETS)
            self._inv_wait_sum = 0.0
            self._inv_wait_count = 0

    def observe_http_request(
        self, method: str, route: str, status_code: int, duration_seconds: float
    ) -> None:
        method_label = method.upper()
        status_class = f"{status_code // 100}xx"
        safe_duration = max(0.0, float(duration_seconds))
        key_req = (method_label, route, status_class)
        key_dur = (method_label, route)
        with self._lock:
            self._http_requests[key_req] = self._http_requests.get(key_req, 0) + 1
            buckets = self._duration_buckets.setdefault(
                key_dur, [0] * len(HISTOGRAM_BUCKETS)
            )
            for idx, bound in enumerate(HISTOGRAM_BUCKETS):
                if safe_duration <= bound:
                    buckets[idx] += 1
            self._duration_sum[key_dur] = self._duration_sum.get(key_dur, 0.0) + safe_duration
            self._duration_count[key_dur] = self._duration_count.get(key_dur, 0) + 1

    def inc_auth_failure(self, reason: str) -> None:
        with self._lock:
            self._auth_failures[reason] = self._auth_failures.get(reason, 0) + 1

    def inc_rate_limit_hit(self, tier: str) -> None:
        with self._lock:
            self._rate_limit_hits[tier] = self._rate_limit_hits.get(tier, 0) + 1

    def inc_audit_event(self, event_type: str, outcome: str) -> None:
        key = (event_type, outcome)
        with self._lock:
            self._audit_events[key] = self._audit_events.get(key, 0) + 1

    def observe_investigation_telemetry(self, telemetry: dict) -> None:
        """Record low-cardinality investigation outcome, latency, queue wait, and token metrics."""
        if not isinstance(telemetry, dict):
            return
        raw_outcome = str(telemetry.get("outcome") or "failed").strip().lower()
        outcome = raw_outcome if raw_outcome in ALLOWED_INVESTIGATION_OUTCOMES else "failed"
        raw_cat = str(telemetry.get("error_category") or "none").strip().lower()
        error_category = (
            raw_cat if raw_cat in ALLOWED_INVESTIGATION_ERROR_CATEGORIES else "internal_error"
        )
        inf_ms = telemetry.get("inference_duration_ms")
        wait_ms = telemetry.get("queue_wait_ms")
        prompt_tokens = telemetry.get("prompt_tokens")
        eval_tokens = telemetry.get("eval_tokens")
        with self._lock:
            key = (outcome, error_category)
            self._inv_outcomes[key] = self._inv_outcomes.get(key, 0) + 1
            if isinstance(inf_ms, (int, float)) and not isinstance(inf_ms, bool) and inf_ms >= 0:
                inf_s = float(inf_ms) / 1000.0
                for idx, bound in enumerate(INVESTIGATION_DURATION_BUCKETS):
                    if inf_s <= bound:
                        self._inv_inf_buckets[idx] += 1
                self._inv_inf_sum += inf_s
                self._inv_inf_count += 1
            if isinstance(wait_ms, (int, float)) and not isinstance(wait_ms, bool) and wait_ms >= 0:
                wait_s = float(wait_ms) / 1000.0
                for idx, bound in enumerate(INVESTIGATION_QUEUE_WAIT_BUCKETS):
                    if wait_s <= bound:
                        self._inv_wait_buckets[idx] += 1
                self._inv_wait_sum += wait_s
                self._inv_wait_count += 1
            if isinstance(prompt_tokens, int) and not isinstance(prompt_tokens, bool) and prompt_tokens >= 0:
                self._inv_tokens["prompt"] = self._inv_tokens.get("prompt", 0) + prompt_tokens
            if isinstance(eval_tokens, int) and not isinstance(eval_tokens, bool) and eval_tokens >= 0:
                self._inv_tokens["eval"] = self._inv_tokens.get("eval", 0) + eval_tokens

    def render_prometheus(self, investigation_counts: dict | None = None) -> str:
        lines: list[str] = []
        with self._lock:
            req_items = sorted(self._http_requests.items())
            dur_keys = sorted(self._duration_count.keys())
            dur_buckets = {k: list(v) for k, v in self._duration_buckets.items()}
            dur_sums = dict(self._duration_sum)
            dur_counts = dict(self._duration_count)
            auth_items = sorted(self._auth_failures.items())
            rl_items = sorted(self._rate_limit_hits.items())
            audit_items = sorted(self._audit_events.items())
            inv_outcomes = sorted(self._inv_outcomes.items())
            inv_tokens = sorted(self._inv_tokens.items())
            inv_inf_buckets = list(self._inv_inf_buckets)
            inv_inf_sum = self._inv_inf_sum
            inv_inf_count = self._inv_inf_count
            inv_wait_buckets = list(self._inv_wait_buckets)
            inv_wait_sum = self._inv_wait_sum
            inv_wait_count = self._inv_wait_count

        lines.extend([
            "# HELP devops_monitor_http_requests_total Total HTTP requests by method, route template, and status class.",
            "# TYPE devops_monitor_http_requests_total counter",
        ])
        for (method, route, status_class), count in req_items:
            lines.append(
                f'devops_monitor_http_requests_total{{method="{_escape_prom_label(method)}",'
                f'route="{_escape_prom_label(route)}",status_class="{_escape_prom_label(status_class)}"}} {count}'
            )

        lines.extend([
            "# HELP devops_monitor_http_request_duration_seconds HTTP request latency histogram in seconds.",
            "# TYPE devops_monitor_http_request_duration_seconds histogram",
        ])
        for key in dur_keys:
            method, route = key
            base_labels = (
                f'method="{_escape_prom_label(method)}",route="{_escape_prom_label(route)}"'
            )
            counts = dur_buckets[key]
            for bound, bucket_count in zip(HISTOGRAM_BUCKETS, counts):
                lines.append(
                    f'devops_monitor_http_request_duration_seconds_bucket{{{base_labels},le="{bound}"}} {bucket_count}'
                )
            lines.append(
                f'devops_monitor_http_request_duration_seconds_bucket{{{base_labels},le="+Inf"}} {dur_counts[key]}'
            )
            lines.append(
                f"devops_monitor_http_request_duration_seconds_sum{{{base_labels}}} {dur_sums[key]:.6f}"
            )
            lines.append(
                f"devops_monitor_http_request_duration_seconds_count{{{base_labels}}} {dur_counts[key]}"
            )

        lines.extend([
            "# HELP devops_monitor_auth_failures_total Total authentication failures by reason.",
            "# TYPE devops_monitor_auth_failures_total counter",
        ])
        for reason, count in auth_items:
            lines.append(
                f'devops_monitor_auth_failures_total{{reason="{_escape_prom_label(reason)}"}} {count}'
            )

        lines.extend([
            "# HELP devops_monitor_rate_limit_hits_total Total requests rejected by rate limiting.",
            "# TYPE devops_monitor_rate_limit_hits_total counter",
        ])
        for tier, count in rl_items:
            lines.append(
                f'devops_monitor_rate_limit_hits_total{{tier="{_escape_prom_label(tier)}"}} {count}'
            )

        lines.extend([
            "# HELP devops_monitor_security_audit_events_total Total recorded security audit events.",
            "# TYPE devops_monitor_security_audit_events_total counter",
        ])
        for (event_type, outcome), count in audit_items:
            lines.append(
                f'devops_monitor_security_audit_events_total{{event_type="{_escape_prom_label(event_type)}",'
                f'outcome="{_escape_prom_label(outcome)}"}} {count}'
            )

        lines.extend([
            "# HELP devops_monitor_investigations_total Stored investigations grouped by status.",
            "# TYPE devops_monitor_investigations_total gauge",
        ])
        if isinstance(investigation_counts, dict):
            for status, count in sorted(investigation_counts.items()):
                lines.append(
                    f'devops_monitor_investigations_total{{status="{_escape_prom_label(status)}"}} {int(count)}'
                )

        lines.extend([
            "# HELP devops_monitor_investigation_outcomes_total Investigation attempts by outcome and error category.",
            "# TYPE devops_monitor_investigation_outcomes_total counter",
        ])
        for (outcome, error_category), count in inv_outcomes:
            lines.append(
                f'devops_monitor_investigation_outcomes_total{{outcome="{_escape_prom_label(outcome)}",'
                f'error_category="{_escape_prom_label(error_category)}"}} {count}'
            )

        lines.extend([
            "# HELP devops_monitor_investigation_inference_duration_seconds Investigation Ollama inference latency in seconds.",
            "# TYPE devops_monitor_investigation_inference_duration_seconds histogram",
        ])
        if inv_inf_count > 0:
            for bound, bucket_count in zip(INVESTIGATION_DURATION_BUCKETS, inv_inf_buckets):
                lines.append(
                    f'devops_monitor_investigation_inference_duration_seconds_bucket{{le="{bound}"}} {bucket_count}'
                )
            lines.append(
                f'devops_monitor_investigation_inference_duration_seconds_bucket{{le="+Inf"}} {inv_inf_count}'
            )
            lines.append(
                f"devops_monitor_investigation_inference_duration_seconds_sum {inv_inf_sum:.6f}"
            )
            lines.append(
                f"devops_monitor_investigation_inference_duration_seconds_count {inv_inf_count}"
            )

        lines.extend([
            "# HELP devops_monitor_investigation_queue_wait_seconds Investigation queue wait time before worker claim in seconds.",
            "# TYPE devops_monitor_investigation_queue_wait_seconds histogram",
        ])
        if inv_wait_count > 0:
            for bound, bucket_count in zip(INVESTIGATION_QUEUE_WAIT_BUCKETS, inv_wait_buckets):
                lines.append(
                    f'devops_monitor_investigation_queue_wait_seconds_bucket{{le="{bound}"}} {bucket_count}'
                )
            lines.append(
                f'devops_monitor_investigation_queue_wait_seconds_bucket{{le="+Inf"}} {inv_wait_count}'
            )
            lines.append(
                f"devops_monitor_investigation_queue_wait_seconds_sum {inv_wait_sum:.6f}"
            )
            lines.append(
                f"devops_monitor_investigation_queue_wait_seconds_count {inv_wait_count}"
            )

        lines.extend([
            "# HELP devops_monitor_investigation_tokens_total Total Ollama tokens reported for investigations by token type.",
            "# TYPE devops_monitor_investigation_tokens_total counter",
        ])
        for token_type, count in inv_tokens:
            lines.append(
                f'devops_monitor_investigation_tokens_total{{type="{_escape_prom_label(token_type)}"}} {count}'
            )

        return "\n".join(lines) + "\n"
