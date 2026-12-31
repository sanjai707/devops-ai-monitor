"""Structured evidence coverage contract for incident investigations.

Reports per-source collection state, freshness/age, collected vs expected counts
where known, and failure/truncation reasons. Evidence coverage measures data
availability and freshness only — it is never causal confidence.
"""

from datetime import datetime, timezone

SOURCE_CAPABILITY_REQUIREMENTS = {
    "inspection": "diagnostics",
    "metric": "metrics",
    "docker_event": "events",
    "kubernetes_event": "events",
    "log": "logs",
}

COVERAGE_SCHEMA_VERSION = "evidence-coverage-v1"
COVERAGE_NON_CAUSAL_NOTE = (
    "Evidence coverage measures data availability and freshness, not causal confidence."
)
CANONICAL_SOURCES = (
    "incident",
    "inspection",
    "metric",
    "docker_event",
    "log",
    "operator_action",
    "knowledge",
)
CORE_SOURCES = frozenset({"incident", "inspection", "metric", "docker_event", "log"})
OPTIONAL_SOURCES = frozenset({"operator_action", "knowledge"})
COVERAGE_STATES = frozenset(
    {"collected", "partial", "stale", "unavailable", "not_applicable", "not_supported"}
)
_TRUNCATION_KEYWORDS = ("truncat", "byte limit", "line limit", "tail", "omitted", "cap")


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


def _format_iso(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _stale_threshold_seconds(source_type, poll_interval_seconds, window_span_seconds):
    if source_type == "metric":
        return max(120, int(poll_interval_seconds) * 12)
    if source_type == "inspection":
        return 300
    if source_type == "log":
        return max(300, int(window_span_seconds)) if window_span_seconds else 300
    if source_type == "docker_event":
        return max(900, int(window_span_seconds)) if window_span_seconds else 900
    if source_type == "incident":
        return max(900, int(window_span_seconds)) if window_span_seconds else 900
    return 86400


def _error_for_source(source_type, collection_errors):
    keywords = {
        "inspection": ("inspect", "container evidence"),
        "metric": ("metric",),
        "log": ("log",),
        "docker_event": ("event",),
        "kubernetes_event": ("event",),
    }.get(source_type, ())
    if not keywords:
        return None
    for error in collection_errors or []:
        if not isinstance(error, str):
            continue
        lowered = error.casefold()
        if any(keyword in lowered for keyword in keywords):
            return error[:300]
    return None


def _extract_reason(items, fallback=None):
    for item in items:
        payload = item.get("payload")
        if isinstance(payload, dict):
            reason = payload.get("reason")
            if isinstance(reason, str) and reason.strip():
                return reason.strip()[:300]
            error_details = payload.get("error_details")
            if isinstance(error_details, str) and error_details.strip():
                return error_details.strip()[:300]
    return fallback[:300] if isinstance(fallback, str) and fallback.strip() else None


def _is_truncation_marker(item):
    if item.get("status") == "incomplete":
        return True
    payload = item.get("payload")
    if isinstance(payload, dict):
        result = payload.get("result")
        if isinstance(result, dict) and result.get("possibly_truncated"):
            return True
        reason = payload.get("reason")
        if isinstance(reason, str) and any(
            word in reason.casefold() for word in _TRUNCATION_KEYWORDS
        ):
            return True
    return False


def build_evidence_coverage(
    evidence_inventory,
    window=None,
    collection_errors=None,
    metric_sample_count=None,
    poll_interval_seconds=10,
    reference_time=None,
    max_metric_samples=60,
    provider_capabilities=None,
    provider=None,
):
    """Build a deterministic per-source evidence coverage summary.

    Never mutates ``evidence_inventory`` and never produces causal confidence.
    """
    inventory = [item for item in (evidence_inventory or []) if isinstance(item, dict)]
    safe_poll = max(1, int(poll_interval_seconds or 10))
    window_dict = window if isinstance(window, dict) else {}
    window_start = _parse_iso(window_dict.get("start"))
    window_end = _parse_iso(window_dict.get("end"))
    window_span_seconds = (
        max(0, int((window_end - window_start).total_seconds()))
        if window_start and window_end and window_end >= window_start
        else None
    )

    ref_dt = _parse_iso(reference_time)
    if ref_dt is None:
        collected_times = [
            parsed
            for parsed in (_parse_iso(item.get("collection_timestamp")) for item in inventory)
            if parsed is not None
        ]
        ref_dt = max(collected_times) if collected_times else datetime.now(timezone.utc)

    by_source = {source: [] for source in CANONICAL_SOURCES}
    for item in inventory:
        source_type = item.get("source_type")
        if isinstance(source_type, str) and source_type in by_source:
            by_source[source_type].append(item)
        elif isinstance(source_type, str):
            by_source.setdefault(source_type, []).append(item)

    norm_provider = str(provider).strip().lower() if isinstance(provider, str) and provider.strip() else None
    sources_to_evaluate = list(CANONICAL_SOURCES)
    if norm_provider == "kubernetes" and "kubernetes_event" not in by_source:
        sources_to_evaluate.append("kubernetes_event")
    sources_to_evaluate.extend(
        sorted(key for key in by_source if key not in sources_to_evaluate)
    )

    sources_report = []
    for source_type in sources_to_evaluate:
        items = by_source.get(source_type, [])
        collected_items = [item for item in items if item.get("status") == "collected"]
        incomplete_items = [item for item in items if item.get("status") == "incomplete"]
        failed_items = [item for item in items if item.get("status") == "failed"]
        unavailable_items = [item for item in items if item.get("status") == "unavailable"]
        truncated = any(_is_truncation_marker(item) for item in items)

        event_times = [
            parsed
            for parsed in (_parse_iso(item.get("event_timestamp")) for item in collected_items)
            if parsed is not None
        ]
        latest_event_dt = max(event_times) if event_times else None
        collection_times = [
            parsed
            for parsed in (_parse_iso(item.get("collection_timestamp")) for item in items)
            if parsed is not None
        ]
        latest_collection_dt = max(collection_times) if collection_times else None

        age_seconds = None
        freshness_status = "unknown"
        stale_threshold = _stale_threshold_seconds(
            source_type, safe_poll, window_span_seconds
        )
        if latest_event_dt is not None:
            age_seconds = max(0.0, round((ref_dt - latest_event_dt).total_seconds(), 1))
            if source_type in {"docker_event", "kubernetes_event", "log"} and window_start is not None:
                is_stale = latest_event_dt < window_start
            else:
                is_stale = age_seconds > stale_threshold
            freshness_status = "stale" if is_stale else "fresh"
        elif not collected_items:
            freshness_status = "unavailable"

        collected_count = len(collected_items)
        expected_count = None
        if source_type in {"incident", "inspection"}:
            expected_count = 1
        elif source_type == "metric" and window_span_seconds is not None:
            expected_count = max(
                1, min(int(max_metric_samples), window_span_seconds // safe_poll)
            )
            if metric_sample_count is not None and int(metric_sample_count) > int(max_metric_samples):
                truncated = True

        source_error = _error_for_source(source_type, collection_errors)
        required_capability = SOURCE_CAPABILITY_REQUIREMENTS.get(source_type)
        capability_set = (
            set(provider_capabilities)
            if provider_capabilities is not None
            else None
        )
        unsupported_by_provider = (
            capability_set is not None
            and required_capability is not None
            and required_capability not in capability_set
        )
        reason = None

        if not items:
            if norm_provider == "kubernetes" and source_type == "docker_event":
                state = "not_applicable"
                freshness_status = "not_applicable"
                reason = "Docker lifecycle events do not apply to kubernetes resources."
            elif unsupported_by_provider:
                state = "not_supported"
                freshness_status = "not_supported"
                reason = f"Provider does not declare the '{required_capability}' capability."
            elif source_type in OPTIONAL_SOURCES:
                state = "not_applicable"
                freshness_status = "not_applicable"
                reason = "No matching records were supplied or required for this incident."
            else:
                state = "unavailable"
                freshness_status = "unavailable"
                reason = source_error or f"No {source_type.replace('_', ' ')} evidence was recorded."
        elif not collected_items:
            if unsupported_by_provider:
                state = "not_supported"
                freshness_status = "not_supported"
                reason = f"Provider does not declare the '{required_capability}' capability."
            else:
                state = "unavailable"
                freshness_status = "unavailable"
                reason = _extract_reason(
                    failed_items + unavailable_items + incomplete_items,
                    fallback=source_error
                    or f"No {source_type.replace('_', ' ')} evidence could be collected.",
                )
        else:
            shortfall = expected_count is not None and collected_count < expected_count
            if truncated or incomplete_items or failed_items or shortfall:
                state = "partial"
                parts = []
                if failed_items:
                    parts.append(
                        _extract_reason(failed_items, fallback=source_error or "Partial collection failure.")
                    )
                if truncated or incomplete_items:
                    parts.append(
                        _extract_reason(
                            incomplete_items,
                            fallback=f"{source_type.replace('_', ' ').capitalize()} evidence may be truncated by configured limits.",
                        )
                    )
                if shortfall:
                    parts.append(
                        f"Collected {collected_count} of {expected_count} expected {source_type.replace('_', ' ')} samples."
                    )
                if freshness_status == "stale" and age_seconds is not None:
                    parts.append(f"Latest sample is {int(age_seconds)}s old.")
                reason = " ".join(part for part in parts if part)[:300]
            elif freshness_status == "stale":
                state = "stale"
                reason = (
                    f"Latest {source_type.replace('_', ' ')} evidence is {int(age_seconds)}s old "
                    f"(stale threshold: {stale_threshold}s)."
                )
            else:
                state = "collected"
                if source_error:
                    reason = source_error

        sources_report.append({
            "source_type": source_type,
            "state": state,
            "collected_count": collected_count,
            "expected_count": expected_count,
            "latest_event_timestamp": _format_iso(latest_event_dt) if latest_event_dt else None,
            "latest_collection_timestamp": (
                _format_iso(latest_collection_dt) if latest_collection_dt else None
            ),
            "age_seconds": age_seconds,
            "freshness_status": freshness_status,
            "truncated": truncated,
            "reason": reason,
        })

    applicable_items = [
        s for s in sources_report
        if s["state"] not in {"not_applicable", "not_supported"}
    ]
    collected_sources = sum(1 for s in applicable_items if s["state"] == "collected")
    partial_sources = sum(1 for s in applicable_items if s["state"] == "partial")
    stale_sources = sum(1 for s in applicable_items if s["state"] == "stale")
    unavailable_sources = sum(1 for s in applicable_items if s["state"] == "unavailable")
    not_applicable_sources = sum(1 for s in sources_report if s["state"] == "not_applicable")
    not_supported_sources = sum(1 for s in sources_report if s["state"] == "not_supported")
    applicable_count = len(applicable_items)

    if applicable_count == 0 or (collected_sources + partial_sources + stale_sources) == 0:
        overall_state = "unavailable"
    elif collected_sources == applicable_count:
        overall_state = "collected"
    elif unavailable_sources == 0 and partial_sources == 0 and stale_sources > 0:
        overall_state = "stale"
    else:
        overall_state = "partial"

    coverage_ratio = (
        round(collected_sources / applicable_count, 2) if applicable_count > 0 else None
    )

    return {
        "schema_version": COVERAGE_SCHEMA_VERSION,
        "overall_state": overall_state,
        "applicable_sources": applicable_count,
        "collected_sources": collected_sources,
        "partial_sources": partial_sources,
        "stale_sources": stale_sources,
        "unavailable_sources": unavailable_sources,
        "not_applicable_sources": not_applicable_sources,
        "not_supported_sources": not_supported_sources,
        "coverage_ratio": coverage_ratio,
        "window": {
            "start": window_dict.get("start"),
            "end": window_dict.get("end"),
        } if window_dict else None,
        "evaluated_at": _format_iso(ref_dt),
        "note": COVERAGE_NON_CAUSAL_NOTE,
        "sources": sources_report,
    }
