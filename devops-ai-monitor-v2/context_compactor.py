"""Deterministic context compaction for Ollama investigation prompts.

Compacts evidence context without weakening evidence grounding:
- Deduplicates repeated log lines, Docker events, operator annotations, and typed facts
  while preserving all merged evidence IDs and repeat counts.
- Downsamples metric series into time buckets with min/max/avg/last, preserving spikes
  and threshold crossings first, then most recent buckets.
- Enforces per-source and total token budgets using a deterministic stdlib estimator
  (ceil(utf8_bytes / 4)).
- Never drops Tier 0 grounding items: incident identity, collected inspection snapshots,
  non-log typed facts, contradiction/gap markers, and coverage states.
- Emits an auditable omission record (evidence IDs, counts, and reason per source).
"""

import json
import os
import re

from evidence_engine import build_evidence_facts

COMPACTION_SCHEMA_VERSION = "context-compaction-v1"
TOKEN_ESTIMATOR_NAME = "utf8_bytes_div_4_ceil"

DEFAULT_SOURCE_CAPS = {
    "incident": None,
    "inspection": None,
    "metric": 12,
    "docker_event": 20,
    "log": 20,
    "operator_action": 10,
    "knowledge": 5,
}
DEFAULT_SOURCE_TOKEN_BUDGETS = {
    "incident": 600,
    "inspection": 900,
    "metric": 900,
    "docker_event": 800,
    "log": 1000,
    "operator_action": 400,
    "knowledge": 500,
}
DEFAULT_TOTAL_TOKEN_BUDGET = 4000
DEFAULT_TIMELINE_CAP = 25
DEFAULT_METRIC_BUCKETS = 8

SELECTION_RULES = {
    "metric": "Bucketed min/max/avg/last; spike and threshold-crossing buckets preserved first, then most recent.",
    "docker_event": "Deduped by (action, attributes); critical lifecycle actions first, then most recent.",
    "log": "Deduped by normalized message; error/failure/injection-filtered lines first, then repeat count, then most recent.",
    "operator_action": "Deduped by (source, action, result, context); most recent first.",
    "knowledge": "Deduped by knowledge_id; most recent first.",
}

_NEVER_DROP_TIERS = (
    "incident",
    "inspection",
    "typed_facts",
    "gap_markers",
    "coverage_summary",
)
_ISO_PREFIX_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?\s*"
)
_WHITESPACE_RE = re.compile(r"\s+")
_HIGH_SIGNAL_LOG_RE = re.compile(
    r"\b(oom|out.of.memory|kill(?:ed)?|sigkill|sigterm|error|err|fatal|panic|fail(?:ed|ure)?|"
    r"unhealthy|timeout|timed out|refused|unreachable|exception|traceback|denied|exit(?:ed)?|crash(?:ed)?)\b",
    re.IGNORECASE,
)
_CRITICAL_EVENT_ACTIONS = frozenset({"oom", "die", "kill", "stop", "restart"})
_NUMERIC_METRIC_FIELDS = (
    "cpu_percent",
    "memory_percent",
    "memory_usage_bytes",
    "restart_count",
    "network_rx_bytes",
    "network_tx_bytes",
)


def _canonical_json(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"))


def estimate_tokens(value):
    """Deterministic token estimate using ceil(len(utf8_bytes) / 4)."""
    text = value if isinstance(value, str) else _canonical_json(value)
    if not text:
        return 0
    return (len(text.encode("utf-8")) + 3) // 4


def _normalize_log_line(line):
    text = str(line or "").strip()
    stripped = _ISO_PREFIX_RE.sub("", text, count=1)
    return _WHITESPACE_RE.sub(" ", stripped).strip()


def _dedupe_typed_facts(inventory, cpu_warning=80.0, memory_warning=85.0):
    """Build and dedupe typed facts while preserving all source evidence IDs.

    Always preserves incident, inspection, and docker_event typed facts.
    For high-volume metric samples, preserves threshold-crossing, unhealthy,
    and restart-count facts (while full metric distributions stay in bucket summaries).
    """
    non_log_inventory = [
        item for item in inventory
        if isinstance(item, dict) and item.get("source_type") != "log"
    ]
    raw_facts = build_evidence_facts(non_log_inventory)
    grouped = {}
    for fact in raw_facts:
        src = fact.get("source_type")
        field = fact.get("field")
        val = fact.get("value")
        # Skip raw network byte counters and sub-threshold metric noise in Tier 0 facts
        # (bucket summaries carry full min/max/avg/last distributions).
        if src == "metric":
            keep_metric_fact = (
                (field == "cpu_percent" and isinstance(val, (int, float)) and not isinstance(val, bool) and val >= cpu_warning)
                or (field == "memory_percent" and isinstance(val, (int, float)) and not isinstance(val, bool) and val >= memory_warning)
                or field in {"health_status", "restart_count"}
            )
            if not keep_metric_fact:
                continue
        key = (src, field, _canonical_json(val))
        entry = grouped.get(key)
        ev_id = fact.get("evidence_id")
        if entry is None:
            grouped[key] = {
                "source_type": src,
                "field": field,
                "value": val,
                "evidence_ids": [ev_id] if isinstance(ev_id, str) else [],
                "repeat_count": 1,
            }
        else:
            if isinstance(ev_id, str) and ev_id not in entry["evidence_ids"]:
                entry["evidence_ids"].append(ev_id)
            entry["repeat_count"] += 1

    deduped = []
    for key in sorted(grouped):
        entry = grouped[key]
        ids = sorted(entry["evidence_ids"])
        item = {
            "source_type": entry["source_type"],
            "field": entry["field"],
            "value": entry["value"],
            "evidence_id": ids[0] if ids else None,
        }
        if entry["repeat_count"] > 1:
            item["repeat_count"] = entry["repeat_count"]
        if len(ids) > 1:
            item["evidence_ids"] = ids
        deduped.append(item)
    deduped_removed = max(0, len(raw_facts) - len(deduped))
    return deduped, deduped_removed


def _compact_coverage_summary(coverage):
    if not isinstance(coverage, dict):
        return None
    states = {}
    truncated = []
    for src in coverage.get("sources") or []:
        if not isinstance(src, dict):
            continue
        state = src.get("state")
        name = src.get("source_type")
        if not name or state == "not_applicable":
            continue
        if src.get("expected_count") is not None:
            states[name] = f"{state}({src.get('collected_count')}/{src.get('expected_count')})"
        else:
            states[name] = state
        if src.get("truncated"):
            truncated.append(name)
    out = {
        "overall": coverage.get("overall_state"),
        "ratio": coverage.get("coverage_ratio"),
        "states": states,
    }
    if truncated:
        out["truncated"] = sorted(truncated)
    return out


def _downsample_metrics(metric_items, max_buckets, cpu_warning, memory_warning):
    """Bucket collected metric items into deterministic min/max/avg/last summaries."""
    if not metric_items:
        return [], 0, 0
    ordered = sorted(
        metric_items,
        key=lambda item: (item.get("event_timestamp") or "", item.get("id") or ""),
    )
    if len(ordered) <= max_buckets:
        items_out = []
        for item in ordered:
            payload = item.get("payload") if isinstance(item.get("payload"), dict) else {}
            cpu = payload.get("cpu_percent")
            mem = payload.get("memory_percent")
            health = payload.get("health_status")
            is_spike = bool(
                (isinstance(cpu, (int, float)) and not isinstance(cpu, bool) and cpu >= cpu_warning)
                or (isinstance(mem, (int, float)) and not isinstance(mem, bool) and mem >= memory_warning)
                or (isinstance(health, str) and health.casefold() == "unhealthy")
            )
            compact = {
                "id": item.get("id"),
                "source_type": "metric",
                "status": "collected",
                "event_timestamp": item.get("event_timestamp"),
                "payload": payload,
                "_priority_spike": is_spike,
            }
            items_out.append(compact)
        return items_out, 0, 0

    total = len(ordered)
    bucket_count = max(1, min(int(max_buckets), total))
    # Partition deterministically into contiguous chronological buckets.
    buckets = []
    prev_restart = None
    prev_health = None
    for idx in range(bucket_count):
        start_i = (idx * total) // bucket_count
        end_i = ((idx + 1) * total) // bucket_count
        chunk = ordered[start_i:end_i]
        if not chunk:
            continue
        ids = sorted(item.get("id") for item in chunk if isinstance(item.get("id"), str))
        timestamps = [
            item.get("event_timestamp") for item in chunk if item.get("event_timestamp")
        ]
        summary_payload = {
            "sample_count": len(chunk),
            "bucket_start": timestamps[0] if timestamps else None,
            "bucket_end": timestamps[-1] if timestamps else None,
        }
        has_spike = False
        health_values = set()
        running_values = set()
        for field in _NUMERIC_METRIC_FIELDS:
            values = []
            for item in chunk:
                payload = item.get("payload") if isinstance(item.get("payload"), dict) else {}
                val = payload.get(field)
                if isinstance(val, (int, float)) and not isinstance(val, bool):
                    values.append(float(val))
            if values:
                stats = {
                    "min": round(min(values), 2),
                    "max": round(max(values), 2),
                    "avg": round(sum(values) / len(values), 2),
                    "last": round(values[-1], 2),
                }
                summary_payload[field] = stats
                if field == "cpu_percent" and stats["max"] >= cpu_warning:
                    has_spike = True
                if field == "memory_percent" and stats["max"] >= memory_warning:
                    has_spike = True
        for item in chunk:
            payload = item.get("payload") if isinstance(item.get("payload"), dict) else {}
            health = payload.get("health_status")
            if isinstance(health, str) and health.strip():
                health_norm = health.strip().casefold()
                health_values.add(health_norm)
                if health_norm == "unhealthy":
                    has_spike = True
                if prev_health is not None and health_norm != prev_health:
                    has_spike = True
                prev_health = health_norm
            running = payload.get("running")
            if isinstance(running, (bool, int)):
                running_values.add(bool(running))
            restarts = payload.get("restart_count")
            if isinstance(restarts, int) and not isinstance(restarts, bool):
                if prev_restart is not None and restarts > prev_restart:
                    has_spike = True
                prev_restart = restarts
        if health_values:
            summary_payload["health_statuses"] = sorted(health_values)
        if running_values:
            summary_payload["running_states"] = sorted(running_values)
        summary_payload["spike_or_threshold_crossing"] = has_spike
        buckets.append({
            "id": ids[-1] if ids else f"MET-B{idx + 1:02d}",
            "evidence_ids": ids,
            "source_type": "metric",
            "status": "collected",
            "compacted": "bucket_summary",
            "event_timestamp": timestamps[-1] if timestamps else None,
            "payload": summary_payload,
            "_priority_spike": has_spike,
        })
    return buckets, len(buckets), total


def _dedupe_logs(log_items):
    grouped = {}
    for item in log_items:
        payload = item.get("payload") if isinstance(item.get("payload"), dict) else {}
        ev_id = item.get("id")
        ts = item.get("event_timestamp") or ""
        if "line" in payload and isinstance(payload.get("line"), str):
            norm = _normalize_log_line(payload["line"])
            key = ("line", norm)
            display_payload = {"line": payload["line"]}
        else:
            key = ("other", _canonical_json(payload))
            display_payload = payload
        is_injection = bool(item.get("prompt_injection_filtered"))
        is_signal = is_injection or bool(
            isinstance(display_payload.get("line"), str)
            and _HIGH_SIGNAL_LOG_RE.search(display_payload["line"])
        )
        entry = grouped.get(key)
        if entry is None:
            grouped[key] = {
                "id": ev_id,
                "evidence_ids": [ev_id] if isinstance(ev_id, str) else [],
                "repeat_count": 1,
                "first_seen_at": ts or None,
                "last_seen_at": ts or None,
                "payload": display_payload,
                "reliability": item.get("reliability"),
                "prompt_injection_filtered": is_injection,
                "_signal": is_signal,
            }
        else:
            entry["repeat_count"] += 1
            if isinstance(ev_id, str) and ev_id not in entry["evidence_ids"]:
                entry["evidence_ids"].append(ev_id)
            if ts and (not entry["first_seen_at"] or ts < entry["first_seen_at"]):
                entry["first_seen_at"] = ts
            if ts and (not entry["last_seen_at"] or ts >= entry["last_seen_at"]):
                entry["last_seen_at"] = ts
                entry["id"] = ev_id
            entry["prompt_injection_filtered"] = entry["prompt_injection_filtered"] or is_injection
            entry["_signal"] = entry["_signal"] or is_signal

    out = []
    for entry in grouped.values():
        ids = sorted(entry["evidence_ids"])
        rec = {
            "id": ids[-1] if ids else entry["id"],
            "source_type": "log",
            "status": "collected",
            "event_timestamp": entry["last_seen_at"],
            "repeat_count": entry["repeat_count"],
            "payload": entry["payload"],
            "_signal": entry["_signal"],
            "_last_seen": entry["last_seen_at"] or "",
        }
        if entry["repeat_count"] > 1:
            rec["first_seen_at"] = entry["first_seen_at"]
            rec["evidence_ids"] = ids
        if entry["prompt_injection_filtered"]:
            rec["prompt_injection_filtered"] = True
        out.append(rec)

    # Combine into single total order: signal desc, repeat desc, last_seen desc, id asc.
    out.sort(key=lambda r: r.get("id") or "")
    out.sort(key=lambda r: r["_last_seen"], reverse=True)
    out.sort(key=lambda r: r["repeat_count"], reverse=True)
    out.sort(key=lambda r: 0 if r["_signal"] else 1)

    deduped_removed = max(0, len(log_items) - len(out))
    return out, deduped_removed


def _dedupe_events(event_items):
    grouped = {}
    for item in event_items:
        payload = item.get("payload") if isinstance(item.get("payload"), dict) else {}
        action = str(payload.get("action") or "").casefold()
        attrs = payload.get("attributes") if isinstance(payload.get("attributes"), dict) else {}
        key = (action, _canonical_json(attrs))
        ev_id = item.get("id")
        ts = item.get("event_timestamp") or ""
        health_unhealthy = action.startswith("health_status:") and "unhealthy" in action
        is_critical = action in _CRITICAL_EVENT_ACTIONS or health_unhealthy
        entry = grouped.get(key)
        if entry is None:
            grouped[key] = {
                "id": ev_id,
                "evidence_ids": [ev_id] if isinstance(ev_id, str) else [],
                "repeat_count": 1,
                "first_seen_at": ts or None,
                "last_seen_at": ts or None,
                "payload": payload,
                "_critical": is_critical,
            }
        else:
            entry["repeat_count"] += 1
            if isinstance(ev_id, str) and ev_id not in entry["evidence_ids"]:
                entry["evidence_ids"].append(ev_id)
            if ts and (not entry["first_seen_at"] or ts < entry["first_seen_at"]):
                entry["first_seen_at"] = ts
            if ts and (not entry["last_seen_at"] or ts >= entry["last_seen_at"]):
                entry["last_seen_at"] = ts
                entry["id"] = ev_id
            entry["_critical"] = entry["_critical"] or is_critical

    out = []
    for entry in grouped.values():
        ids = sorted(entry["evidence_ids"])
        rec = {
            "id": ids[-1] if ids else entry["id"],
            "source_type": "docker_event",
            "status": "collected",
            "event_timestamp": entry["last_seen_at"],
            "repeat_count": entry["repeat_count"],
            "payload": entry["payload"],
            "_critical": entry["_critical"],
            "_last_seen": entry["last_seen_at"] or "",
        }
        if entry["repeat_count"] > 1:
            rec["first_seen_at"] = entry["first_seen_at"]
            rec["evidence_ids"] = ids
        out.append(rec)

    out.sort(key=lambda r: r.get("id") or "")
    out.sort(key=lambda r: r["_last_seen"], reverse=True)
    out.sort(key=lambda r: 0 if r["_critical"] else 1)

    deduped_removed = max(0, len(event_items) - len(out))
    return out, deduped_removed


def _dedupe_generic(items, source_type, key_fn):
    grouped = {}
    for item in items:
        payload = item.get("payload") if isinstance(item.get("payload"), dict) else {}
        key = key_fn(payload)
        ev_id = item.get("id")
        ts = item.get("event_timestamp") or ""
        entry = grouped.get(key)
        if entry is None:
            grouped[key] = {
                "id": ev_id,
                "evidence_ids": [ev_id] if isinstance(ev_id, str) else [],
                "repeat_count": 1,
                "first_seen_at": ts or None,
                "last_seen_at": ts or None,
                "payload": payload,
            }
        else:
            entry["repeat_count"] += 1
            if isinstance(ev_id, str) and ev_id not in entry["evidence_ids"]:
                entry["evidence_ids"].append(ev_id)
            if ts and (not entry["first_seen_at"] or ts < entry["first_seen_at"]):
                entry["first_seen_at"] = ts
            if ts and (not entry["last_seen_at"] or ts >= entry["last_seen_at"]):
                entry["last_seen_at"] = ts
                entry["id"] = ev_id

    out = []
    for entry in grouped.values():
        ids = sorted(entry["evidence_ids"])
        rec = {
            "id": ids[-1] if ids else entry["id"],
            "source_type": source_type,
            "status": "collected",
            "event_timestamp": entry["last_seen_at"],
            "repeat_count": entry["repeat_count"],
            "payload": entry["payload"],
            "_last_seen": entry["last_seen_at"] or "",
        }
        if entry["repeat_count"] > 1:
            rec["first_seen_at"] = entry["first_seen_at"]
            rec["evidence_ids"] = ids
        out.append(rec)

    out.sort(key=lambda r: r.get("id") or "")
    out.sort(key=lambda r: r["_last_seen"], reverse=True)
    return out, max(0, len(items) - len(out))


def _ids_for_item(item):
    ids = item.get("evidence_ids")
    if isinstance(ids, list) and ids:
        return [ev_id for ev_id in ids if isinstance(ev_id, str)]
    ev_id = item.get("id")
    return [ev_id] if isinstance(ev_id, str) else []


def _strip_internal_keys(item):
    return {k: v for k, v in item.items() if not k.startswith("_")}


def compact_investigation_context(
    *,
    incident,
    container,
    window,
    evidence_inventory,
    timeline,
    missing_information=None,
    collection_errors=None,
    coverage=None,
    source_caps=None,
    source_token_budgets=None,
    total_token_budget=DEFAULT_TOTAL_TOKEN_BUDGET,
    timeline_cap=DEFAULT_TIMELINE_CAP,
    metric_buckets=DEFAULT_METRIC_BUCKETS,
    cpu_warning_percent=None,
    memory_warning_percent=None,
):
    """Return ``(compacted_model_context, compaction_record)`` deterministically."""
    inventory = [item for item in (evidence_inventory or []) if isinstance(item, dict)]
    raw_timeline = [entry for entry in (timeline or []) if isinstance(entry, dict)]
    missing_list = list(dict.fromkeys(missing_information or []))
    error_list = list(dict.fromkeys(collection_errors or []))

    caps = dict(DEFAULT_SOURCE_CAPS)
    if isinstance(source_caps, dict):
        caps.update(source_caps)
    budgets = dict(DEFAULT_SOURCE_TOKEN_BUDGETS)
    if isinstance(source_token_budgets, dict):
        budgets.update(source_token_budgets)
    safe_total_budget = max(1, int(total_token_budget))
    safe_timeline_cap = max(1, int(timeline_cap))
    safe_metric_buckets = max(1, int(metric_buckets))
    cpu_warn = (
        float(cpu_warning_percent)
        if cpu_warning_percent is not None
        else float(os.getenv("CPU_WARNING_PERCENT", "80"))
    )
    mem_warn = (
        float(memory_warning_percent)
        if memory_warning_percent is not None
        else float(os.getenv("MEMORY_WARNING_PERCENT", "85"))
    )

    uncompacted_context = {
        "incident": incident,
        "container": container,
        "window": window,
        "evidence_inventory": inventory,
        "timeline": raw_timeline,
        "missing_information": missing_list,
        "collection_errors": error_list,
    }
    uncompacted_serialized = _canonical_json(uncompacted_context)
    chars_before = len(uncompacted_serialized)
    tokens_before = estimate_tokens(uncompacted_serialized)

    # Partition inventory items cleanly by tier/status.
    required_items = []
    gap_markers = []
    collected_by_source = {
        "metric": [],
        "docker_event": [],
        "log": [],
        "operator_action": [],
        "knowledge": [],
    }
    for item in sorted(inventory, key=lambda i: (i.get("source_type") or "", i.get("id") or "")):
        status = item.get("status")
        source_type = item.get("source_type")
        if status in {"unavailable", "failed", "incomplete"}:
            payload = item.get("payload") if isinstance(item.get("payload"), dict) else {}
            reason = payload.get("reason") or payload.get("error_details") or f"Status: {status}"
            gap_markers.append({
                "id": item.get("id"),
                "source_type": source_type,
                "status": status,
                "payload": {"reason": str(reason)[:240]},
            })
        elif source_type in {"incident", "inspection"}:
            required_items.append(item)
        elif source_type in collected_by_source:
            collected_by_source[source_type].append(item)
        else:
            required_items.append(item)

    typed_facts, facts_deduped = _dedupe_typed_facts(
        inventory, cpu_warning=cpu_warn, memory_warning=mem_warn
    )
    coverage_summary = _compact_coverage_summary(coverage)

    deduplicated_counts = {}
    if facts_deduped:
        deduplicated_counts["typed_facts"] = facts_deduped

    omitted_buckets = {}

    def record_omission(source_type, item, reason):
        key = (source_type, reason)
        ids = _ids_for_item(item)
        bucket = omitted_buckets.setdefault(key, set())
        bucket.update(ids)

    # Prepare deterministic candidates per compactable source.
    metric_candidates, metric_buckets_created, metric_samples_summarized = _downsample_metrics(
        collected_by_source["metric"], safe_metric_buckets, cpu_warn, mem_warn
    )
    # Order metric candidates: spikes first, then most recent.
    metric_candidates.sort(key=lambda r: r.get("id") or "")
    metric_candidates.sort(key=lambda r: r.get("event_timestamp") or "", reverse=True)
    metric_candidates.sort(key=lambda r: 0 if r.get("_priority_spike") else 1)

    event_candidates, events_deduped = _dedupe_events(collected_by_source["docker_event"])
    if events_deduped:
        deduplicated_counts["docker_event"] = events_deduped

    log_candidates, logs_deduped = _dedupe_logs(collected_by_source["log"])
    if logs_deduped:
        deduplicated_counts["log"] = logs_deduped

    action_candidates, actions_deduped = _dedupe_generic(
        collected_by_source["operator_action"],
        "operator_action",
        lambda p: (
            str(p.get("source") or ""),
            str(p.get("action") or ""),
            str(p.get("result") or ""),
            str(p.get("context") or ""),
        ),
    )
    if actions_deduped:
        deduplicated_counts["operator_action"] = actions_deduped

    knowledge_candidates, knowledge_deduped = _dedupe_generic(
        collected_by_source["knowledge"],
        "knowledge",
        lambda p: (str(p.get("knowledge_id") or ""), str(p.get("title") or "")),
    )
    if knowledge_deduped:
        deduplicated_counts["knowledge"] = knowledge_deduped

    candidates_by_source = {
        "metric": metric_candidates,
        "docker_event": event_candidates,
        "log": log_candidates,
        "operator_action": action_candidates,
        "knowledge": knowledge_candidates,
    }

    # Apply per-source count caps and per-source token budgets.
    retained_by_source = {}
    for source_type in ("metric", "docker_event", "log", "operator_action", "knowledge"):
        cap = caps.get(source_type)
        src_budget = budgets.get(source_type)
        used_tokens = 0
        kept = []
        for item in candidates_by_source[source_type]:
            clean = _strip_internal_keys(item)
            if cap is not None and len(kept) >= int(cap):
                record_omission(source_type, clean, "source_cap_exceeded")
                continue
            item_tokens = estimate_tokens(clean)
            if src_budget is not None and used_tokens + item_tokens > int(src_budget):
                record_omission(source_type, clean, "source_token_budget_exceeded")
                continue
            kept.append(clean)
            used_tokens += item_tokens
        retained_by_source[source_type] = kept

    # Tier 0 skeleton (never dropped).
    tier0_context = {
        "incident": incident,
        "container": container,
        "window": window,
        "typed_facts": typed_facts,
        "coverage_summary": coverage_summary,
        "missing_information": missing_list,
        "collection_errors": error_list,
    }
    required_inventory = list(required_items) + list(gap_markers)

    # Assemble retained optional items in priority order within total_token_budget.
    def assemble(inv_items, tl_items, omission_count):
        ctx = dict(tier0_context)
        ctx["evidence_inventory"] = inv_items
        ctx["timeline"] = tl_items
        if omission_count > 0:
            ctx["compaction_notice"] = {
                "omitted_evidence_count": omission_count,
                "metric_buckets_created": metric_buckets_created,
                "note": "Repeated logs/events were deduplicated and metrics summarized with evidence IDs preserved. Do not treat omitted items as absent events.",
            }
        return ctx

    tier0_tokens = estimate_tokens(assemble(required_inventory, [], 0))
    budget_exceeded_by_required = tier0_tokens > safe_total_budget
    running_tokens = tier0_tokens

    final_optional = {
        source_type: [] for source_type in ("metric", "docker_event", "log", "operator_action", "knowledge")
    }
    for source_type in ("metric", "docker_event", "log", "operator_action", "knowledge"):
        for item in retained_by_source[source_type]:
            item_tokens = estimate_tokens(item)
            if running_tokens + item_tokens > safe_total_budget:
                record_omission(source_type, item, "total_token_budget_exceeded")
                continue
            final_optional[source_type].append(item)
            running_tokens += item_tokens

    # Re-order retained metric buckets chronologically for model readability.
    final_optional["metric"].sort(
        key=lambda r: (r.get("event_timestamp") or "", r.get("id") or "")
    )
    final_inventory = (
        required_inventory
        + final_optional["metric"]
        + final_optional["docker_event"]
        + final_optional["operator_action"]
        + final_optional["log"]
        + final_optional["knowledge"]
    )

    retained_ids = sorted({
        ev_id
        for item in final_inventory
        for ev_id in _ids_for_item(item)
    })
    retained_id_set = set(retained_ids)

    # Compact timeline: keep entries tied to retained IDs, deterministic order, capped.
    tl_candidates = [
        entry for entry in raw_timeline
        if not entry.get("evidence_id") or entry.get("evidence_id") in retained_id_set
    ]
    tl_candidates.sort(key=lambda e: (e.get("timestamp") or "", e.get("evidence_id") or ""))
    # Prioritize incident / inspection / before-after transition entries when capping.
    if len(tl_candidates) > safe_timeline_cap:
        priority_tl = [
            e for e in tl_candidates
            if e.get("source_type") in {"incident", "inspection", "docker_event", "correlated_metric_change"}
        ]
        other_tl = [
            e for e in tl_candidates
            if e.get("source_type") not in {"incident", "inspection", "docker_event", "correlated_metric_change"}
        ]
        selected_tl = (priority_tl + other_tl[-max(0, safe_timeline_cap - len(priority_tl)):])[:safe_timeline_cap]
        selected_tl.sort(key=lambda e: (e.get("timestamp") or "", e.get("evidence_id") or ""))
    else:
        selected_tl = tl_candidates

    # Trim timeline further if it pushes context over total_token_budget (Tier 0 untouched).
    final_timeline = list(selected_tl)
    omitted_evidence = [
        {
            "source_type": source_type,
            "count": len(ids),
            "evidence_ids": sorted(ids),
            "reason": reason,
        }
        for (source_type, reason), ids in sorted(omitted_buckets.items())
        if ids
    ]
    total_omitted = sum(entry["count"] for entry in omitted_evidence)

    while final_timeline and estimate_tokens(assemble(final_inventory, final_timeline, total_omitted)) > safe_total_budget:
        if budget_exceeded_by_required:
            final_timeline = []
            break
        final_timeline.pop(0)

    compacted_context = assemble(final_inventory, final_timeline, total_omitted)
    compacted_serialized = _canonical_json(compacted_context)
    chars_after = len(compacted_serialized)
    tokens_after = estimate_tokens(compacted_serialized)
    tokens_saved = max(0, tokens_before - tokens_after)
    reduction_percent = (
        round(((tokens_before - tokens_after) / tokens_before) * 100.0, 1)
        if tokens_before > 0 and tokens_after < tokens_before
        else 0.0
    )

    compaction_record = {
        "schema_version": COMPACTION_SCHEMA_VERSION,
        "deterministic": True,
        "selection_rules": dict(SELECTION_RULES),
        "token_estimator": TOKEN_ESTIMATOR_NAME,
        "total_token_budget": safe_total_budget,
        "estimated_tokens_before": tokens_before,
        "estimated_tokens_after": tokens_after,
        "chars_before": chars_before,
        "chars_after": chars_after,
        "tokens_saved": tokens_saved,
        "reduction_percent": reduction_percent,
        "budget_exceeded_by_required": budget_exceeded_by_required,
        "never_dropped_tiers": list(_NEVER_DROP_TIERS),
        "deduplicated_counts": deduplicated_counts,
        "metric_buckets_created": metric_buckets_created,
        "metric_samples_summarized": metric_samples_summarized,
        "retained_evidence_ids": retained_ids,
        "omitted_count": total_omitted,
        "omitted_evidence": omitted_evidence,
    }
    return compacted_context, compaction_record
