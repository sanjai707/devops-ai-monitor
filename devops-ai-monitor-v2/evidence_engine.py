"""Extract only typed, directly observed facts from collected evidence."""
FIELD_ALLOWLIST = {
    "inspection": (
        "status", "running", "health_status", "health_failing_streak", "exit_code",
        "oom_killed", "restart_count", "started_at", "finished_at",
        "phase", "ready_containers", "total_containers", "replicas",
        "ready_replicas", "available_replicas", "unschedulable",
    ),
    "metric": ("cpu_percent", "memory_percent", "memory_usage_bytes", "memory_limit_bytes", "restart_count", "health_status", "network_rx_bytes", "network_tx_bytes"),
    "docker_event": ("action",),
    "kubernetes_event": ("reason", "type", "count", "involved_kind", "involved_name"),
    "log": ("line",),
    "incident": ("type", "severity", "title"),
}


def build_evidence_facts(evidence_inventory):
    facts = []
    for item in evidence_inventory or []:
        if not isinstance(item, dict) or item.get("status") != "collected":
            continue
        evidence_id, source_type, payload = item.get("id"), item.get("source_type"), item.get("payload")
        if not isinstance(evidence_id, str) or not isinstance(payload, dict):
            continue
        for field in FIELD_ALLOWLIST.get(source_type, ()):
            value = payload.get(field)
            if value is None:
                continue
            if field in {"running", "oom_killed", "unschedulable"} and not isinstance(value, bool):
                continue
            if field in {"exit_code", "restart_count", "health_failing_streak", "memory_usage_bytes", "memory_limit_bytes", "network_rx_bytes", "network_tx_bytes", "cpu_percent", "memory_percent", "ready_containers", "total_containers", "replicas", "ready_replicas", "available_replicas", "count"} and (isinstance(value, bool) or not isinstance(value, (int, float))):
                continue
            if field in {"status", "health_status", "action", "started_at", "finished_at", "type", "severity", "title", "phase", "reason", "involved_kind", "involved_name"} and not isinstance(value, str):
                continue
            facts.append({"evidence_id": evidence_id, "source_type": source_type, "field": field, "value": value})
        if source_type == "metric_rollup":
            rollup = payload.get("rollup") if isinstance(payload.get("rollup"), dict) else {}
            metrics_map = rollup.get("metrics") if isinstance(rollup.get("metrics"), dict) else {}
            for metric_name, prefix in (("cpu_percent", "cpu"), ("memory_percent", "memory")):
                stats = metrics_map.get(metric_name)
                if isinstance(stats, dict):
                    for stat_key in ("min", "max", "avg", "p95"):
                        val = stats.get(stat_key)
                        if isinstance(val, (int, float)) and not isinstance(val, bool):
                            facts.append({"evidence_id": evidence_id, "source_type": source_type, "field": f"{prefix}_{stat_key}", "value": val})
            for count_field in ("sample_count", "gap_count", "counter_resets"):
                val = rollup.get(count_field)
                if isinstance(val, int) and not isinstance(val, bool):
                    facts.append({"evidence_id": evidence_id, "source_type": source_type, "field": count_field, "value": val})
            shadow = payload.get("baseline_shadow") if isinstance(payload.get("baseline_shadow"), dict) else {}
            if shadow.get("status") == "evaluated":
                shadow_fields = shadow.get("fields") if isinstance(shadow.get("fields"), dict) else {}
                for metric_name, prefix in (("cpu_percent", "cpu"), ("memory_percent", "memory")):
                    entry = shadow_fields.get(metric_name)
                    if isinstance(entry, dict) and isinstance(entry.get("would_flag"), bool):
                        facts.append({"evidence_id": evidence_id, "source_type": source_type, "field": f"shadow_{prefix}_would_flag", "value": entry["would_flag"]})
        if source_type == "docker_event" and isinstance(payload.get("attributes"), dict):
            for field in ("exitCode", "health_status"):
                value = payload["attributes"].get(field)
                if isinstance(value, (str, int, float)) and not isinstance(value, bool):
                    facts.append({"evidence_id": evidence_id, "source_type": source_type, "field": field, "value": value})
    return facts
