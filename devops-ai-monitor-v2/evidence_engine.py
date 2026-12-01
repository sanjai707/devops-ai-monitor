"""Extract only typed, directly observed facts from collected evidence."""
FIELD_ALLOWLIST = {
    "inspection": ("status", "running", "health_status", "health_failing_streak", "exit_code", "oom_killed", "restart_count", "started_at", "finished_at"),
    "metric": ("cpu_percent", "memory_percent", "memory_usage_bytes", "memory_limit_bytes", "restart_count", "health_status", "network_rx_bytes", "network_tx_bytes"),
    "docker_event": ("action",),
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
            if field in {"running", "oom_killed"} and not isinstance(value, bool):
                continue
            if field in {"exit_code", "restart_count", "health_failing_streak", "memory_usage_bytes", "memory_limit_bytes", "network_rx_bytes", "network_tx_bytes", "cpu_percent", "memory_percent"} and (isinstance(value, bool) or not isinstance(value, (int, float))):
                continue
            if field in {"status", "health_status", "action", "started_at", "finished_at", "type", "severity", "title"} and not isinstance(value, str):
                continue
            facts.append({"evidence_id": evidence_id, "source_type": source_type, "field": field, "value": value})
        if source_type == "docker_event" and isinstance(payload.get("attributes"), dict):
            for field in ("exitCode", "health_status"):
                value = payload["attributes"].get(field)
                if isinstance(value, (str, int, float)) and not isinstance(value, bool):
                    facts.append({"evidence_id": evidence_id, "source_type": source_type, "field": field, "value": value})
    return facts
