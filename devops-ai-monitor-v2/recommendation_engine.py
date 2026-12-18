"""Generate bounded, evidence-linked diagnostic checks for known Docker signals."""
import os
import re


_LOG_FAILURE_PATTERN = re.compile(
    r"\b(parameternotfound|accessdeniedexception|kms:decrypt|ssm:|"
    r"dns resolution failed|temporary failure in name resolution|"
    r"connection refused|connection timed out|timed out)\b",
    re.IGNORECASE,
)


def build_recommendations(evidence_inventory, facts):
    collected = {item.get("id"): item for item in (evidence_inventory or []) if isinstance(item, dict) and item.get("status") == "collected"}
    fields = {}
    for fact in facts or []:
        fields.setdefault(fact["field"], []).append(fact)

    def refs(*names):
        return list(dict.fromkeys(f["evidence_id"] for name in names for f in fields.get(name, []) if f["evidence_id"] in collected))

    def add(checks, description, reason, evidence_ids, followup=None):
        if not evidence_ids:
            return
        item = {
            "description": description, "reason": reason, "evidence_ids": evidence_ids,
            "expected_impact": "Adds diagnostic context; does not itself prove root cause.",
            "risk_level": "low", "required_approval": False,
            "verification_steps": ["Correlate returned evidence timestamps with the incident window."],
            "rollback_considerations": "Not applicable; read-only.",
        }
        if followup:
            item["followup_action_id"] = followup
        checks.append(item)

    checks = []
    inspection_oom_true = any(f["value"] is True for f in fields.get("oom_killed", []))
    inspection_oom_false = any(f["value"] is False for f in fields.get("oom_killed", []))
    oom_event = any(str(f["value"]).casefold() == "oom" for f in fields.get("action", []))
    oom_conflict = inspection_oom_false and oom_event
    oom = inspection_oom_true or (oom_event and not inspection_oom_false)
    unhealthy = any(str(f["value"]).casefold() == "unhealthy" for f in fields.get("health_status", []))
    codes = [f["value"] for f in fields.get("exit_code", [])]
    has_logs = bool(refs("line"))
    cpu_threshold = float(os.getenv("CPU_WARNING_PERCENT", "80"))
    memory_threshold = float(os.getenv("MEMORY_WARNING_PERCENT", "85"))
    high_cpu_ids = list(dict.fromkeys(
        f["evidence_id"] for f in fields.get("cpu_percent", [])
        if f["evidence_id"] in collected and f["value"] >= cpu_threshold
    ))
    high_mem_ids = list(dict.fromkeys(
        f["evidence_id"] for f in fields.get("memory_percent", [])
        if f["evidence_id"] in collected and f["value"] >= memory_threshold
    ))
    high_restart_ids = list(dict.fromkeys(
        f["evidence_id"] for f in fields.get("restart_count", [])
        if f["evidence_id"] in collected and f["value"] >= 2
    ))
    non_signal_exit_ids = list(dict.fromkeys(
        f["evidence_id"] for f in fields.get("exit_code", [])
        if f["evidence_id"] in collected and f["value"] not in (0, 137, 143)
    ))
    matching_log_ids = list(dict.fromkeys(
        f["evidence_id"] for f in fields.get("line", [])
        if f["evidence_id"] in collected and isinstance(f.get("value"), str)
        and _LOG_FAILURE_PATTERN.search(f["value"])
    ))

    if oom_conflict:
        add(checks, "Collect the surrounding Docker lifecycle events and reconcile the OOM event with the inspection snapshot.", "Docker inspection reports OOMKilled=false while a Docker OOM event is present; preserve the conflict until the event timeline and container identity are reconciled.", refs("oom_killed", "action"), "docker.container-events")
    elif oom:
        add(checks, "Compare pre-termination memory samples with the configured container memory limit.", "Docker evidence records an OOM condition; memory trend and limit context are needed before recommending a capacity change.", refs("oom_killed", "action", "memory_percent", "memory_usage_bytes", "memory_limit_bytes"))
        if not has_logs:
            add(checks, "Collect timestamped container logs around termination.", "No collected log-line evidence is available to identify application activity before termination.", refs("oom_killed", "action"), "docker.container-logs")
    if unhealthy:
        add(checks, "Inspect Docker health-check output and recent application logs.", "Docker reports an unhealthy status; failing probe output is needed to identify the failed check or dependency.", refs("health_status"), None if has_logs else "docker.container-logs")
    if 137 in codes and not oom:
        add(checks, "Review Docker daemon events around the container FinishedAt timestamp.", "Exit code 137 is SIGKILL-compatible but does not identify the sender or prove OOM.", refs("exit_code", "oom_killed"), "docker.container-events")
        if not has_logs:
            add(checks, "Collect timestamped container logs near termination.", "No log lines were collected for the incident window.", refs("exit_code"), "docker.container-logs")
    if 143 in codes:
        add(checks, "Review Docker lifecycle events around the container FinishedAt timestamp.", "Exit code 143 is SIGTERM-compatible but does not identify who sent the signal.", refs("exit_code"), "docker.container-events")
    if high_cpu_ids:
        add(checks, "Compare recent CPU utilization samples and inspect application logs for saturated worker pools or tight loops.", "Collected CPU metrics meet or exceed the warning threshold.", high_cpu_ids, None if has_logs else "docker.container-logs")
    if high_mem_ids and not oom and not oom_conflict:
        add(checks, "Compare memory utilization trend against the configured container limit and inspect application logs for allocation or heap pressure.", "Collected memory metrics meet or exceed the warning threshold without a confirmed Docker OOM kill.", high_mem_ids, None if has_logs else "docker.container-logs")
    if high_restart_ids or non_signal_exit_ids:
        add(checks, "Inspect startup logs and runtime configuration around the recent non-zero exit or restart events.", "Collected evidence shows repeated restarts or a non-zero application exit code.", list(dict.fromkeys([*high_restart_ids, *non_signal_exit_ids])), None if has_logs else "docker.container-logs")
    if matching_log_ids:
        add(checks, "Verify upstream network/DNS reachability or configuration permissions referenced in the collected logs.", "Collected log lines report explicit connectivity, DNS, or external configuration/permission errors.", matching_log_ids)
    return checks
