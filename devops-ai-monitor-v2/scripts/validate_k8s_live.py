"""Validate the read-only KubernetesProvider against a live local/CI cluster API.

Strictly read-only and emits sanitised summary output only (never prints bearer
tokens, CA certificates, kubeconfig contents, or container env/secret values).

Expected environment variables:
  KUBERNETES_ENABLED=true
  KUBERNETES_METRICS_ENABLED=true   (optional; asserts live PodMetrics when true)
  KUBERNETES_LOGS_ENABLED=true      (optional; asserts bounded redacted logs when true)
  KUBERNETES_API_SERVER=https://127.0.0.1:<port>
  KUBERNETES_BEARER_TOKEN_FILE=/path/to/sa-token
  KUBERNETES_CA_CERT_PATH=/path/to/ca.crt
  KUBERNETES_VERIFY_TLS=true
  KUBERNETES_NAMESPACE=monitor-val
  KUBERNETES_CLUSTER_ID=phase9c-k3d-ci
"""

import argparse
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from evidence_coverage import build_evidence_coverage
from evidence_engine import build_evidence_facts
from providers import KubernetesProvider, ProviderCapability, ProviderOperationError, ProviderState
from providers.kubernetes_provider import build_kubernetes_evidence_inventory


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def run_validation(
    namespace: str,
    healthy_pod: str,
    unhealthy_pod: str,
    env_sentinel: str,
    log_sentinel: str,
) -> dict:
    provider = KubernetesProvider()
    metrics_enabled = provider.is_metrics_enabled()
    logs_enabled = provider.is_logs_enabled()

    # 1. Status & honest capability flags
    status = provider.status()
    _require(
        status["state"] == ProviderState.HEALTHY.value and status["connected"] is True,
        f"Expected healthy connected Kubernetes provider, got: {status.get('state')} ({status.get('error')})",
    )
    caps = set(provider.capabilities())
    _require(
        (ProviderCapability.METRICS.value in caps) == metrics_enabled,
        "metrics capability flag must match KUBERNETES_METRICS_ENABLED",
    )
    _require(
        (ProviderCapability.LOGS.value in caps) == logs_enabled,
        "logs capability flag must match KUBERNETES_LOGS_ENABLED",
    )
    _require(ProviderCapability.FOLLOWUP_EVIDENCE.value not in caps, "followup_evidence capability must not be claimed")
    cap_details = status.get("capability_details") or {}
    _require(
        cap_details.get("metrics") == ("available" if metrics_enabled else "unavailable"),
        "capability_details.metrics mismatch",
    )
    _require(
        cap_details.get("logs") == ("available" if logs_enabled else "unavailable"),
        "capability_details.logs mismatch",
    )

    # 2. Resource listing + stable identity (UID-based)
    resources = provider.list_resources({"namespace": namespace, "resource_types": ["pod"], "limit": 50})
    by_name = {item["name"]: item for item in resources}
    healthy_ref = f"{namespace}/{healthy_pod}"
    unhealthy_ref = f"{namespace}/{unhealthy_pod}"
    _require(healthy_ref in by_name, f"Healthy pod {healthy_ref} missing from list_resources")
    _require(unhealthy_ref in by_name, f"Unhealthy pod {unhealthy_ref} missing from list_resources")

    healthy_res = by_name[healthy_ref]
    unhealthy_res = by_name[unhealthy_ref]

    for label, res in (("healthy", healthy_res), ("unhealthy", unhealthy_res)):
        _require(bool(res.get("stable_key")), f"{label} pod missing stable_key")
        _require(res.get("identity_basis") == "label", f"{label} pod expected identity_basis='label', got {res.get('identity_basis')}")
        ident = res.get("resource_identity") or {}
        _require(ident.get("namespace") == namespace, f"{label} pod identity namespace mismatch")
        _require(ident.get("provider") == "kubernetes", f"{label} pod identity provider mismatch")
        _require(bool(res.get("metadata", {}).get("uid")), f"{label} pod missing live UID")
        _require(res.get("metadata", {}).get("uid_fallback") is False, f"{label} pod unexpectedly used UID fallback")

    _require(
        healthy_res["stable_key"] != unhealthy_res["stable_key"],
        "healthy and unhealthy pods must have distinct stable_key values",
    )

    healthy_detail = provider.get_resource(healthy_ref)
    unhealthy_detail = provider.get_resource(unhealthy_ref)
    _require(healthy_detail["stable_key"] == healthy_res["stable_key"], "healthy stable_key mismatch between list and get")
    _require(unhealthy_detail["stable_key"] == unhealthy_res["stable_key"], "unhealthy stable_key mismatch between list and get")

    # 3. Health / status mapping
    healthy_meta = healthy_detail["metadata"]
    unhealthy_meta = unhealthy_detail["metadata"]
    _require(healthy_detail["status"] == "running", f"healthy pod phase expected 'running', got {healthy_detail['status']}")
    _require(healthy_meta["health_status"] == "healthy", f"healthy pod health_status expected 'healthy', got {healthy_meta['health_status']}")
    _require(healthy_meta["ready_containers"] == 1 and healthy_meta["total_containers"] == 1, "healthy pod container readiness mismatch")
    _require(unhealthy_meta["health_status"] == "unhealthy", f"unhealthy pod health_status expected 'unhealthy', got {unhealthy_meta['health_status']}")
    healthy_diag = provider.collect_diagnostics(healthy_ref)
    unhealthy_diag = provider.collect_diagnostics(unhealthy_ref)
    waiting_reasons = [cs.get("reason") for cs in unhealthy_diag.get("container_statuses", []) if cs.get("reason")]
    _require(
        unhealthy_meta["restart_count"] >= 1 or bool(waiting_reasons),
        f"unhealthy pod expected restart_count>=1 or waiting reason, got restarts={unhealthy_meta['restart_count']} reasons={waiting_reasons}",
    )

    # 4. Metrics: live PodMetrics usage when enabled, otherwise honest spec/status only
    healthy_metrics = provider.get_metrics(healthy_ref)
    unhealthy_metrics = provider.get_metrics(unhealthy_ref)
    _require(healthy_metrics["resource_requests"]["cpu_millicores"] == 20, "healthy cpu request mismatch")
    _require(healthy_metrics["resource_limits"]["cpu_millicores"] == 100, "healthy cpu limit mismatch")
    _require(healthy_metrics["resource_requests"]["memory_bytes"] == 16 * 1024 ** 2, "healthy memory request mismatch")
    _require(healthy_metrics["memory_limit_bytes"] == 64 * 1024 ** 2, "healthy memory limit mismatch")

    if metrics_enabled:
        _require(
            healthy_metrics["metrics_server_available"] is True,
            f"Expected live PodMetrics for {healthy_ref}, got error={healthy_metrics.get('metrics_server_error')}",
        )
        _require(healthy_metrics["metrics_source"] == "kubernetes_metrics_server", "metrics_source mismatch")
        _require(healthy_metrics["cpu_nanocores"] is not None and healthy_metrics["cpu_nanocores"] >= 0, "cpu_nanocores missing")
        _require(healthy_metrics["memory_usage_bytes"] is not None and healthy_metrics["memory_usage_bytes"] > 0, "memory_usage_bytes must be > 0")
        _require(bool(healthy_metrics.get("metrics_timestamp")), "metrics_timestamp missing")
        _require(healthy_metrics["availability"] in {"collected", "stale"}, f"unexpected availability: {healthy_metrics['availability']}")
    else:
        _require(healthy_metrics["metrics_server_available"] is False, "metrics_server_available must be False when disabled")
        _require(healthy_metrics["cpu_percent"] is None, "cpu_percent must be None when disabled")
        _require(healthy_metrics["memory_usage_bytes"] is None, "memory_usage_bytes must be None when disabled")

    # 5. Bounded events from the live API
    events = provider.get_events(resource_id=unhealthy_ref, window={"limit": 20})
    _require(1 <= len(events) <= 20, f"Expected 1..20 bounded events for {unhealthy_ref}, got {len(events)}")
    for evt in events:
        _require(evt.get("provider") == "kubernetes", "event provider must be kubernetes")
        _require(len(str(evt.get("message", ""))) <= 500, "event message exceeded 500-char bound")
        _require(bool(evt.get("reason")), "event missing reason")
        _require(bool(evt.get("first_seen")) and bool(evt.get("last_seen")), "event missing first_seen/last_seen")
        _require(isinstance(evt.get("involved_object"), dict), "event missing involved_object")

    # 6. Logs: opt-in bounded + redacted tail
    healthy_logs = None
    logs_byte_truncated = None
    if logs_enabled:
        healthy_logs = provider.get_logs(healthy_ref, {"tail": 20, "max_bytes": 20_000})
        _require(healthy_logs["redacted"] is True, "logs.redacted must be True")
        _require(1 <= healthy_logs["line_count"] <= 20, f"Expected 1..20 log lines, got {healthy_logs['line_count']}")
        _require(healthy_logs["byte_count"] <= 20_000, "logs exceeded max_bytes cap")
        _require(log_sentinel not in healthy_logs["logs"], "Log secret sentinel was NOT redacted!")
        _require("[REDACTED]" in healthy_logs["logs"], "Expected [REDACTED] marker in pod logs")

        capped_logs = provider.get_logs(healthy_ref, {"tail": 20, "max_bytes": 120})
        _require(capped_logs["truncated"] is True, "Expected truncated=True under max_bytes=120")
        _require(capped_logs["byte_count"] <= 120, f"Capped logs exceeded 120 bytes: {capped_logs['byte_count']}")
        _require(log_sentinel not in capped_logs["logs"], "Log secret sentinel leaked under byte truncation!")
        logs_byte_truncated = True
    else:
        try:
            provider.get_logs(healthy_ref)
        except ProviderOperationError as exc:
            _require(exc.code == "unsupported_capability", f"Unexpected get_logs error code: {exc.code}")
        else:
            raise AssertionError("get_logs must raise unsupported_capability when KUBERNETES_LOGS_ENABLED=false")

    # 7. Evidence inventory + coverage + facts honesty
    healthy_inv = build_kubernetes_evidence_inventory(
        resource_id=healthy_ref,
        diagnostics=healthy_diag,
        metrics=healthy_metrics,
        logs=healthy_logs,
    )
    healthy_cov = build_evidence_coverage(
        healthy_inv,
        provider="kubernetes",
        provider_capabilities=provider.capabilities(),
    )
    hcov = {entry["source_type"]: entry["state"] for entry in healthy_cov["sources"]}
    _require(hcov.get("inspection") == "collected", f"healthy inspection coverage mismatch: {hcov}")
    _require(hcov.get("docker_event") == "not_applicable", f"docker_event coverage mismatch: {hcov}")
    if metrics_enabled:
        expected_metric_state = "stale" if healthy_metrics.get("metrics_stale") else "collected"
        _require(hcov.get("metric") == expected_metric_state, f"healthy metric coverage expected {expected_metric_state}, got {hcov}")
    else:
        _require(hcov.get("metric") == "not_supported", f"metric coverage mismatch: {hcov}")
    if logs_enabled:
        _require(hcov.get("log") in {"collected", "partial"}, f"log coverage mismatch: {hcov}")
    else:
        _require(hcov.get("log") == "not_supported", f"log coverage mismatch: {hcov}")

    unhealthy_inv = build_kubernetes_evidence_inventory(
        resource_id=unhealthy_ref,
        diagnostics=unhealthy_diag,
        events=events,
        metrics=unhealthy_metrics,
    )
    unhealthy_cov = build_evidence_coverage(
        unhealthy_inv,
        provider="kubernetes",
        provider_capabilities=provider.capabilities(),
    )
    ucov = {entry["source_type"]: entry["state"] for entry in unhealthy_cov["sources"]}
    _require(ucov.get("kubernetes_event") == "collected", f"kubernetes_event coverage mismatch: {ucov}")
    facts = build_evidence_facts(unhealthy_inv)
    _require(len(facts) >= 1, "Expected typed evidence facts from live Kubernetes inventory")

    # 8. Secret path allowlist + env/token exclusion checks
    try:
        provider._get_json(f"/api/v1/namespaces/{namespace}/secrets", operation="rbac_guard_check")
    except ProviderOperationError as exc:
        _require(exc.code == "forbidden_read_path" and exc.status_code == 403, f"Unexpected secret guard error: {exc.code}/{exc.status_code}")
    else:
        raise AssertionError("Secret read path must be blocked by provider allowlist")

    serialized = json.dumps([
        resources, healthy_detail, unhealthy_detail, healthy_diag, unhealthy_diag,
        healthy_metrics, unhealthy_metrics, events, healthy_logs, healthy_inv, unhealthy_inv,
    ])
    _require(env_sentinel not in serialized, "Container env sentinel leaked into provider output")
    _require(log_sentinel not in serialized, "Log secret sentinel leaked into provider output")

    token_file = os.getenv("KUBERNETES_BEARER_TOKEN_FILE", "")
    if token_file and Path(token_file).is_file():
        token_value = Path(token_file).read_text(encoding="utf-8").strip()
        if token_value:
            _require(token_value not in serialized, "Bearer token leaked into provider output")
            _require(token_value not in json.dumps(status), "Bearer token leaked into status output")

    return {
        "result": "PASS",
        "provider_state": status["state"],
        "server_message": status["message"],
        "cluster_id": healthy_res["resource_identity"]["cluster_id"],
        "namespace": namespace,
        "capabilities": list(provider.capabilities()),
        "capability_details": cap_details,
        "pods": {
            "healthy": {
                "name": healthy_ref,
                "stable_key": healthy_res["stable_key"],
                "identity_basis": healthy_res["identity_basis"],
                "uid_present": True,
                "uid_fallback": healthy_meta["uid_fallback"],
                "phase": healthy_meta["phase"],
                "health_status": healthy_meta["health_status"],
                "ready_containers": healthy_meta["ready_containers"],
                "total_containers": healthy_meta["total_containers"],
                "metrics_source": healthy_metrics["metrics_source"],
                "metrics_server_available": healthy_metrics["metrics_server_available"],
                "cpu_nanocores": healthy_metrics["cpu_nanocores"],
                "cpu_millicores": healthy_metrics["cpu_millicores"],
                "cpu_percent": healthy_metrics["cpu_percent"],
                "memory_usage_bytes": healthy_metrics["memory_usage_bytes"],
                "memory_percent": healthy_metrics["memory_percent"],
                "metrics_timestamp": healthy_metrics["metrics_timestamp"],
                "metrics_availability": healthy_metrics["availability"],
            },
            "unhealthy": {
                "name": unhealthy_ref,
                "stable_key": unhealthy_res["stable_key"],
                "identity_basis": unhealthy_res["identity_basis"],
                "uid_present": True,
                "uid_fallback": unhealthy_meta["uid_fallback"],
                "phase": unhealthy_meta["phase"],
                "health_status": unhealthy_meta["health_status"],
                "restart_count": unhealthy_meta["restart_count"],
                "waiting_reasons": waiting_reasons,
                "metrics_server_available": unhealthy_metrics["metrics_server_available"],
            },
        },
        "logs": {
            "enabled": logs_enabled,
            "line_count": healthy_logs["line_count"] if healthy_logs else None,
            "byte_count": healthy_logs["byte_count"] if healthy_logs else None,
            "redacted": healthy_logs["redacted"] if healthy_logs else None,
            "sentinel_absent": logs_enabled,
            "byte_cap_truncation_verified": logs_byte_truncated,
        },
        "events": {
            "count": len(events),
            "reasons": sorted({evt["reason"] for evt in events}),
        },
        "coverage": {
            "healthy": hcov,
            "unhealthy_kubernetes_event": ucov.get("kubernetes_event"),
        },
        "evidence_facts_count": len(facts),
        "secret_path_blocked": True,
        "env_sentinel_excluded": True,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Live read-only validation of KubernetesProvider.")
    parser.add_argument("--namespace", default=os.getenv("KUBERNETES_NAMESPACE", "monitor-val"))
    parser.add_argument("--healthy-pod", default="healthy-pod")
    parser.add_argument("--unhealthy-pod", default="unhealthy-pod")
    parser.add_argument("--env-sentinel", default="PHASE9C_NONSECRET_ENV_MARKER")
    parser.add_argument("--log-sentinel", default="phase9d-mock-log-marker")
    args = parser.parse_args()

    try:
        summary = run_validation(
            namespace=args.namespace,
            healthy_pod=args.healthy_pod,
            unhealthy_pod=args.unhealthy_pod,
            env_sentinel=args.env_sentinel,
            log_sentinel=args.log_sentinel,
        )
    except Exception as exc:
        msg = str(exc).replace("\n", " ")[:300]
        if os.getenv("GITHUB_ACTIONS") == "true":
            print(f"::error::validate_k8s_live failed ({type(exc).__name__}): {msg}")
        else:
            print(f"ERROR ({type(exc).__name__}): {msg}", file=sys.stderr)
        return 1
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
