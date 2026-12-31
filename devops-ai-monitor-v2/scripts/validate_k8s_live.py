"""Validate the read-only KubernetesProvider against a live local/CI cluster API.

Strictly read-only and emits sanitised summary output only (never prints bearer
tokens, CA certificates, kubeconfig contents, or container env values).

Expected environment variables:
  KUBERNETES_ENABLED=true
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
) -> dict:
    provider = KubernetesProvider()

    # 1. Status & honest capability flags
    status = provider.status()
    _require(
        status["state"] == ProviderState.HEALTHY.value and status["connected"] is True,
        f"Expected healthy connected Kubernetes provider, got: {status.get('state')} ({status.get('error')})",
    )
    caps = set(provider.capabilities())
    _require(ProviderCapability.METRICS.value not in caps, "metrics capability must not be claimed without metrics-server")
    _require(ProviderCapability.LOGS.value not in caps, "logs capability must not be claimed in Phase 9B")
    _require(ProviderCapability.FOLLOWUP_EVIDENCE.value not in caps, "followup_evidence capability must not be claimed in Phase 9B")
    cap_details = status.get("capability_details") or {}
    _require(cap_details.get("metrics") == "unavailable", "capability_details.metrics must be 'unavailable'")
    _require(cap_details.get("logs") == "unavailable", "capability_details.logs must be 'unavailable'")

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

    # Confirm get_resource matches list_resources identity identically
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
    unhealthy_diag = provider.collect_diagnostics(unhealthy_ref)
    waiting_reasons = [cs.get("reason") for cs in unhealthy_diag.get("container_statuses", []) if cs.get("reason")]
    _require(
        unhealthy_meta["restart_count"] >= 1 or bool(waiting_reasons),
        f"unhealthy pod expected restart_count>=1 or waiting reason, got restarts={unhealthy_meta['restart_count']} reasons={waiting_reasons}",
    )

    # 4. Diagnostics + honest partial metrics (no fabricated usage)
    healthy_diag = provider.collect_diagnostics(healthy_ref)
    healthy_metrics = provider.get_metrics(healthy_ref)
    unhealthy_metrics = provider.get_metrics(unhealthy_ref)
    for label, metrics in (("healthy", healthy_metrics), ("unhealthy", unhealthy_metrics)):
        _require(metrics["metrics_server_available"] is False, f"{label} metrics_server_available must be False")
        _require(metrics["availability"] == "partial", f"{label} metrics availability must be 'partial'")
        _require(metrics["cpu_percent"] is None, f"{label} cpu_percent must be None")
        _require(metrics["memory_usage_bytes"] is None, f"{label} memory_usage_bytes must be None")
        _require(metrics["memory_percent"] is None, f"{label} memory_percent must be None")
        _require(metrics["resource_requests"]["cpu_millicores"] == 20, f"{label} cpu request mismatch: {metrics['resource_requests']}")
        _require(metrics["resource_limits"]["cpu_millicores"] == 100, f"{label} cpu limit mismatch: {metrics['resource_limits']}")
        _require(metrics["resource_requests"]["memory_bytes"] == 16 * 1024 ** 2, f"{label} memory request mismatch")
        _require(metrics["memory_limit_bytes"] == 64 * 1024 ** 2, f"{label} memory limit mismatch")

    # 5. Bounded events from the live API
    events = provider.get_events(resource_id=unhealthy_ref, window={"limit": 20})
    _require(1 <= len(events) <= 20, f"Expected 1..20 bounded events for {unhealthy_ref}, got {len(events)}")
    for evt in events:
        _require(evt.get("provider") == "kubernetes", "event provider must be kubernetes")
        _require(len(str(evt.get("message", ""))) <= 500, "event message exceeded 500-char bound")
        _require(bool(evt.get("reason")), "event missing reason")
        _require(bool(evt.get("first_seen")) and bool(evt.get("last_seen")), "event missing first_seen/last_seen")
        _require(isinstance(evt.get("involved_object"), dict), "event missing involved_object")

    # 6. Evidence inventory + coverage + facts honesty
    inventory = build_kubernetes_evidence_inventory(
        resource_id=unhealthy_ref,
        diagnostics=unhealthy_diag,
        events=events,
        metrics=unhealthy_metrics,
    )
    coverage = build_evidence_coverage(
        inventory,
        provider="kubernetes",
        provider_capabilities=provider.capabilities(),
    )
    cov_by_source = {entry["source_type"]: entry["state"] for entry in coverage["sources"]}
    _require(cov_by_source.get("inspection") == "collected", f"inspection coverage mismatch: {cov_by_source}")
    _require(cov_by_source.get("kubernetes_event") == "collected", f"kubernetes_event coverage mismatch: {cov_by_source}")
    _require(cov_by_source.get("docker_event") == "not_applicable", f"docker_event coverage mismatch: {cov_by_source}")
    _require(cov_by_source.get("metric") == "not_supported", f"metric coverage mismatch: {cov_by_source}")
    _require(cov_by_source.get("log") == "not_supported", f"log coverage mismatch: {cov_by_source}")
    facts = build_evidence_facts(inventory)
    _require(len(facts) >= 1, "Expected typed evidence facts from live Kubernetes inventory")

    # 7. Read-only contract & secret/env exclusion checks
    try:
        provider.get_logs(healthy_ref)
    except ProviderOperationError as exc:
        _require(exc.code == "unsupported_capability", f"Unexpected get_logs error code: {exc.code}")
    else:
        raise AssertionError("get_logs must raise unsupported_capability in Phase 9B")

    try:
        provider._get_json(f"/api/v1/namespaces/{namespace}/secrets", operation="rbac_guard_check")
    except ProviderOperationError as exc:
        _require(exc.code == "forbidden_read_path" and exc.status_code == 403, f"Unexpected secret guard error: {exc.code}/{exc.status_code}")
    else:
        raise AssertionError("Secret read path must be blocked by provider allowlist")

    serialized = json.dumps([resources, healthy_detail, unhealthy_detail, healthy_diag, unhealthy_diag, healthy_metrics, unhealthy_metrics, events, inventory])
    _require(env_sentinel not in serialized, "Container env sentinel leaked into provider output")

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
                "restart_count": healthy_meta["restart_count"],
                "requests_cpu_m": healthy_metrics["resource_requests"]["cpu_millicores"],
                "limits_cpu_m": healthy_metrics["resource_limits"]["cpu_millicores"],
                "metrics_server_available": healthy_metrics["metrics_server_available"],
            },
            "unhealthy": {
                "name": unhealthy_ref,
                "stable_key": unhealthy_res["stable_key"],
                "identity_basis": unhealthy_res["identity_basis"],
                "uid_present": True,
                "uid_fallback": unhealthy_meta["uid_fallback"],
                "phase": unhealthy_meta["phase"],
                "health_status": unhealthy_meta["health_status"],
                "ready_containers": unhealthy_meta["ready_containers"],
                "total_containers": unhealthy_meta["total_containers"],
                "restart_count": unhealthy_meta["restart_count"],
                "waiting_reasons": waiting_reasons,
                "metrics_server_available": unhealthy_metrics["metrics_server_available"],
            },
        },
        "events": {
            "count": len(events),
            "reasons": sorted({evt["reason"] for evt in events}),
        },
        "coverage": cov_by_source,
        "evidence_facts_count": len(facts),
        "secret_path_blocked": True,
        "env_sentinel_excluded": True,
        "logs_unsupported": True,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Live read-only validation of KubernetesProvider.")
    parser.add_argument("--namespace", default=os.getenv("KUBERNETES_NAMESPACE", "monitor-val"))
    parser.add_argument("--healthy-pod", default="healthy-pod")
    parser.add_argument("--unhealthy-pod", default="unhealthy-pod")
    parser.add_argument("--env-sentinel", default="PHASE9C_NONSECRET_ENV_MARKER")
    args = parser.parse_args()

    summary = run_validation(
        namespace=args.namespace,
        healthy_pod=args.healthy_pod,
        unhealthy_pod=args.unhealthy_pod,
        env_sentinel=args.env_sentinel,
    )
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
