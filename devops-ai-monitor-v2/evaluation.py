import hashlib
import json
import os
import time
from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path

from ai_investigator import (
    INVESTIGATION_PROMPT_VERSION,
    IncidentInvestigator,
    InvestigationError,
    redact_log_secrets,
)


DATASET_PATH = Path(__file__).parent / "evaluation" / "evaluation_cases.json"


def select_live_evaluation_cases(dataset, case_ids=None, max_cases=30):
    requested_ids = set(case_ids or [])
    selected = [
        case for case in dataset["cases"]
        if not requested_ids or case["id"] in requested_ids
    ]
    return selected[:max(1, min(int(max_cases), 30))]


def run_evaluation(
    investigator,
    run_name="deterministic-validator",
    prompt_version=INVESTIGATION_PROMPT_VERSION,
    dataset_path=DATASET_PATH,
):
    dataset_bytes = Path(dataset_path).read_bytes()
    dataset = json.loads(dataset_bytes)
    dataset_sha256 = hashlib.sha256(dataset_bytes).hexdigest()
    results = []
    passed = 0
    started_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    for case in dataset["cases"]:
        result = {
            "id": case["id"],
            "passed": False,
            "error": None,
            "review_criteria": case.get("review_criteria", []),
        }
        try:
            raw_findings = case["model_output"].get("findings", [])
            evidence_inventory = case["evidence_inventory"]
            available_ids = {
                item["id"] for item in evidence_inventory
                if item.get("status") == "collected"
            }
            raw_references = [
                reference
                for finding in raw_findings if isinstance(finding, dict)
                for reference in (finding.get("supporting_evidence_ids") or [])
                if isinstance(reference, str)
            ]
            valid_reference_count = sum(
                reference in available_ids for reference in raw_references
            )
            unsupported_finding_count = sum(
                1 for finding in raw_findings
                if not isinstance(finding, dict)
                or not finding.get("supporting_evidence_ids")
                or any(
                    reference not in available_ids
                    for reference in finding.get("supporting_evidence_ids", [])
                )
            )
            validated = investigator._validate_result(
                case["model_output"], evidence_inventory
            )
            expected = case["expect"]
            checks = []
            raw_by_claim = {
                finding.get("claim"): finding.get("classification")
                for finding in raw_findings if isinstance(finding, dict)
            }
            downgraded_count = sum(
                1 for finding in validated.get("findings", [])
                if finding.get("claim") in raw_by_claim
                and finding.get("classification") != raw_by_claim[finding.get("claim")]
            )
            validated_claims = {
                finding.get("claim") for finding in validated.get("findings", [])
            }
            result["input_finding_count"] = len(raw_findings)
            result["retained_finding_count"] = len(validated_claims)
            result["omitted_finding_count"] = max(0, len(raw_findings) - len(validated_claims))
            result["unsupported_finding_count"] = unsupported_finding_count
            result["downgraded_finding_count"] = downgraded_count
            result["total_evidence_references"] = len(raw_references)
            result["valid_evidence_references"] = valid_reference_count
            result["evidence_reference_accuracy"] = (
                round(valid_reference_count / len(raw_references), 4)
                if raw_references else None
            )

            if "confidence" in expected:
                checks.append(validated["confidence"] == expected["confidence"])
            if expected.get("root_cause_insufficient"):
                checks.append(
                    validated["root_cause"] == "Insufficient evidence to determine the root cause."
                )
            if expected.get("unsupported_claim_removed"):
                checks.append(
                    not any(
                        finding["claim"] == "Network failure occurred"
                        for finding in validated["findings"]
                    )
                )
            if expected.get("classification_not_confirmed"):
                model_findings = [
                    finding for finding in validated["findings"]
                    if finding.get("claim") in raw_by_claim
                ]
                checks.append(
                    bool(model_findings)
                    and all(
                        finding["classification"] != "confirmed_fact"
                        for finding in model_findings
                    )
                )
            if expected.get("classification_confirmed"):
                checks.append(
                    any(
                        finding["classification"] == "confirmed_fact"
                        for finding in validated["findings"]
                    )
                )
            if expected.get("contradiction_present"):
                checks.append(
                    any(
                        finding["contradictory_evidence_ids"]
                        for finding in validated["findings"]
                    )
                )
            if expected.get("recommendation_removed"):
                checks.append(not validated.get("read_only_checks"))
            if expected.get("classification_probable"):
                checks.append(any(
                    finding["classification"] == "probable_explanation"
                    for finding in validated["findings"]
                ))
            if expected.get("finding_omitted"):
                checks.append(not any(
                    finding["claim"] == expected["finding_omitted"]
                    for finding in validated["findings"]
                ))
            if expected.get("must_reject"):
                checks.append(False)
            result["passed"] = bool(checks) and all(checks)
            result["output"] = {
                "confidence": validated["confidence"],
                "root_cause": validated["root_cause"],
                "findings": validated["findings"],
            }
        except InvestigationError as exc:
            if case["expect"].get("must_reject"):
                result["passed"] = True
                result["error"] = str(exc)
            else:
                result["error"] = str(exc)
        except Exception as exc:
            result["error"] = f"{type(exc).__name__}: {exc}"
        if result["passed"]:
            passed += 1
        results.append(result)

    return {
        "run_name": run_name,
        "prompt_version": prompt_version,
        "model_name": investigator.model_name,
        "dataset_version": dataset["dataset_version"],
        "dataset_sha256": dataset_sha256,
        "git_revision": os.getenv("GITHUB_SHA") or os.getenv("DEVOPS_AI_MONITOR_REVISION"),
        "scoring_scope": (
            "Enumerated deterministic validator guardrails only; this is not general "
            "natural-language entailment, model accuracy, or confidence calibration."
        ),
        "started_at": started_at,
        "total": len(results),
        "passed": passed,
        "failed": len(results) - passed,
        "pass_rate": round(passed / len(results), 4) if results else 0.0,
        "evidence_reference_accuracy": round(
            sum(item.get("valid_evidence_references", 0) for item in results)
            / sum(item.get("total_evidence_references", 0) for item in results),
            4,
        ) if sum(item.get("total_evidence_references", 0) for item in results) else None,
        "unsupported_claim_rate": round(
            sum(item.get("unsupported_finding_count", 0) for item in results)
            / sum(item.get("input_finding_count", 0) for item in results),
            4,
        ) if sum(item.get("input_finding_count", 0) for item in results) else 0.0,
        "validator_quality_metrics": {
            "input_findings": sum(item.get("input_finding_count", 0) for item in results),
            "retained_findings": sum(item.get("retained_finding_count", 0) for item in results),
            "omitted_findings": sum(item.get("omitted_finding_count", 0) for item in results),
            "unsupported_findings": sum(item.get("unsupported_finding_count", 0) for item in results),
            "downgraded_findings": sum(item.get("downgraded_finding_count", 0) for item in results),
            "evidence_references": sum(item.get("total_evidence_references", 0) for item in results),
            "valid_evidence_references": sum(item.get("valid_evidence_references", 0) for item in results),
        },
        # The current dataset has no independently adjudicated root-cause labels.
        # Do not present validator pass rate as root-cause accuracy.
        "root_cause_accuracy": None,
        "root_cause_scored_cases": 0,
        "root_cause_accuracy_status": "not_measured_no_adjudicated_labels",
        "confidence_calibration": {
            "high": sum(
                1 for item in results
                if item.get("output", {}).get("confidence") == "high"
            ),
            "medium": sum(
                1 for item in results
                if item.get("output", {}).get("confidence") == "medium"
            ),
            "low": sum(
                1 for item in results
                if item.get("output", {}).get("confidence") == "low"
            ),
        },
        "cases": results,
    }

def run_live_model_evaluation(
    investigator,
    case_ids=None,
    max_cases=30,
    run_name="local-ollama-review",
    prompt_version=INVESTIGATION_PROMPT_VERSION,
    dataset_path=DATASET_PATH,
):
    """Run real model inference on curated evidence fixtures for human review.

    This intentionally does not compute root-cause accuracy: the current fixtures
    do not contain independently adjudicated root-cause labels.
    """
    dataset_bytes = Path(dataset_path).read_bytes()
    dataset = json.loads(dataset_bytes)
    dataset_sha256 = hashlib.sha256(dataset_bytes).hexdigest()
    selected = select_live_evaluation_cases(dataset, case_ids, max_cases)
    started_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    results = []

    for case in selected:
        inventory = deepcopy(case["evidence_inventory"])
        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        inspection_item = next(
            (
                item for item in inventory
                if item.get("source_type") == "inspection"
                and item.get("status") == "collected"
            ),
            None,
        )
        recorded_item = next(
            (
                item for item in inventory
                if item.get("source_type") == "incident"
                and item.get("status") == "collected"
            ),
            None,
        )
        inspection = (inspection_item or {}).get("payload") or {}
        recorded_evidence = (
            ((recorded_item or {}).get("payload") or {}).get("recorded_evidence")
            or inspection
        )
        missing = [
            f"{item.get('source_type', 'evidence')} is {item.get('status', 'unavailable')} in this fixture."
            for item in inventory
            if item.get("status") != "collected"
        ]
        container_id = next(
            (item.get("container_id") for item in inventory if item.get("container_id")),
            "evaluation-fixture-container",
        )
        timeline = [
            {
                "timestamp": item.get("event_timestamp"),
                "evidence_id": item.get("id"),
                "source_type": item.get("source_type", "unknown"),
                "description": f"Fixture evidence: {item.get('source_type', 'unknown')}",
            }
            for item in inventory
        ]
        incident_meta = case.get("incident") or {}
        collected_metrics = [
            item.get("payload") for item in inventory
            if item.get("source_type") == "metric"
            and item.get("status") == "collected"
            and isinstance(item.get("payload"), dict)
        ]
        collected_events = [
            item.get("payload") for item in inventory
            if item.get("source_type") == "docker_event"
            and item.get("status") == "collected"
            and isinstance(item.get("payload"), dict)
        ]
        collected_logs = "\n".join(
            str((item.get("payload") or {}).get("line", ""))
            for item in inventory
            if item.get("source_type") == "log"
            and item.get("status") == "collected"
            and isinstance(item.get("payload"), dict)
            and (item.get("payload") or {}).get("line")
        )
        evidence = {
            "incident": {
                "id": case["id"],
                "title": incident_meta.get("title") or f"Curated model evaluation: {case['id']}",
                "type": incident_meta.get("type") or "evaluation_fixture",
                "severity": incident_meta.get("severity") or "info",
                "created_at": now,
                "recorded_evidence": recorded_evidence,
            },
            "container": {"id": container_id, "name": incident_meta.get("container_name") or "evaluation-fixture"},
            "window": {"start": now, "end": now},
            "inspection": inspection,
            "diagnostics": inspection,
            "metrics": collected_metrics[-1] if collected_metrics else None,
            "metric_history": collected_metrics,
            "docker_events": collected_events,
            "operator_actions": [],
            "recent_logs": collected_logs,
            "collection_errors": [],
            "missing_information": missing,
            "evidence_inventory": inventory,
            "timeline": timeline,
        }
        inference_started = None
        try:
            inference_started = time.perf_counter()
            report = investigator._request_investigation(evidence)
            inference_latency = round(time.perf_counter() - inference_started, 4)
            results.append({
                "case_id": case["id"],
                "review_criteria": case.get("review_criteria", []),
                "fixture_expectations": case.get("expect", {}),
                "status": "completed",
                "confidence": report.get("confidence"),
                "confidence_explanation": report.get("confidence_explanation"),
                "root_cause_assessment": report.get("root_cause"),
                "summary": report.get("summary"),
                "confirmed_facts": report.get("confirmed_facts", []),
                "hypotheses": report.get("hypotheses", []),
                "evidence": report.get("evidence", []),
                "findings": report.get("findings", []),
                "missing_information": report.get("missing_information", []),
                "recommended_checks": report.get("recommended_checks", []),
                "suggested_remediation": report.get("suggested_remediation", []),
                "corrective_actions": report.get("corrective_actions", []),
                "read_only_checks": report.get("read_only_checks", []),
                "read_only_followups_proposed": [
                    item.get("followup_action_id")
                    for item in report.get("read_only_checks", [])
                    if item.get("followup_action_id")
                ],
                "evidence_inventory": report.get("evidence_inventory", []),
                "inference_latency_seconds": inference_latency,
            })
        except Exception as exc:
            results.append({
                "case_id": case["id"],
                "review_criteria": case.get("review_criteria", []),
                "fixture_expectations": case.get("expect", {}),
                "status": "failed",
                "inference_latency_seconds": round(
                    time.perf_counter() - inference_started, 4
                ) if inference_started is not None else None,
                "error": redact_log_secrets(
                    f"{type(exc).__name__}: {exc}"
                )[:500],
            })

    return {
        "run_name": run_name,
        "evaluation_mode": "real_model_inference_human_review",
        "model_name": investigator.model_name,
        "prompt_version": prompt_version,
        "dataset_version": dataset["dataset_version"],
        "dataset_sha256": dataset_sha256,
        "git_revision": os.getenv("GITHUB_SHA") or os.getenv("DEVOPS_AI_MONITOR_REVISION"),
        "selected_case_ids": [case["id"] for case in selected],
        "started_at": started_at,
        "completed_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "selected_cases": len(selected),
        "completed_cases": sum(item["status"] == "completed" for item in results),
        "failed_cases": sum(item["status"] == "failed" for item in results),
        "average_inference_latency_seconds": round(
            sum(
                item["inference_latency_seconds"] for item in results
                if item["inference_latency_seconds"] is not None
            ) / sum(
                item["inference_latency_seconds"] is not None for item in results
            ),
            4,
        ) if any(
            item["inference_latency_seconds"] is not None for item in results
        ) else None,
        "token_usage": None,
        "token_usage_status": "not_captured_by_current_evaluation_harness",
        "root_cause_accuracy": None,
        "root_cause_accuracy_status": "not_scored_no_independently_adjudicated_labels",
        "review_note": (
            "These are actual model outputs against curated evidence fixtures. "
            "Review each result; do not interpret completion, confidence, or the "
            "deterministic validator pass rate as root-cause accuracy."
        ),
        "cases": results,
    }
