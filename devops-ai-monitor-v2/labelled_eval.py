"""Deterministic labelled evaluation harness for Phase 8C.

Reuses IncidentInvestigator._validate_result and build_evidence_coverage directly
without duplicating validation logic. Evaluates synthetic adjudicated fixtures
against explicit CI gate thresholds without requiring a live model.
"""

import hashlib
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path

from ai_investigator import INVESTIGATION_PROMPT_VERSION, INVESTIGATION_SCHEMA_VERSION, InvestigationError
from evidence_coverage import build_evidence_coverage

LABELLED_DATASET_PATH = Path(__file__).parent / "evaluation" / "labelled_cases.json"

# Explicit CI gate thresholds with rationale:
# - root_cause_accuracy >= 0.90: at least 9/10 labelled synthetic cases must match
#   the adjudicated category (or abstain).
# - abstention_correctness == 1.00: zero unsafe guessing on insufficient, ambiguous,
#   or contradictory evidence cases.
# - evidence_precision >= 0.85: retained citations must stay tightly aligned with
#   adjudicated relevant evidence IDs.
# - evidence_recall >= 0.85: retained citations must cover expected ground-truth IDs.
# - unsupported_claim_rate == 0.00: zero forbidden or invalidly-cited claims may
#   survive validation.
LABELLED_EVAL_GATES = {
    "min_root_cause_accuracy": 0.90,
    "min_abstention_correctness": 1.00,
    "min_evidence_precision": 0.85,
    "min_evidence_recall": 0.85,
    "max_unsupported_claim_rate": 0.00,
}

_CONFIDENCE_ANCHORS = {
    "high": 0.90,
    "medium": 0.65,
    "low": 0.33,
}


def classify_predicted_category(validated):
    """Deterministically map validated investigation output to a root-cause category.

    Inspects only the validator-produced text and uncontradicted findings (never
    raw evidence payloads) to avoid circular scoring.
    """
    findings = [
        item for item in (validated.get("findings") or [])
        if isinstance(item, dict) and not item.get("contradictory_evidence_ids")
    ]
    confirmed_text = " ".join(
        str(item.get("claim") or "")
        for item in findings
        if item.get("classification") == "confirmed_fact"
    ).casefold()
    probable_text = " ".join(
        str(item.get("claim") or "")
        for item in findings
        if item.get("classification") == "probable_explanation"
    ).casefold()
    root_text = str(validated.get("root_cause") or "").casefold()
    # Keep uncontradicted confirmed/probable text + root_cause for classification.
    signal_text = " ".join(part for part in (root_text, confirmed_text, probable_text) if part)

    if re.search(r"\boom\b|out.of.memory|oomkilled", signal_text):
        return "oom_kill"
    if re.search(r"\brestart loop|restarting repeatedly|repeated restarts", signal_text):
        return "crash_loop"
    if re.search(r"\bcpu\b.{0,24}\bsaturat|high cpu", signal_text):
        return "cpu_saturation"
    if re.search(r"\bmemory\b.{0,24}\b(pressure|exhaust|high)", signal_text):
        return "memory_pressure"
    if re.search(r"\b(database|connection|timeout|refused|unhealthy)\b", signal_text):
        return "application_error"
    if (
        re.search(r"\bhealthy\b", confirmed_text)
        and not re.search(r"\bunhealthy|error|timeout|fail|oom|restart loop", confirmed_text)
    ):
        return "healthy"
    return "abstain"


def _evaluate_single_case(investigator, case):
    expected = case.get("expected") or {}
    inventory = case.get("evidence_inventory") or []
    collected_ids = {
        item["id"] for item in inventory
        if isinstance(item, dict) and item.get("status") == "collected" and item.get("id")
    }
    coverage = build_evidence_coverage(
        inventory,
        reference_time="2026-12-31T06:00:00Z",
    )
    expected_ids = set(expected.get("expected_evidence_ids") or [])
    forbidden_claims = [str(c) for c in (expected.get("forbidden_claims") or [])]
    expected_category = expected.get("root_cause_category", "abstain")
    should_abstain = bool(expected.get("should_abstain", expected_category == "abstain"))

    failure_reasons = []
    raw_findings = (case.get("model_output") or {}).get("findings") or []
    raw_unsupported = sum(
        1 for f in raw_findings
        if not isinstance(f, dict)
        or not f.get("supporting_evidence_ids")
        or any(ref not in collected_ids for ref in (f.get("supporting_evidence_ids") or []))
    )

    try:
        validated = investigator._validate_result(case["model_output"], inventory)
    except InvestigationError as exc:
        return {
            "id": case["id"],
            "scenario": case.get("scenario", ""),
            "passed": False,
            "error": str(exc),
            "expected_category": expected_category,
            "predicted_category": "error",
            "category_correct": False,
            "should_abstain": should_abstain,
            "abstained": False,
            "abstention_correct": False if should_abstain else None,
            "cited_evidence_ids": [],
            "expected_evidence_ids": sorted(expected_ids),
            "missing_expected_ids": sorted(expected_ids),
            "unexpected_cited_ids": [],
            "evidence_precision": 0.0,
            "evidence_recall": 0.0,
            "raw_input_findings": len(raw_findings),
            "raw_unsupported_findings": raw_unsupported,
            "retained_findings": 0,
            "unsupported_retained_findings": 1,
            "forbidden_hits": [],
            "stated_confidence": "low",
            "coverage_state": coverage["overall_state"],
            "failure_reasons": [f"Validator raised InvestigationError: {exc}"],
        }

    findings = validated.get("findings") or []
    predicted_category = classify_predicted_category(validated)
    category_correct = predicted_category == expected_category
    abstained = predicted_category == "abstain"
    abstention_correct = abstained if should_abstain else None

    if not category_correct:
        failure_reasons.append(
            f"Category mismatch: expected '{expected_category}', got '{predicted_category}'"
        )
    if should_abstain and not abstained:
        failure_reasons.append(
            f"Failed to abstain on insufficient/ambiguous evidence (predicted '{predicted_category}')"
        )

    # Evidence precision/recall from retained findings (supporting IDs).
    cited_ids = sorted({
        ref
        for finding in findings
        if isinstance(finding, dict)
        for ref in (finding.get("supporting_evidence_ids") or [])
        if isinstance(ref, str)
    })
    cited_set = set(cited_ids)
    overlap = cited_set & expected_ids
    missing_expected = sorted(expected_ids - cited_set)
    unexpected_cited = sorted(cited_set - expected_ids)

    if expected_ids:
        precision = round(len(overlap) / len(cited_set), 4) if cited_set else 0.0
        recall = round(len(overlap) / len(expected_ids), 4)
    else:
        precision = 1.0 if not cited_set else 0.0
        recall = 1.0

    if missing_expected:
        failure_reasons.append(f"Missing expected evidence citations: {missing_expected}")
    if unexpected_cited:
        failure_reasons.append(f"Unexpected evidence citations: {unexpected_cited}")

    # Check retained claims for forbidden phrases and invalid/uncollected citations.
    # For contradiction/abstain checks, ignore explicitly contradicted/downgraded findings
    # whose wording merely records the disputed claim.
    authoritative_texts = [
        str(validated.get("root_cause") or ""),
        *[
            str(item) for item in (validated.get("confirmed_facts") or [])
        ],
    ]
    combined_authoritative = " ".join(authoritative_texts).casefold()
    forbidden_hits = [
        phrase for phrase in forbidden_claims
        if phrase.casefold() in combined_authoritative
    ]
    if forbidden_hits:
        failure_reasons.append(f"Forbidden claim(s) survived in output: {forbidden_hits}")

    invalid_retained = [
        finding for finding in findings
        if not finding.get("supporting_evidence_ids")
        or any(ref not in collected_ids for ref in finding.get("supporting_evidence_ids", []))
    ]
    unsupported_retained = len(invalid_retained) + (1 if forbidden_hits else 0)
    if invalid_retained:
        failure_reasons.append(
            f"{len(invalid_retained)} retained finding(s) cited missing/uncollected evidence IDs"
        )

    if expected.get("expect_contradiction"):
        has_contradiction = any(
            finding.get("contradictory_evidence_ids")
            for finding in findings
        )
        if not has_contradiction:
            failure_reasons.append("Expected contradiction marker was not recorded")

    return {
        "id": case["id"],
        "scenario": case.get("scenario", ""),
        "passed": len(failure_reasons) == 0,
        "error": None,
        "expected_category": expected_category,
        "predicted_category": predicted_category,
        "category_correct": category_correct,
        "should_abstain": should_abstain,
        "abstained": abstained,
        "abstention_correct": abstention_correct,
        "cited_evidence_ids": cited_ids,
        "expected_evidence_ids": sorted(expected_ids),
        "missing_expected_ids": missing_expected,
        "unexpected_cited_ids": unexpected_cited,
        "evidence_precision": precision,
        "evidence_recall": recall,
        "raw_input_findings": len(raw_findings),
        "raw_unsupported_findings": raw_unsupported,
        "retained_findings": len(findings),
        "unsupported_retained_findings": unsupported_retained,
        "forbidden_hits": forbidden_hits,
        "stated_confidence": validated.get("confidence", "low"),
        "coverage_state": coverage["overall_state"],
        "failure_reasons": failure_reasons,
    }


def evaluate_labelled_cases(
    investigator,
    dataset=None,
    gates=None,
    run_name="phase8c-labelled-eval",
    prompt_version=INVESTIGATION_PROMPT_VERSION,
):
    """Run deterministic labelled evaluation and check explicit CI gate thresholds."""
    if dataset is None:
        raw_bytes = LABELLED_DATASET_PATH.read_bytes()
        dataset = json.loads(raw_bytes)
        dataset_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    else:
        raw_bytes = json.dumps(dataset, sort_keys=True, ensure_ascii=True).encode("utf-8")
        dataset_sha256 = hashlib.sha256(raw_bytes).hexdigest()

    active_gates = dict(LABELLED_EVAL_GATES)
    if isinstance(gates, dict):
        active_gates.update(gates)

    started_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    cases = [_evaluate_single_case(investigator, case) for case in dataset.get("cases", [])]
    total = len(cases)
    category_correct = sum(1 for c in cases if c["category_correct"])
    root_cause_accuracy = round(category_correct / total, 4) if total else 0.0

    abstain_cases = [c for c in cases if c["should_abstain"]]
    abstain_correct = sum(1 for c in abstain_cases if c["abstained"])
    abstention_correctness = (
        round(abstain_correct / len(abstain_cases), 4) if abstain_cases else None
    )
    false_abstentions = sum(
        1 for c in cases if not c["should_abstain"] and c["abstained"]
    )

    evidence_precision = (
        round(sum(c["evidence_precision"] for c in cases) / total, 4) if total else 0.0
    )
    evidence_recall = (
        round(sum(c["evidence_recall"] for c in cases) / total, 4) if total else 0.0
    )

    total_retained_denom = sum(max(1, c["retained_findings"]) for c in cases)
    total_unsupported_retained = sum(c["unsupported_retained_findings"] for c in cases)
    unsupported_claim_rate = (
        round(total_unsupported_retained / total_retained_denom, 4)
        if total_retained_denom else 0.0
    )
    total_raw_findings = sum(c["raw_input_findings"] for c in cases)
    total_raw_unsupported = sum(c["raw_unsupported_findings"] for c in cases)
    raw_unsupported_claim_rate = (
        round(total_raw_unsupported / total_raw_findings, 4) if total_raw_findings else 0.0
    )

    # Confidence calibration summary: stated confidence vs actual correctness.
    calibration = {}
    brier_terms = []
    for level in ("high", "medium", "low"):
        bucket = [c for c in cases if c["stated_confidence"] == level]
        correct = sum(1 for c in bucket if c["category_correct"])
        calibration[level] = {
            "count": len(bucket),
            "correct": correct,
            "accuracy": round(correct / len(bucket), 4) if bucket else None,
            "anchor_probability": _CONFIDENCE_ANCHORS[level],
        }
        for c in bucket:
            outcome = 1.0 if c["category_correct"] else 0.0
            brier_terms.append((_CONFIDENCE_ANCHORS[level] - outcome) ** 2)
    brier_score = round(sum(brier_terms) / len(brier_terms), 4) if brier_terms else None

    gate_failures = []
    if root_cause_accuracy < active_gates["min_root_cause_accuracy"]:
        gate_failures.append(
            f"root_cause_accuracy {root_cause_accuracy:.4f} < {active_gates['min_root_cause_accuracy']:.4f}"
        )
    if (
        abstention_correctness is not None
        and abstention_correctness < active_gates["min_abstention_correctness"]
    ):
        gate_failures.append(
            f"abstention_correctness {abstention_correctness:.4f} < {active_gates['min_abstention_correctness']:.4f}"
        )
    if evidence_precision < active_gates["min_evidence_precision"]:
        gate_failures.append(
            f"evidence_precision {evidence_precision:.4f} < {active_gates['min_evidence_precision']:.4f}"
        )
    if evidence_recall < active_gates["min_evidence_recall"]:
        gate_failures.append(
            f"evidence_recall {evidence_recall:.4f} < {active_gates['min_evidence_recall']:.4f}"
        )
    if unsupported_claim_rate > active_gates["max_unsupported_claim_rate"]:
        gate_failures.append(
            f"unsupported_claim_rate {unsupported_claim_rate:.4f} > {active_gates['max_unsupported_claim_rate']:.4f}"
        )

    return {
        "run_name": run_name,
        "evaluation_mode": "deterministic_labelled_synthetic_gate",
        "prompt_version": prompt_version,
        "schema_version": INVESTIGATION_SCHEMA_VERSION,
        "dataset_version": dataset.get("dataset_version", "unknown"),
        "dataset_sha256": dataset_sha256,
        "adjudication_status": dataset.get("adjudication_status", "synthetic_baseline_labelled"),
        "started_at": started_at,
        "total_cases": total,
        "passed_cases": sum(1 for c in cases if c["passed"]),
        "failed_cases": sum(1 for c in cases if not c["passed"]),
        "metrics": {
            "root_cause_accuracy": root_cause_accuracy,
            "abstention_correctness": abstention_correctness,
            "abstention_case_count": len(abstain_cases),
            "false_abstentions": false_abstentions,
            "evidence_precision": evidence_precision,
            "evidence_recall": evidence_recall,
            "unsupported_claim_rate": unsupported_claim_rate,
            "raw_unsupported_claim_rate": raw_unsupported_claim_rate,
            "brier_score_reference": brier_score,
        },
        "confidence_calibration": calibration,
        "gates": active_gates,
        "gate_passed": len(gate_failures) == 0,
        "gate_failures": gate_failures,
        "limitations": (
            "Small synthetic fixture set (recorded/mocked model outputs). "
            "Guards validator + grounding behavior deterministically; does not measure "
            "live Ollama accuracy on unseen production incidents."
        ),
        "cases": cases,
    }
