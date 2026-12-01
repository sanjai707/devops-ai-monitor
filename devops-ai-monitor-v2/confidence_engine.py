"""Conservative confidence calibration independent of model-authored confidence."""


def calculate_confidence(findings, evidence_inventory):
    collected = {
        item.get("id"): item for item in (evidence_inventory or [])
        if isinstance(item, dict) and item.get("status") == "collected"
    }
    confirmed = [
        finding for finding in (findings or [])
        if isinstance(finding, dict)
        and finding.get("classification") == "confirmed_fact"
        and not finding.get("contradictory_evidence_ids")
        and any(ref in collected for ref in finding.get("supporting_evidence_ids", []))
    ]
    infrastructure_sources = {
        collected[ref].get("source_type")
        for finding in confirmed
        for ref in finding.get("supporting_evidence_ids", [])
        if ref in collected and collected[ref].get("source_type") in {"inspection", "docker_event", "metric"}
    }
    fact_confidence = "high" if infrastructure_sources else ("medium" if confirmed else "low")
    fact_reason = (
        "Confirmed findings are backed by collected infrastructure evidence."
        if infrastructure_sources else
        "Confirmed findings rely only on non-infrastructure annotations."
        if confirmed else
        "No confirmed finding has valid, non-contradictory collected support."
    )
    probable = [
        finding for finding in (findings or [])
        if isinstance(finding, dict)
        and finding.get("classification") == "probable_explanation"
        and finding.get("supporting_evidence_ids")
        and not finding.get("contradictory_evidence_ids")
    ]
    causal_sources = {
        collected[ref].get("source_type")
        for finding in probable
        for ref in finding.get("supporting_evidence_ids", [])
        if ref in collected and collected[ref].get("source_type") in {"inspection", "docker_event", "metric", "log"}
    }
    # Causal confidence is deliberately capped at medium until independently
    # adjudicated root-cause labels exist for this evaluation dataset.
    root_confidence = "medium" if len(causal_sources) >= 2 else "low"
    root_reason = (
        "A probable explanation has support from multiple infrastructure source types; it remains unconfirmed."
        if root_confidence == "medium" else
        "Evidence confirms observations but does not independently establish a causal explanation."
    )
    return {
        "fact_confidence": fact_confidence,
        "fact_confidence_explanation": fact_reason,
        "root_cause_confidence": root_confidence,
        "root_cause_confidence_explanation": root_reason,
    }
