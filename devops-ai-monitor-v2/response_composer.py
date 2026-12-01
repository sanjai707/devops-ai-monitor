"""Compose incident conclusions from verified findings, not free-form model prose."""
INSUFFICIENT_ROOT_CAUSE = "Insufficient evidence to determine the root cause."


def compose_verified_response(result, facts, confidence, evidence_inventory=None):
    findings = result.get("findings", [])
    confirmed = [
        item for item in findings
        if item.get("classification") == "confirmed_fact"
        and item.get("supporting_evidence_ids")
        and not item.get("contradictory_evidence_ids")
    ]
    probable = [
        item for item in findings
        if item.get("classification") == "probable_explanation"
        and item.get("supporting_evidence_ids")
        and not item.get("contradictory_evidence_ids")
    ]
    if probable and confidence["root_cause_confidence"] == "medium":
        item = probable[0]
        result["root_cause"] = f"Probable, unconfirmed: {item['claim']} [{', '.join(item['supporting_evidence_ids'])}]"
    else:
        result["root_cause"] = INSUFFICIENT_ROOT_CAUSE
    if confirmed:
        statements = [f"{item['claim']} [{', '.join(item['supporting_evidence_ids'])}]" for item in confirmed[:3]]
        result["summary"] = "Verified observations: " + "; ".join(statements) + "."
    else:
        result["summary"] = "No finding met the verification requirements. The cause remains unknown."
    result["confirmed_facts"] = [item["claim"] for item in confirmed[:20]]
    result["hypotheses"] = [
        item["claim"] for item in findings
        if item.get("classification") in {"probable_explanation", "hypothesis", "unknown"}
    ][:20]
    result["evidence"] = [
        f"{item['claim']} [{', '.join(item['supporting_evidence_ids'])}]"
        for item in findings if item.get("supporting_evidence_ids")
    ][:20]
    result["contradictory_evidence"] = [
        {
            "claim": item["claim"],
            "classification": "unknown",
            "supporting_evidence_ids": [],
            "contradictory_evidence_ids": item["contradictory_evidence_ids"],
        }
        for item in findings if item.get("contradictory_evidence_ids")
    ][:20]
    result["confidence"] = confidence["root_cause_confidence"]
    result["confidence_explanation"] = confidence["root_cause_confidence_explanation"]
    result["fact_confidence"] = confidence["fact_confidence"]
    result["fact_confidence_explanation"] = confidence["fact_confidence_explanation"]
    result["evidence_facts"] = facts
    if result["operator_context"]:
        annotations = []
        for item in result["operator_context"]:
            source = item.get("source") or "unspecified source"
            action = item.get("action") or "unspecified action"
            outcome = item.get("result") or "outcome not recorded"
            annotations.append(f"{source} reported {action} ({outcome})")
        result["root_cause"] += (
            " Operator annotation only (unverified; not independent Docker evidence): "
            + "; ".join(annotations)
            + "."
        )
    # Operator actions are preserved as explicitly unverified context.
    # They can explain a possible timeline but are not independent Docker proof
    # and must never raise root-cause confidence by themselves.
    result["operator_context"] = [
        {
            "evidence_id": item["id"],
            "source": (item.get("payload") or {}).get("source"),
            "action": (item.get("payload") or {}).get("action"),
            "result": (item.get("payload") or {}).get("result"),
            "context": (item.get("payload") or {}).get("context"),
            "event_timestamp": item.get("event_timestamp"),
            "verification_status": "unverified_operator_annotation",
        }
        for item in (evidence_inventory or [])
        if isinstance(item, dict)
        and item.get("source_type") == "operator_action"
        and item.get("status") == "collected"
        and isinstance(item.get("payload"), dict)
    ][:20]
    result["investigation_quality"] = {
        **confidence,
        "verified_fact_count": len(confirmed),
        "probable_explanation_count": len(probable),
        "evidence_fact_count": len(facts),
        "composer": "deterministic_verified_response_v1",
    }
    return result
