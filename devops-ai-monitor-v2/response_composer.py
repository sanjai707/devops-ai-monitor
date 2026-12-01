"""Compose incident conclusions from verified findings, not free-form model prose."""
INSUFFICIENT_ROOT_CAUSE = "Insufficient evidence to determine the root cause."


def compose_verified_response(result, facts, confidence):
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
    result["investigation_quality"] = {
        **confidence,
        "verified_fact_count": len(confirmed),
        "probable_explanation_count": len(probable),
        "evidence_fact_count": len(facts),
        "composer": "deterministic_verified_response_v1",
    }
    return result
