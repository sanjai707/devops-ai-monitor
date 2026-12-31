"""Run deterministic labelled evaluation fixtures and enforce CI quality gates."""
import argparse
import json
import os
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from ai_investigator import INVESTIGATION_PROMPT_VERSION, IncidentInvestigator
from labelled_eval import evaluate_labelled_cases


def _format_table(cases):
    header = (
        f"{'Case ID':<34} {'Expected':<18} {'Predicted':<18} "
        f"{'P':>5} {'R':>5} {'Conf':<6} {'Cov':<11} {'Pass':<4}"
    )
    sep = "-" * len(header)
    lines = [header, sep]
    for c in cases:
        lines.append(
            f"{c['id']:<34} {c['expected_category']:<18} {c['predicted_category']:<18} "
            f"{c['evidence_precision']:>5.2f} {c['evidence_recall']:>5.2f} "
            f"{c['stated_confidence']:<6} {c['coverage_state']:<11} "
            f"{'OK' if c['passed'] else 'FAIL':<4}"
        )
        for reason in c.get("failure_reasons") or []:
            lines.append(f"  -> {reason}")
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(
        description="Run Phase 8C deterministic labelled evaluation with CI gate thresholds."
    )
    parser.add_argument("--model", default=os.getenv("OLLAMA_MODEL", "qwen2.5:3b"))
    parser.add_argument("--run-name", default="phase8c-labelled-eval")
    parser.add_argument("--prompt-version", default=INVESTIGATION_PROMPT_VERSION)
    parser.add_argument("--output", default="", help="Optional JSON report path.")
    args = parser.parse_args()

    investigator = IncidentInvestigator(None, "", args.model)
    report = evaluate_labelled_cases(
        investigator,
        run_name=args.run_name,
        prompt_version=args.prompt_version,
    )

    m = report["metrics"]
    print(f"Labelled evaluation ({report['dataset_version']}) — {report['passed_cases']}/{report['total_cases']} cases passed")
    print(_format_table(report["cases"]))
    print("")
    print(
        f"Metrics: root_cause_accuracy={m['root_cause_accuracy']:.4f}, "
        f"abstention_correctness={m['abstention_correctness']:.4f} "
        f"({m['abstention_case_count']} abstain cases, {m['false_abstentions']} false abstentions), "
        f"evidence_precision={m['evidence_precision']:.4f}, "
        f"evidence_recall={m['evidence_recall']:.4f}, "
        f"unsupported_claim_rate={m['unsupported_claim_rate']:.4f} "
        f"(raw_input={m['raw_unsupported_claim_rate']:.4f}), "
        f"brier_ref={m['brier_score_reference']:.4f}"
    )
    print(
        "Confidence calibration: "
        + ", ".join(
            f"{lvl}={data['correct']}/{data['count']}"
            for lvl, data in report["confidence_calibration"].items()
        )
    )
    if args.output:
        output_path = Path(args.output).expanduser()
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(
            json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        print(f"Report saved to: {output_path}")

    if report["gate_passed"]:
        print("GATE: PASS")
        return 0
    print("GATE: FAIL")
    for failure in report["gate_failures"]:
        print(f"  - {failure}")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
