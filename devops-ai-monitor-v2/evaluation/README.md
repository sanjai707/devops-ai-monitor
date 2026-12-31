# Evaluation Suites

This directory holds two complementary, deterministic evaluation suites (no live Ollama required in CI):

1. **`evaluation_cases.json`** (run via `python scripts/evaluate_validator.py`) — 30 guardrail regression fixtures checking claim downgrades, injection filtering, and evidence-reference validation. Root-cause accuracy is intentionally left unscored (`null`) on this suite.
2. **`labelled_cases.json`** (run via `python scripts/evaluate_labelled.py`) — 10 synthetic, adjudicated cases with explicit expected root-cause categories, expected cited evidence IDs/types, and forbidden claims. Enforced as a CI gate in `.github/workflows/ci.yml`.

## Running locally

From `devops-ai-monitor-v2/`:

```powershell
python scripts/evaluate_validator.py --output reports/deterministic-evaluation.json
python scripts/evaluate_labelled.py --output reports/labelled-evaluation.json
```

## How to add a labelled case

Append an entry to `labelled_cases.json` under `cases`:

- `id`: unique kebab-case identifier
- `scenario`: short scenario tag (e.g. `oom_exit_137`, `crash_loop_restart`, `stale_missing_evidence`)
- `adjudication_note`: why the ground-truth label holds
- `evidence_inventory`: synthetic collected/unavailable evidence items
- `model_output`: recorded or mocked JSON output passed through `IncidentInvestigator._validate_result`
- `expected`:
  - `root_cause_category`: `oom_kill`, `crash_loop`, `cpu_saturation`, `memory_pressure`, `application_error`, `healthy`, or `abstain`
  - `should_abstain`: `true` when evidence is insufficient, ambiguous, or contradictory
  - `expected_evidence_ids`: IDs that retained findings should cite (`[]` when abstaining with no valid evidence)
  - `expected_evidence_types`: corresponding source types
  - `forbidden_claims`: case-insensitive phrases that must not survive in `root_cause` or `confirmed_facts`
  - `expect_contradiction`: optional boolean when conflicting sources must be flagged

Re-run `python scripts/evaluate_labelled.py` and `python -m unittest tests/test_phase8c_labelled_eval.py`.

## Reading the scores & CI gates

| Metric | Gate (`LABELLED_EVAL_GATES`) | Meaning |
| --- | --- | --- |
| `root_cause_accuracy` | `>= 0.90` | Fraction of cases whose validator-output category matches `expected.root_cause_category` (including `abstain`). |
| `abstention_correctness` | `== 1.00` | Fraction of `should_abstain` cases that abstained safely (zero unsafe guessing). |
| `evidence_precision` | `>= 0.85` | Macro-average share of cited IDs that belong to `expected_evidence_ids`. |
| `evidence_recall` | `>= 0.85` | Macro-average share of `expected_evidence_ids` cited in retained findings. |
| `unsupported_claim_rate` | `<= 0.00` | Share of retained findings containing forbidden claims or invalid/uncollected citations. `raw_unsupported_claim_rate` shows the pre-validator input rate for comparison. |
| `confidence_calibration` | reported only | Stated confidence bucket (`high`/`medium`/`low`) vs actual correctness + reference Brier score (anchors: `0.90`/`0.65`/`0.33`). |

When a case fails, `evaluate_labelled.py` prints `->` diagnostic lines naming the exact category mismatch, missing/unexpected citations, or forbidden claims that survived validation.

## Limitations

- **Small sample size (`N = 10`):** calibration buckets and percentages are directional guardrails, not statistically significant accuracy estimates.
- **Synthetic fixtures & mocked outputs:** these suites verify deterministic validation, citation grounding, contradiction handling, and abstention — they do **not** measure live `qwen2.5:3b` accuracy on unseen production incidents.
