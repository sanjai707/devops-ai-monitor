# Pull Request Description (DRAFT — Do Not Open/Merge Yet)

> **Compare link:** `https://github.com/sanjai707/devops-ai-monitor/compare/master...feat/enterprise-hardening-2026-12-22`
>
> **Base branch:** `master` (`bdcfd3d`) · **Head branch:** `feat/enterprise-hardening-2026-12-22`

## Suggested PR Title

`feat: enterprise hardening (Phases 8A–9D) — coverage, compaction, eval gate, metric depth, Docker/K8s provider contract & live k3d validation`

## Summary by Phase / Theme

- **Phase 8A (`573bfdc`) — Instrumentation & evidence coverage:** Per-investigation Ollama telemetry (queue wait, collection/inference duration, token counts, retries, error category), low-cardinality status aggregates, structured per-source `evidence_coverage` contract (`collected`/`partial`/`stale`/`unavailable`/`not_applicable`/`not_supported`), and dashboard surfacing.
- **Phase 8B (`102a15a`, `e8b1635`) — Deterministic context compaction:** Deduplication of repeated logs/events/facts preserving merged IDs, spike-preserving metric bucketing, per-source and `4,000`-token budgets (`char-div-4`), never-drop Tier-0 grounding items, auditable omission records, and gitleaks-clean estimator naming.
- **Phase 8C (`9312c7b`) — Labelled evaluation harness & CI gate:** `evaluation/labelled_cases.json` (`10` synthetic adjudicated cases), `labelled_eval.py`, `scripts/evaluate_labelled.py`, and CI gate enforcement in `.github/workflows/ci.yml`.
- **Phase 8D (`9024f54`) — Metric depth & batched polling:** Deterministic rollups (`min`/`max`/`avg`/`p95`), gap-aware network throughput rates (no interpolation across gaps, `counter_reset` tracking), shadow-only rolling median/MAD baseline (`affects_alerting: false`), and batched `/containers/fleet-snapshot` polling.
- **Phase 9A (`3e6a857`) — Stable resource identity & Docker parity:** `StableResourceIdentity` (`label` → `name_fallback` → `native_id`, replica-safe), full `DockerProvider` parity on `InfrastructureProvider`, `not_supported` vs `unavailable` coverage mapping, and additive read-time enrichment for pre-9A SQLite rows (`user_version` unchanged at `9`).
- **Phase 9B (`2e05063`) — Kubernetes normalised slice:** Read-only allowlisted `KubernetesProvider` on the Phase 9A contract (namespace-scoped identity with UID fallback, pod/deployment/node health mapping, diagnostics, spec/status-only metrics fallback, redacted/bounded events, `evidence_coverage` + `evidence_engine` integration) and read-only API endpoints.
- **Phase 9C (`4307dec`, `180d8ed`) — Live `k3d` validation workflow:** Separate disposable GitHub Actions workflow (`.github/workflows/k8s-live-validation.yml`, pinned `k3d v5.8.3` with SHA-256 verification, `always()` teardown) + `scripts/validate_k8s_live.py` proving live reads, identity, health mapping, bounded events, honest coverage, and RBAC `Forbidden` write denial.
- **Phase 9D (`280e30a`, `0b9492f`, `32e5c64`, `7c9f9f8`) — Live `metrics-server` `PodMetrics` + opt-in bounded pod logs:** Opt-in `KUBERNETES_METRICS_ENABLED` (`metrics.k8s.io/v1beta1` PodMetrics with staleness/fallback) and `KUBERNETES_LOGS_ENABLED` (default OFF, `<= 300` lines / `20 KB`, redaction before truncation), separate namespace-scoped read-only Roles, canonical `--subresource=log` RBAC check, and real HTTP `406` fix on `pods/log` `Accept` header with regression test.
- **Phase 10 (this branch head) — Portfolio polish & PR prep:** Synchronised root + app READMEs with Mermaid architecture, verified Compose quickstart, honest limits, fresh Playwright screenshots (labelled as synthetic sample/demo data), draft resume bullets, and this PR description.

## Test Plan & Actual Results

- [x] `python -m compileall -q devops-ai-monitor-v2` — exit `0`
- [x] `python -m unittest discover -s tests -p "test_*.py"` — **139 passed** (`3.785s`)
- [x] `python scripts/evaluate_validator.py` — **30/30 passed** (`evidence_reference_accuracy=0.931`)
- [x] `python scripts/evaluate_labelled.py` — **10/10 passed, `GATE: PASS`** (`root_cause_accuracy=1.0000`, `abstention_correctness=1.0000`, `unsupported_claim_rate=0.0000`, raw input `0.1818`)
- [x] Deterministic context-compaction synthetic fixture (`40` duplicate logs, `24` metric samples, `1` inspection) — `3,328 → 1,259` est. tok (`-62.2%`, `0` omissions)
- [x] GitHub Actions `Kubernetes Live Validation (Phase 9C/9D)`:
  - Phase 9C run `#1` (`52999886552`, `4307dec`) — `completed / success`
  - Phase 9D run `#4` (`53003220701`, `32e5c64`) — `completed / success` (real `PodMetrics`, bounded redacted logs, `can-i` + `Forbidden` write denial, `always()` teardown)
- [x] Main GitHub Actions `CI` (`backend-and-compose`, `frontend-and-browser`, `security-and-supply-chain`) — green (`#159` on `7c9f9f8`; final head CI verified after push)
- [x] Fresh dark & light UI screenshots captured from built `frontend/dist` with Playwright and visually checked (labelled as synthetic sample/demo data)

## PR Readiness Checklist

- [x] Existing CI and security gates untouched (no suppressions/weakening)
- [x] Root and app READMEs aligned with no drift; relative links & images verified
- [x] Screenshots captured and clearly labelled as sample/demo data (no secrets, tokens, or real hostnames)
- [x] Honest limits documented (no AWS/EKS/production claims)
- [x] No `.env`, tokens, kubeconfigs, real data, or generated eval reports committed
- [x] PR **not** opened and **not** merged (awaiting final review)

## Risks & Limitations

- Single-node SQLite storage and shared `API_KEY` only (no user accounts, RBAC, OIDC, MFA, or built-in TLS termination).
- Kubernetes live validation covers a disposable single-node `k3d v5.8.3` cluster in GitHub Actions only — no AWS/EKS, production cluster, or cluster-scoped node metrics validation.
- Shadow baseline (`rolling_median_mad`) runs in `shadow_only` mode (`affects_alerting: false`); false-positive rate on real workloads is unverified.
- `10`-case labelled evaluation gate uses synthetic fixtures and recorded/mocked outputs; it does not establish live `qwen2.5:3b` accuracy on unseen production incidents.
- Note on branch history: `master` is `183` commits behind this branch (includes prior Phases 0–7 work in addition to 8A–10); consider whether to squash or review by phase range (`573bfdc~1..HEAD`).
