# Resume Bullets & Interview Notes (DRAFT)

> **Status: Draft only** — review and tailor to each role before sending. Every metric below is traced directly to repo code, test runs, or GitHub Actions runs on `feat/enterprise-hardening-2026-12-22`.

## 2-Line Project Summary

Built a read-only Docker and Kubernetes monitoring platform (`FastAPI`, `SQLite`, `React/Vite`, local `Ollama qwen2.5:3b`) that turns container metrics, events, and redacted logs into evidence-grounded, operator-approved incident assessments. Hardened with deterministic prompt compaction, a labelled evaluation CI gate, supply-chain security scanning, and live disposable `k3d` validation in GitHub Actions.

## Resume Bullets (Draft)

- Built a read-only observability and incident-triage backend in **FastAPI + SQLite** (`docker-socket-proxy` with `POST=0` on an internal Docker network) pairing continuous 10s polling, lifecycle events, and redacted bounded logs with a serialized local **Ollama (`qwen2.5:3b`)** investigation queue.
- Engineered a **deterministic evidence-verification pipeline** that checks every AI claim against structured, collected facts (downgrading contradictions such as `OOMKilled=false` on exit `137`), separating fact confidence from causal confidence and keeping remediation strictly advisory and human-approved.
- Designed an **evidence coverage contract** (`collected`/`partial`/`stale`/`unavailable`/`not_applicable`/`not_supported`) and per-investigation run telemetry (queue wait, inference duration, token counts, retries, error category) surfaced in a React/Vite/TypeScript dashboard with light/dark/system themes.
- Implemented **deterministic context compaction** (log/event/fact deduplication preserving merged IDs, spike-preserving metric bucketing, Tier-0 never-drop grounding, omission audit); cut estimated prompt tokens **62.2% (`3,328 → 1,259` est. tok, `0` omissions)** on a synthetic fixture (`40` duplicate logs, `24` metric samples, `1` inspection) using a `char-div-4` estimator.
- Added a **labelled evaluation CI gate** (`10` synthetic adjudicated cases: `1.0000` root-cause category accuracy, `1.0000` abstention correctness, `0.0000` unsupported-claim rate vs `0.1818` raw input) alongside a **30/30** deterministic validator regression suite and **139 passing backend unit tests**.
- Delivered a normalised, strictly read-only **Kubernetes provider** (allowlisted `GET` only, namespace-scoped `StableResourceIdentity`, opt-in `metrics.k8s.io/v1beta1` `PodMetrics`, opt-in bounded redacted pod logs capped at `300` lines / `20 KB`), validated **live against disposable `k3d v5.8.3` in GitHub Actions** (RBAC `can-i` + `Forbidden` write denial), catching and fixing a real `pods/log` HTTP `406` `Accept`-header bug with a regression test.
- Hardened deployment and CI supply chain with non-root containers (`10001:10001`, `cap_drop: [ALL]`), constant-time `API_KEY` auth (fail-closed in `APP_ENV=production`), sliding-window rate limiting, SQLite security audit trail, **gitleaks**, **pip-audit**, **npm audit**, **Trivy**, and **SPDX SBOMs**.

## Interview Talking Points & Honest Q&A

**Q: Why not just use Prometheus + Grafana?**
> Prometheus and Grafana excel at alerting and visualization, not first-level evidence assembly. This project keeps Grafana/Prometheus as an optional telemetry profile, while focusing on collecting correlated events/metrics/logs around an incident window, explicitly surfacing coverage gaps, and running a verified local-LLM triage summary with zero auto-remediation.

**Q: How do you stop the LLM from hallucinating root causes?**
> Two layers: (1) deterministic context construction separates Tier-0 facts (inspection, incident, typed facts, gap markers) from noisy logs and records every omission; (2) a post-model validator checks cited evidence IDs and high-risk claim families (OOM, exit codes, health status, restarts). Contradictions downgrade claims, missing citations get omitted, and single-source correlations cannot be promoted to confirmed root cause. It is a conservative heuristic layer — not general natural-language entailment.

**Q: Have you run this on EKS / production Kubernetes?**
> No — this is a personal project. Kubernetes support is validated live against a disposable single-node `k3d v5.8.3` cluster in GitHub Actions (with namespace-scoped read-only Roles for pods/events, `PodMetrics`, and `pods/log`, plus `Forbidden` write denial). Cluster-scoped node metrics, AWS/EKS, and production workloads remain unverified.

**Q: Does your 100% labelled eval score mean the LLM is 100% accurate?**
> Definitely not. The `10`-case labelled gate feeds recorded/mocked outputs through the deterministic validator to catch regressions in grounding, contradiction handling, and abstention (`N = 10`, synthetic fixtures). Measuring live model accuracy on unseen real incidents would require a much larger independently adjudicated dataset.

**Q: How did you secure read-only access to Docker and Kubernetes?**
> Docker runs through `docker-socket-proxy` on an internal-only network with `POST=0` and mutating/unrelated groups disabled. Kubernetes uses an exact HTTP `GET` path allowlist (`403 forbidden_read_path` otherwise), excludes `env`/`envFrom`/`imagePullSecrets`/`annotations`, keeps `PodMetrics` and pod logs default-off behind separate namespace-scoped read-only Roles, and redacts secret patterns before truncating log/event tails.
