# DevOps AI Monitor v2

A personal, read-only infrastructure monitoring and incident-investigation platform that pairs **Docker Engine** and **Kubernetes** evidence collection with a deterministic verification layer and a local **Ollama (`qwen2.5:3b`)** model. Every finding must cite collected evidence; unsupported or contradictory claims are downgraded or omitted instead of guessed.

> **Why it differs from plain Prometheus/Grafana:** Dashboards show *what* spiked; this project closes the first-level triage loop by capturing bounded lifecycle events, persisted metric rollups, and redacted logs around an incident window, compacting that context under explicit token budgets, running a local model to draft hypotheses, and **deterministically verifying** every claim against collected evidence before presenting it to a human operator. Remediation is never automatic.

> **Scope honesty:** Working **Docker Engine** monitor + **optional default-off read-only Kubernetes provider** (Phases 9B–9D, validated on a disposable single-node `k3d v5.8.3` cluster in GitHub Actions with `metrics-server` `PodMetrics` and opt-in bounded redacted pod logs). **Not** validated on AWS/EKS or production clusters; AWS remains a disabled placeholder (`unconfigured` status only).

## Screenshots

> **Note:** All screenshots below are fresh Playwright captures of the real built React/Vite dashboard rendered with **synthetic sample/demo data** (`sample-*` / `demo-*` containers and mocked API responses). They are not live production telemetry.

| Operations Overview (Dark — primary) | Operations Overview (Light — Phase 7D) |
| --- | --- |
| ![Operations overview dark mode using sample demo data](docs/assets/overview-dark.png) | ![Operations overview light mode using sample demo data](docs/assets/overview-light.png) |

| Container Fleet, Rollups & Shadow Baseline (Dark, sample data) | AI Investigation, Evidence Coverage & Compaction (Dark, sample data) |
| --- | --- |
| ![Container fleet and metrics view using sample demo data](docs/assets/containers-metrics-dark.png) | ![AI investigation and evidence coverage view using sample demo data](docs/assets/investigation-evidence-dark.png) |

## Architecture

```mermaid
flowchart LR
  Browser["Operator Browser"] --> Dashboard["Dashboard Proxy (serve.py, :3000)"]
  Dashboard -->|"/api -> backend"| API["FastAPI Backend (:8000)"]
  API --> DB[("SQLite Volume (/data/incidents.db)")]
  API -->|"DOCKER_HOST TCP"| Proxy["docker-socket-proxy (read-only allowlist)"]
  Proxy -->|"RO socket mount"| Sock["/var/run/docker.sock"]
  API -.->|"Optional KUBERNETES_ENABLED=true"| K8s["Kubernetes API (allowlisted GET only)"]
  API -->|"HTTP"| Ollama["Local Ollama (qwen2.5:3b)"]
  API -.->|"Optional OTEL_ENABLED=true"| OTel["OTLP Collector -> Prometheus -> Grafana"]
```

- **Backend (`devops-ai-monitor-v2/`):** FastAPI API, 10-second Docker poller, Docker lifecycle event collector, SQLite persistence (`database.py`, `user_version = 9`), sequential investigation worker (`ai_investigator.py`), and deterministic verification engines (`evidence_engine.py`, `evidence_coverage.py`, `context_compactor.py`, `metric_analytics.py`, `confidence_engine.py`, `recommendation_engine.py`, `response_composer.py`).
- **Docker isolation:** `tecnativa/docker-socket-proxy:0.3.0` on an internal-only Docker network (`docker-proxy`) with `CONTAINERS=1`, `EVENTS=1`, `INFO=1`, `PING=1`, `VERSION=1`, `POST=0`, and all mutating/unrelated groups disabled. Backend runs as non-root `appuser` (`10001:10001`) with no direct socket mount.
- **Frontend (`devops-ai-monitor-v2/frontend/`):** React + Vite + TypeScript dashboard served by a non-root Python reverse proxy (`serve.py`) that serves `dist/` and proxies `/api/*` to the backend. Supports hash deep-links, filters/sorting, metric time ranges (`5m`–`7d`), batched `/containers/fleet-snapshot` polling, and persistent light/dark/system theme.

## Evidence, Metrics & AI Assessment Loop

1. **Collection & stable identity (`providers/`):** `InfrastructureProvider` defines a shared contract (`status`, `health`, `list_resources`, `get_resource`, `collect_diagnostics`, `get_metrics`, `get_events`, `get_logs`) and `StableResourceIdentity` (`label` → `name_fallback` → `native_id`, scoped by org/env/provider/kind/cluster/namespace so scaled peers never silently merge).
2. **Metric depth (`metric_analytics.py`):** Deterministic rollups (`min`/`max`/`avg`/`p95`), gap-aware network throughput rates with `counter_reset` tracking (never interpolating across missed polls), a **shadow-only** rolling median/MAD baseline (`affects_alerting: false`), and batched `/containers/fleet-snapshot` polling.
3. **Evidence coverage contract (`evidence_coverage.py`):** Per-source availability and freshness summary (`collected`, `partial`, `stale`, `unavailable`, `not_applicable`, `not_supported`) distinguishing missing data from capabilities a provider does not declare. Explicitly labelled *availability & freshness only — not causal confidence*.
4. **Deterministic context compaction (`context_compactor.py`):** Deduplicates repeated logs/events/facts while keeping merged IDs and repeat counts, buckets metric series (preserving spikes/threshold crossings first), enforces per-source and `4,000`-token total budgets (`char-div-4` estimator), never drops Tier-0 grounding items (incident, inspection, typed facts, gap markers, coverage summary), and emits an auditable omission record. On a verified synthetic fixture (`40` duplicate logs, `24` metric samples, `1` inspection), estimated prompt tokens dropped **`3,328 → 1,259` (`-62.2%`)** with `0` omissions.
5. **Assessment, validation & telemetry (`ai_investigator.py`):** Sequential local Ollama (`qwen2.5:3b`) worker runs under retry/cooldown limits, records per-investigation telemetry (queue wait, collection/inference duration, token counts, retries, error category), and passes outputs through source-aware deterministic checks (e.g. `OOMKilled=false` contradicts an OOM claim; exit code `137` alone is not OOM proof). Advisory read-only follow-ups (Docker events or bounded redacted logs) require explicit operator approval.
6. **Deterministic & labelled evaluation CI gates (`evaluation/`):**
   - `scripts/evaluate_validator.py` — **30/30** guardrail fixtures passed (`evidence_reference_accuracy=0.931`).
   - `scripts/evaluate_labelled.py` — **10/10** synthetic adjudicated cases passed (`GATE: PASS`: `root_cause_accuracy=1.0000`, `abstention_correctness=1.0000`, `unsupported_claim_rate=0.0000` vs raw input `0.1818`). *Small synthetic fixture set (`N = 10`); tests deterministic validation/abstention, not live model accuracy on unseen incidents.*

## Providers: Docker & Kubernetes

| Capability | Docker (`DockerProvider`) | Kubernetes (`KubernetesProvider`) |
| --- | --- | --- |
| Default state | Enabled via `DOCKER_HOST` | Disabled (`KUBERNETES_ENABLED=false`) |
| Inventory & lookup | Containers | Pods, Deployments, Nodes (`StableResourceIdentity` with UID + deterministic fallback) |
| Diagnostics | Inspect snapshot (no env vars) | Pod/deployment/node health, conditions, safe container statuses (no env/Secrets) |
| Events | Bounded allowlisted daemon events | Bounded, redacted events (`<= 500` chars, redaction before truncation) |
| Metrics | Live CPU/mem + cumulative net & rates | Declared requests/limits/replicas/allocatable by default; opt-in live `metrics.k8s.io/v1beta1` `PodMetrics` (`KUBERNETES_METRICS_ENABLED=true`, default `false`) |
| Logs | Bounded, redacted (`<= 300` lines / `20 KB`) | Opt-in bounded, redacted (`KUBERNETES_LOGS_ENABLED=true`, default `false`; `<= 300` lines / `20 KB`) |
| Write / exec / Secrets | Blocked by `docker-socket-proxy` | Blocked by strict HTTP `GET` allowlist (`403 forbidden_read_path`); `env`, `envFrom`, `imagePullSecrets`, `annotations` never collected |

Separate namespace-scoped, read-only Kubernetes Roles:
- **Base (`monitor-reader-role`):** `""` / `pods`, `events` — `get`, `list`, `watch`
- **Metrics (optional, `monitor-metrics-reader-role`):** `metrics.k8s.io` / `pods` — `get`, `list`
- **Logs (optional, `monitor-logs-reader-role`):** `""` / `pods/log` — `get`

**Live Kubernetes validation (2026-12-31):** Proven against a disposable single-node **`k3d v5.8.3`** cluster (SHA-256 verified, `traefik`/`servicelb` disabled, `metrics-server` enabled) in separate workflow [`.github/workflows/k8s-live-validation.yml`](.github/workflows/k8s-live-validation.yml) using [`devops-ai-monitor-v2/scripts/validate_k8s_live.py`](devops-ai-monitor-v2/scripts/validate_k8s_live.py) — Phase 9C run [`#1`](https://github.com/sanjai707/devops-ai-monitor/actions/runs/52999886552) (`4307dec`) and Phase 9D run [`#4`](https://github.com/sanjai707/devops-ai-monitor/actions/runs/53003220701) (`32e5c64`, including a real `pods/log` HTTP `406` fix caught live and verified with a regression test). Verified live: UID-based distinct `stable_key`s, healthy vs `CrashLoopBackOff` mapping, real `PodMetrics`, bounded/redacted logs (`max_bytes=120` truncation + sentinel absent), RBAC `can-i` checks (`create pods=no`, `get secrets=no`, `get nodes=no`), actual `kubectl run` create attempt denied with `Forbidden`, and `always()` cluster teardown.

## Security Posture

- **Authentication:** Optional `API_KEY` checked via constant-time `hmac.compare_digest` on all routes except `/health`, `/ready`, and CORS `OPTIONS`. `APP_ENV=production` fails closed without `API_KEY`.
- **Rate limiting & audit trail:** In-memory sliding-window rate limiter (`api_protection.py`, separate limits for default, expensive, and failed-auth routes; `429` + `Retry-After`) and SQLite `security_audit_events` (bounded retention, readable via protected `GET /audit/security`).
- **Hardening:** Non-root UID/GID `10001:10001`, `no-new-privileges:true`, `cap_drop: [ALL]`, internal-only `docker-proxy` network, `REMEDIATION_DISABLED=true`, restricted CORS, security response headers (`X-Request-ID`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Cache-Control: no-store`), and pattern-based secret redaction.
- **CI security gates ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)):** `gitleaks` secret scanning, `pip-audit`, `npm audit --omit=dev --audit-level=high`, Trivy container image scan (`CRITICAL,HIGH`, `ignore-unfixed: true`), and SPDX SBOM generation for backend + frontend.

See [`devops-ai-monitor-v2/docs/SECURITY.md`](devops-ai-monitor-v2/docs/SECURITY.md) for the full threat model.

## Quick Start (Docker Compose)

Prerequisites: Docker Engine + Compose plugin, local Ollama with `qwen2.5:3b` (`ollama pull qwen2.5:3b`), Python 3.12 (for tests), Node.js 22 (for frontend build).

Run from the repository root (`placeholder` values only — never commit `.env` or real keys):

```powershell
# 1. Build frontend static bundle
Push-Location devops-ai-monitor-v2/frontend
npm.cmd ci
npm.cmd run build
Pop-Location

# 2. Copy safe defaults
if (!(Test-Path devops-ai-monitor-v2/.env)) {
  Copy-Item devops-ai-monitor-v2/.env.example devops-ai-monitor-v2/.env
}

# 3. Start core stack (socket proxy + backend API + dashboard)
Push-Location devops-ai-monitor-v2
docker compose up --build -d
docker compose ps
Pop-Location
```

Loopback endpoints:
- Dashboard: `http://127.0.0.1:3000`
- Backend API: `http://127.0.0.1:8000` (`/health`, `/ready`, `/docs`)
- Optional telemetry (`--profile telemetry`, `OTEL_ENABLED=true`, replace `GRAFANA_ADMIN_PASSWORD` placeholder): Grafana `127.0.0.1:3001`, Prometheus `127.0.0.1:9090`, OTLP/HTTP `127.0.0.1:4318`.
- Production Compose check (`APP_ENV=production`, requires `OLLAMA_URL`, `CORS_ALLOWED_ORIGINS`, `API_KEY`, and Grafana creds if using telemetry): `docker compose -f compose.production.yaml config --quiet` (terminate TLS + operator auth externally; `dashboard` does not inject `BACKEND_API_KEY` by default in `compose.production.yaml`).

For full env-var reference and Linux/macOS commands, see [`devops-ai-monitor-v2/README.md`](devops-ai-monitor-v2/README.md).

## Testing & Verification

From `devops-ai-monitor-v2/`:

```powershell
python -m compileall -q .
python -m unittest discover -s tests -p "test_*.py" -v
python scripts/evaluate_validator.py --output reports/deterministic-evaluation.json
python scripts/evaluate_labelled.py --output reports/labelled-evaluation.json
docker compose config --quiet
docker compose --profile telemetry config --quiet
```

From `devops-ai-monitor-v2/frontend/`:

```powershell
npm.cmd run typecheck
npm.cmd run build
npx playwright test
```

Latest local verification on `feat/enterprise-hardening-2026-12-22`: **139 backend tests passed**, deterministic validator **30/30 passed**, labelled evaluation **10/10 passed (`GATE: PASS`)**. On GitHub Actions, CI #159 (`7c9f9f8`) passed all three jobs (`backend-and-compose`, `frontend-and-browser`, `security-and-supply-chain`), and live `k3d` validation run #4 (`32e5c64`) passed all steps including `always()` teardown.

## Honest Limits

- **No AWS, EKS, or production cluster validation:** AWS remains a disabled placeholder (`unconfigured` status only). Kubernetes validation covers a single-node disposable `k3d` cluster in GitHub Actions only.
- **Namespace-scoped Kubernetes metrics only:** Cluster-scoped node metrics (`metrics.k8s.io/nodes`) and deployment-aggregated `PodMetrics` are not collected or live-validated.
- **Shadow baseline is uncalibrated:** `rolling_median_mad` runs in `shadow_only` mode (`affects_alerting: false`); its false-positive rate on real production workloads is unverified.
- **Local model & synthetic eval limits:** `qwen2.5:3b` produces advisory hypotheses, not authoritative root-cause proof. The `10`-case labelled evaluation gate tests deterministic validation and abstention on synthetic fixtures — not live LLM accuracy on unseen incidents.
- **Auth & persistence:** Single-node SQLite storage and a shared `API_KEY` only — no user accounts, RBAC, OIDC, MFA, or built-in TLS termination (place behind a TLS-terminating authenticating reverse proxy before any non-loopback exposure).
- **Redaction & proxy boundary:** Secret redaction is pattern-based, not exhaustive. `docker-socket-proxy` with `CONTAINERS=1` still exposes container inspect payloads (including env vars) to the proxy/backend trust boundary even though the app never collects or stores env vars.

## Additional Documentation

- Detailed app guide & env-var reference: [`devops-ai-monitor-v2/README.md`](devops-ai-monitor-v2/README.md)
- Architecture: [`devops-ai-monitor-v2/docs/ARCHITECTURE.md`](devops-ai-monitor-v2/docs/ARCHITECTURE.md)
- Roadmap status: [`devops-ai-monitor-v2/docs/IMPLEMENTATION_ROADMAP.md`](devops-ai-monitor-v2/docs/IMPLEMENTATION_ROADMAP.md)
- Security model: [`devops-ai-monitor-v2/docs/SECURITY.md`](devops-ai-monitor-v2/docs/SECURITY.md)
- Operations runbook: [`devops-ai-monitor-v2/docs/OPERATIONS.md`](devops-ai-monitor-v2/docs/OPERATIONS.md)
- Evaluation suites: [`devops-ai-monitor-v2/evaluation/README.md`](devops-ai-monitor-v2/evaluation/README.md)
- Portfolio drafts: [`docs/portfolio/resume-bullets.md`](docs/portfolio/resume-bullets.md) · [`docs/portfolio/pr-description.md`](docs/portfolio/pr-description.md)
