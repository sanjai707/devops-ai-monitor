# DevOps AI Monitor v2

Read-only Docker container monitoring, SQLite incident management, and evidence-grounded investigation powered by a local Ollama model (`qwen2.5:3b`).

> **Scope honesty:** This repository provides a working **Docker Engine** monitoring and local AI analysis platform, plus an optional **default-off read-only Kubernetes provider slice (Phases 9B–9D)** implementing the Phase 9A contract (stable resource identity, pods/deployments/nodes, health mapping, normalised diagnostics, redacted/bounded events, opt-in `metrics-server` `PodMetrics`, and opt-in bounded redacted pod logs). On **2026-12-31**, it was **validated against a disposable single-node `k3d` (`v5.8.3`) cluster** in GitHub Actions via `devops-ai-monitor-v2/scripts/validate_k8s_live.py` (9C run #1 on `4307dec`; 9D run #4 on `32e5c64` with `metrics-server` + bounded redacted logs enabled and separate namespace-scoped read-only Roles). **Cluster-scoped node metrics, AWS/EKS, and production clusters remain unverified.** AWS remains a disabled placeholder (`unconfigured` status only), and there is no built-in user login, RBAC, MFA, or TLS termination.

## Architecture

```mermaid
flowchart LR
  Browser["Operator Browser"] --> Dashboard["Dashboard Proxy (serve.py, :3000)"]
  Dashboard -->|"/api -> backend"| API["FastAPI Backend (:8000)"]
  API --> DB[("SQLite Volume (/data/incidents.db)")]
  API -->|"DOCKER_HOST TCP"| Proxy["docker-socket-proxy (read-only allowlist)"]
  Proxy -->|"RO socket mount"| Sock["/var/run/docker.sock"]
  API -->|"HTTP"| Ollama["Local Ollama (qwen2.5:3b)"]
  API -.->|"Optional OTEL_ENABLED=true"| OTel["OTLP Collector -> Prometheus -> Grafana"]
```

- **Backend (`devops-ai-monitor-v2/`):** FastAPI service, 10-second Docker polling loop, Docker lifecycle event collector, SQLite persistence (`database.py`), sequential investigation worker (`ai_investigator.py`), and deterministic verification engines (`evidence_engine.py`, `confidence_engine.py`, `recommendation_engine.py`, `response_composer.py`).
- **Docker Socket Isolation:** Compose places `tecnativa/docker-socket-proxy:0.3.0` on an internal-only Docker network (`docker-proxy`) with `CONTAINERS=1`, `EVENTS=1`, `INFO=1`, `PING=1`, `VERSION=1`, and `POST=0` plus all mutating/unrelated groups disabled. The API container runs as non-root `appuser` without a direct socket mount.
- **Frontend (`devops-ai-monitor-v2/frontend/`):** React + Vite + TypeScript dashboard served by a lightweight non-root Python reverse proxy (`serve.py`) that serves static assets from `dist/` and proxies `/api/*` to the backend.
- **Optional Telemetry (`--profile telemetry`):** OpenTelemetry Collector, Prometheus (7-day retention), and Grafana bound to `127.0.0.1`.

## Prerequisites

- **Docker Engine** with Compose plugin (Docker Desktop on Windows/macOS, or Docker Engine + `docker-compose-plugin` on Linux)
- **Ollama** running locally on the host with `qwen2.5:3b` pulled (`ollama pull qwen2.5:3b`)
- **Python 3.12** (for running backend tests/dev directly)
- **Node.js 22** and **npm** (for building the frontend bundle)

## Quick Start (Docker Compose)

Run commands from the repository root.

### Windows (PowerShell)

```powershell
# 1. Build frontend static assets
Push-Location devops-ai-monitor-v2/frontend
npm.cmd ci
npm.cmd run build
Pop-Location

# 2. Configure local environment (safe defaults, no secrets committed)
if (!(Test-Path devops-ai-monitor-v2/.env)) {
  Copy-Item devops-ai-monitor-v2/.env.example devops-ai-monitor-v2/.env
}

# 3. Start core stack (socket proxy + backend API + dashboard)
Push-Location devops-ai-monitor-v2
docker compose up --build -d
docker compose ps
Pop-Location
```

### Linux / macOS

```bash
# 1. Build frontend static assets
(cd devops-ai-monitor-v2/frontend && npm ci && npm run build)

# 2. Configure local environment
[ -f devops-ai-monitor-v2/.env ] || cp devops-ai-monitor-v2/.env.example devops-ai-monitor-v2/.env

# 3. Start core stack (extra_hosts maps host.docker.internal via host-gateway on Linux)
(cd devops-ai-monitor-v2 && docker compose up --build -d && docker compose ps)
```

Services bind strictly to loopback:
- Dashboard: `http://127.0.0.1:3000`
- Backend API: `http://127.0.0.1:8000` (Swagger UI at `/docs` when unauthenticated local dev is active)
- Health / Readiness: `http://127.0.0.1:8000/health` and `http://127.0.0.1:8000/ready`

### Production Compose Mode

`compose.production.yaml` sets `APP_ENV=production`, requires `OLLAMA_URL`, `CORS_ALLOWED_ORIGINS`, and `API_KEY`, and fails closed (refuses startup / returns `503`) if `API_KEY` is missing. Place a TLS-terminating, authenticating reverse proxy in front before exposing to any network beyond loopback.

```bash
cd devops-ai-monitor-v2
docker compose -f compose.production.yaml up --build -d
```

### Optional OpenTelemetry Profile

Set `OTEL_ENABLED=true` and replace `GRAFANA_ADMIN_PASSWORD` in `devops-ai-monitor-v2/.env`, then:

```bash
cd devops-ai-monitor-v2
docker compose --profile telemetry up --build -d
```

Loopback ports: Grafana `127.0.0.1:3001`, Prometheus `127.0.0.1:9090`, OTLP/HTTP `127.0.0.1:4318`.

## Local Development (Without Docker)

### Backend

```bash
cd devops-ai-monitor-v2
python -m pip install -r requirements.txt
# Set INCIDENT_DB_PATH to a writable local path, e.g. ./local-incidents.db
uvicorn main:app --host 127.0.0.1 --port 8000 --reload
```

### Frontend

```bash
cd devops-ai-monitor-v2/frontend
npm ci
VITE_BACKEND_PROXY_TARGET=http://127.0.0.1:8000 npm run dev -- --host 127.0.0.1
```

On Windows PowerShell:

```powershell
Set-Location devops-ai-monitor-v2/frontend
$env:VITE_BACKEND_PROXY_TARGET = "http://127.0.0.1:8000"
npm.cmd run dev -- --host 127.0.0.1
```

## Environment Variables

Configure these in `devops-ai-monitor-v2/.env` (never commit `.env`). See [`.env.example`](devops-ai-monitor-v2/.env.example).

| Variable | Default | Purpose |
| --- | --- | --- |
| `APP_ENV` | `local` | Runtime environment (`local`, `production`). Production fails closed without `API_KEY`. |
| `API_KEY` | empty | Shared key required in `X-API-Key` for all routes except `/health`, `/ready`, and CORS `OPTIONS`. Mandatory in production. |
| `BACKEND_API_KEY` | empty (`compose.yaml` forwards `API_KEY`) | Server-side key injected by `frontend/serve.py` for `/api/*` requests when caller omits `X-API-Key`. Leave unset for untrusted production exposure. |
| `OLLAMA_URL` | `http://host.docker.internal:11434` | Local Ollama HTTP endpoint. |
| `OLLAMA_MODEL` | `qwen2.5:3b` | Ollama model tag used for investigations and `/analyze`. |
| `DOCKER_HOST` | `tcp://docker-socket-proxy:2375` (in Compose) | Docker Engine endpoint used by `docker.from_env()`. |
| `LOG_TAIL_DEFAULT` | `150` | Default line count for `/containers/{id}/logs` (capped at `300`). |
| `LOG_LEVEL` | `INFO` | Backend JSON log level (`DEBUG`, `INFO`, `WARNING`, `ERROR`, `CRITICAL`). |
| `MONITOR_POLL_INTERVAL_SECONDS` | `10` | Interval between Docker polling cycles. |
| `CPU_WARNING_PERCENT` / `CPU_CRITICAL_PERCENT` | `80` / `95` | CPU incident thresholds. |
| `MEMORY_WARNING_PERCENT` / `MEMORY_CRITICAL_PERCENT` | `85` / `95` | Memory incident thresholds. |
| `INCIDENT_DB_PATH` | `/data/incidents.db` | SQLite database file path. |
| `INVESTIGATION_MAX_ATTEMPTS` | `2` | Maximum investigation retries per incident. |
| `INVESTIGATION_RETRY_COOLDOWN_SECONDS` | `60` | Delay before retrying a failed investigation. |
| `INVESTIGATION_TIMEOUT_SECONDS` | `180` | Timeout per Ollama investigation request. |
| `INVESTIGATION_WINDOW_BEFORE_SECONDS` / `AFTER_SECONDS` | `600` / `300` | Bounded evidence window around incident creation (max 15 min total). |
| `DOCKER_EVENT_RETENTION_DAYS` | `14` | Retention window for stored Docker lifecycle events. |
| `METRIC_RETENTION_DAYS` | `7` | Retention window for stored container metrics. |
| `SECURITY_AUDIT_RETENTION_DAYS` / `MAX_ROWS` | `30` / `50000` | Bounded retention and row cap for `security_audit_events` SQLite table. |
| `RATE_LIMIT_ENABLED` | `true` | Enables in-memory sliding-window API rate limiting (`/health` and `/ready` exempt). |
| `RATE_LIMIT_WINDOW_SECONDS` | `60` | Sliding-window duration in seconds. |
| `RATE_LIMIT_DEFAULT_PER_MINUTE` | `120` | Request limit per client IP + API-key fingerprint for standard routes. |
| `RATE_LIMIT_EXPENSIVE_PER_MINUTE` | `15` | Stricter limit for `/analyze`, `/evaluation/run`, and investigation triggers. |
| `RATE_LIMIT_AUTH_FAIL_PER_MINUTE` | `20` | Stricter limit on failed auth attempts per client IP (`429` + `Retry-After`). |
| `RATE_LIMIT_TRUST_PROXY_HEADERS` | `false` | Trust `X-Forwarded-For` only when deployed behind a trusted reverse proxy. |
| `REMEDIATION_DISABLED` | `true` | Keeps `/remediation/read-only-check` disabled unless explicitly turned on. |
| `CORS_ALLOWED_ORIGINS` | `http://127.0.0.1:3000,http://localhost:3000` | Comma-separated allowed browser origins. |
| `KUBERNETES_ENABLED` | `false` | Enables the optional read-only Kubernetes provider slice (allowlisted `GET` only: `/version`, pods, deployments, nodes, events; never Secrets/env/exec). |
| `KUBERNETES_METRICS_ENABLED` | `false` | Opt-in live `metrics.k8s.io/v1beta1` `PodMetrics` collection (requires separate Role: `metrics.k8s.io` `pods` `get`/`list`). Optional `KUBERNETES_METRICS_STALE_SECONDS` (default `120`). |
| `KUBERNETES_LOGS_ENABLED` | `false` | Opt-in bounded, secret-redacted pod logs (`tail<=300`, `max_bytes<=20000`; requires separate Role: `pods/log` `get`). |
| `KUBERNETES_API_SERVER` | empty | Kubernetes API server URL (`https://...`); falls back to in-cluster `KUBERNETES_SERVICE_HOST`/`PORT`. |
| `KUBERNETES_BEARER_TOKEN_FILE` | in-cluster SA path | Path to read-only bearer token file (or set `KUBERNETES_BEARER_TOKEN` in secret manager). Never logged; kubeconfig files are never read. |
| `KUBERNETES_CA_CERT_PATH` | empty | Optional CA bundle path; falls back to in-cluster CA when present. |
| `KUBERNETES_VERIFY_TLS` | `true` | TLS certificate verification for Kubernetes API requests. |
| `KUBERNETES_NAMESPACE` / `CLUSTER_ID` / `CONTEXT` | empty / `default` | Optional default namespace scope and cluster/context label (`KUBERNETES_CLUSTER_ID`, falling back to `KUBERNETES_CONTEXT`) for stable resource identities. |
| `AWS_ENABLED` | `false` | Status flag for unimplemented AWS adapter (placeholder only). |
| `OTEL_ENABLED` | `false` | Enables optional OpenTelemetry tracing and metrics export. |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | `http://otel-collector:4318` | OTLP/HTTP collector endpoint when telemetry is enabled. |
| `OTEL_SERVICE_NAME` | `devops-ai-monitor-api` | OpenTelemetry service name resource attribute. |
| `OTEL_DEPLOYMENT_ENVIRONMENT` | `local` | OpenTelemetry deployment environment attribute. |
| `OTEL_SEMCONV_STABILITY_OPT_IN` | `http` | OpenTelemetry HTTP semantic convention flag. |
| `GRAFANA_ADMIN_USER` / `GRAFANA_ADMIN_PASSWORD` | `admin` / placeholder | Grafana credentials for the optional telemetry profile. |

## Testing & Verification

Run from `devops-ai-monitor-v2/`:

```bash
# Python syntax compilation
python -m compileall -q .

# Backend unit and hardening test suite (no real Docker/Ollama/secrets required)
python -m unittest discover -s tests -p "test_*.py" -v

# Deterministic validator evaluation
python scripts/evaluate_validator.py --output reports/deterministic-evaluation.json

# Compose config validation
docker compose config --quiet
docker compose --profile telemetry config --quiet
OLLAMA_URL=http://127.0.0.1:11434 CORS_ALLOWED_ORIGINS=http://127.0.0.1:3000 API_KEY=placeholder \
  docker compose -f compose.production.yaml config --quiet

# Docker image builds and import smoke test
docker build -t devops-ai-monitor:local .
docker run --rm --entrypoint python devops-ai-monitor:local -c \
  "import main, ai_investigator, evidence_engine, confidence_engine, recommendation_engine, response_composer; print('ok')"
```

Run from `devops-ai-monitor-v2/frontend/`:

```bash
npm run typecheck
npm run build
```

## Security Model

- **Authentication:** When `API_KEY` is configured, every route except `/health`, `/ready`, and CORS `OPTIONS` requires `X-API-Key`, checked via constant-time `hmac.compare_digest`. In `APP_ENV=production`, a missing `API_KEY` fails closed (startup error and `503` middleware response).
- **Log Redaction & Bounds:** `GET /containers/{container_id}/logs` validates `container_id`, caps `tail` at `300` lines and payload at `20,000` bytes, and applies pattern-based secret redaction (`Bearer`, `Basic`, `Authorization`, `password`, `api_key`, `X-API-Key`, URL credentials, JWTs, AWS keys, PEM private keys, and common token prefixes).
- **Docker Exposure:** `docker-socket-proxy` blocks `POST`/mutating/unrelated Docker Engine endpoints on an internal network. Backend and dashboard run as non-root `appuser` with `no-new-privileges:true` and `cap_drop: [ALL]`.
- **Observability & Error Hygiene:** Single-line JSON logs redact secrets, responses include `X-Request-ID` and standard security headers (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Cache-Control: no-store`), and errors return a consistent JSON schema without leaking stack traces or internal connection strings.
- **Rate Limiting, Audit Trail & Metrics:** In-memory sliding-window rate limiting enforces separate limits for standard routes, expensive endpoints, and failed auth attempts (`429` + `Retry-After`; `/health` and `/ready` exempt; keyed by client IP + SHA-256 key fingerprint, never raw key). Security audit events persist in SQLite (`security_audit_events`, pruned by `SECURITY_AUDIT_RETENTION_DAYS`/`MAX_ROWS`) and are readable via protected `GET /audit/security`. Protected `GET /metrics` exports Prometheus counters/histograms/gauges using low-cardinality route templates.

See [SECURITY.md](SECURITY.md) for the full threat model and residual risks, [CHANGELOG.md](CHANGELOG.md) for release history, and [RELEASE.md](RELEASE.md) for versioning and the tag-triggered draft release workflow.

## Troubleshooting

- **Docker volume ownership (`monitor-data`):** Backend and dashboard containers are pinned to non-root UID/GID `10001:10001`, so existing `monitor-data` volumes owned by `10001:10001` remain directly compatible without a `chown` step, and fresh volumes inherit `10001:10001` ownership automatically.
- **Linux `Ollama` unreachable from container:** Confirm `extra_hosts: ["host.docker.internal:host-gateway"]` is active (included in both Compose files) and that Ollama listens on an interface reachable from the Docker bridge (not solely `127.0.0.1` if firewall/bind restricts it).
- **`503 Service authentication is not configured`:** `APP_ENV=production` requires a non-empty `API_KEY`.
- **`401 Unauthorized` from dashboard:** Ensure `BACKEND_API_KEY` is supplied to the `dashboard` service (automatically wired to `API_KEY` in `compose.yaml` for localhost use) or pass `X-API-Key` through your reverse proxy.
- **Windows `npm` execution policy error:** Use `npm.cmd` instead of `npm` in PowerShell.

## Limitations & Roadmap

- **Known limitations:** Single-node SQLite storage; shared API key only (no user accounts, RBAC, MFA, or signed audit identities); no built-in TLS termination or rate limiting; pattern-based secret redaction is not exhaustive; `docker-socket-proxy` with `CONTAINERS=1` still exposes container inspect payloads (including environment variables) to the proxy/backend trust boundary even though the app never collects or stores container env vars; AI findings are advisory hypotheses, not authoritative root-cause proof.
- **Planned roadmap:** Authenticated reverse proxy / OIDC identity integration, PostgreSQL storage option for multi-replica deployments, cluster-scoped Kubernetes node metrics, AWS/EKS and production cluster validation, trace storage backend for OpenTelemetry, and independently labeled root-cause evaluation benchmarks.
