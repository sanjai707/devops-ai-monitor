# DevOps AI Monitor v2 (Application Guide)

> For the project overview, architecture diagram, **sample/demo** screenshots, security summary, and honest limits, see the root [`README.md`](../README.md). This file focuses on local operation, API usage, env-var reference, and developer verification.

Read-only Docker monitoring (plus optional default-off read-only Kubernetes provider) with local Ollama analysis.

![Operations overview dark mode using sample demo data](../docs/assets/overview-dark.png)
*Sample/demo data rendered in Playwright — not live production telemetry.*

## What's new
- Added a responsive React/Vite NOC dashboard at `http://127.0.0.1:3000`.
- Added a 10-second background Docker monitoring engine.
- Added persistent SQLite incident storage and incident lifecycle APIs.
- Added CPU, memory, stopped-container, restart-count, and Docker health-check detections.
- Newly created incidents are queued for sequential investigation by the configured local Ollama model.
- Docker events and timestamped container metrics are continuously stored in bounded SQLite history for investigation context.
- Investigations combine event history, metrics, sanitized inspection data, bounded timestamped logs, and incident records into a correlated evidence timeline.
- Model findings and recommendations must cite collected evidence; invalid references are removed and confidence is calculated from independent sources and contradictions.
- The investigation panel shows evidence references, timeline, collection limitations, confidence rationale, and risk-rated advisory actions.
- `GET /containers/{container_id}/diagnostics` returns container state, exit code, OOM status, restart count, health status, restart policy, and timestamps.
- `GET /containers/{container_id}/metrics` returns a read-only CPU, memory and cumulative network snapshot for running containers; `GET /containers/{container_id}/metric-history` returns persisted samples including derived `network_rx_rate_bytes_per_sec`, `network_tx_rate_bytes_per_sec`, and `counter_reset` fields across consecutive polls.
- `POST /analyze` sends a bounded Docker metadata snapshot and recent stdout/stderr logs to Qwen after applying the same pattern-based secret redaction used by incident investigations.
- Direct analysis includes at most 300 log lines / 20 KB. Its response returns a `model_input_summary` describing diagnostic fields, included log counts/bytes, redaction and truncation status, and confirms that container environment variables were not collected. Raw logs are not echoed in the response.
- The analysis prompt distinguishes evidence from hypotheses and avoids claiming the initiator of a SIGTERM without evidence.

## Evidence-verified investigation pipeline

The investigation response is composed from verified output rather than trusted
directly from model prose:

1. `evidence_engine.py` extracts typed values only from collected, structured
   evidence and preserves each evidence ID and source type.
2. `ai_investigator.py` obtains the model's proposed findings; the existing
   source-aware validator checks supported high-risk claim types and
   contradictions.
3. `confidence_engine.py` reports observed-fact confidence separately from
   root-cause confidence. A confirmed Docker observation does not by itself
   establish why the incident occurred.
4. `recommendation_engine.py` replaces free-form model recommendations with
   bounded, read-only checks selected from structured evidence. Conflicting
   OOM indicators trigger reconciliation rather than a capacity-change
   recommendation. Corrective actions are not generated automatically.
5. `response_composer.py` rebuilds the summary and root-cause assessment from
   verified findings. A probable cause is not surfaced as the root cause unless
   it has non-contradictory support from multiple collected infrastructure
   source types; otherwise the result remains insufficient.

The response includes `evidence_facts` and an `investigation_quality` object
so API consumers and reviewers can inspect the extracted facts and the two
confidence dimensions. This is a conservative verification layer, not general natural
language entailment. Claims outside the explicitly checked signal families
must not be interpreted as universally proven by an evidence ID.

Run the focused quality regressions:

```powershell
python -m unittest discover -s tests -p "test_investigation_quality.py" -v
python -m unittest discover -s tests -p "test_*.py" -v
```

The focused suite checks collected-versus-unavailable evidence, source
provenance, separate fact/root-cause confidence, conflicting OOM handling,
unhealthy-container diagnostics, rejection of a deliberately incorrect health
claim, and refusal to promote a single-source causal hypothesis.

## Prerequisites
- Docker Desktop Linux engine running
- Ollama running on Windows
- `qwen2.5:3b` available locally

## Start / update

From the project directory, build the Vite dashboard bundle once, then start both Compose services:

```powershell
cd devops-ai-monitor-v2/frontend
npm.cmd ci
npm.cmd run build
cd ..
docker compose up --build -d
docker compose ps
```

The NOC dashboard is available at http://127.0.0.1:3000. The lightweight frontend service serves the compiled Vite bundle and proxies `/api` requests to the existing backend container; the backend remains available at http://127.0.0.1:8000.

The dashboard includes a live container inventory and details, CPU/memory history charts, cumulative network byte totals (with derived throughput rates and counter-reset markers in persisted metric history), incident filters and lifecycle actions, and AI investigation results/history (including run telemetry and per-source evidence coverage). It reads all operational data from the existing FastAPI APIs; it does not implement monitoring logic or execute remediation in the browser. The frontend API base defaults to `/api`; in Compose, `BACKEND_API_URL` configures the server-side proxy target.

To run the Vite development server directly on Windows, from `devops-ai-monitor-v2/frontend`:

```powershell
npm.cmd install
$env:VITE_BACKEND_PROXY_TARGET = "http://127.0.0.1:8000"
npm.cmd run dev -- --host 127.0.0.1
```

For production-like Compose serving, rebuild `frontend\dist` with `npm.cmd run build` before `docker compose up --build -d`. The Compose frontend service serves the compiled bundle and proxies requests to `devops-ai-monitor`; it is bound to localhost on port 3000.

## Test

Automated backend regression:

```powershell
python -m unittest discover -s tests -p "test_*.py" -v
npm.cmd --prefix frontend run typecheck
npm.cmd --prefix frontend run build
docker compose config --quiet
docker compose --profile telemetry config --quiet
```

The backend suite covers database concurrency and migrations, incident and
knowledge lifecycle, feedback, evidence validation, prompt-injection boundaries,
authentication, remediation and staged investigation follow-up collection.
The Playwright browser test exercises incident acknowledgement and evidence
follow-up approval against a mocked API to verify dashboard interaction. Local
API tests cover the real backend collection/reassessment path; full live browser
approval is a separate runtime verification gate. CI runs backend tests, Docker image build and import/health smoke tests, frontend type-check/build, browser tests, and Compose configuration checks (normal, telemetry, and production). Run the commands above for the current test results.

Run the deterministic 30-case evidence-validator evaluation without Ollama:
`python scripts/evaluate_validator.py --output reports/deterministic-evaluation.json`

Run all 30 curated evidence fixtures against local Qwen and save a separate
live-model report:
`python scripts/evaluate_ollama.py --model qwen2.5:3b --max-cases 30 --prompt-version evidence-grounded-v2 --output reports/ollama-evaluation-v3.json`

Reports include the fixture dataset SHA-256 and prompt version. Model execution
completion is not root-cause accuracy; that remains unscored pending independent
ground-truth labels.

```powershell
Invoke-RestMethod http://127.0.0.1:8000/health
Invoke-RestMethod http://127.0.0.1:8000/containers | Format-Table id,name,image,status
Invoke-RestMethod http://127.0.0.1:8000/containers/jenkins/diagnostics | Format-List
Invoke-RestMethod http://127.0.0.1:8000/containers/devops-ai-monitor/metrics | Format-List
```

The live snapshot metrics endpoint is available only while a container is running and reports cumulative network byte totals since container network interfaces were created. Historical metric samples persisted by the poller (`GET /containers/{container_id}/metric-history`) also compute delta-based `network_rx_rate_bytes_per_sec` and `network_tx_rate_bytes_per_sec`, setting `counter_reset = 1` when a counter decreases across polls.

Analyze Jenkins:

```powershell
$body = @{ container_id = "jenkins"; tail = 150 } | ConvertTo-Json
$result = Invoke-RestMethod -Method Post `
  -Uri http://127.0.0.1:8000/analyze `
  -ContentType "application/json" `
  -Body $body

$result.diagnostics | Format-List
$result.analysis
```

Swagger UI: http://127.0.0.1:8000/docs

## Optional OpenTelemetry observability

The free, self-hosted telemetry profile adds FastAPI request metrics and traces,
outbound HTTPX traces (including Ollama calls), Docker container CPU/memory,
running-state and restart-count gauges, an OTLP Collector, Prometheus and a
provisioned Grafana dashboard. It is disabled during normal Compose
startup. Prometheus keeps 7 days of metrics; traces are currently debug-exported
to Collector logs and are not persisted to a trace database. Application OTLP
logs are not enabled yet.

Create a local environment file and replace the Grafana password:

```powershell
if (!(Test-Path .env)) { Copy-Item .env.example .env }
notepad .env
```

Set `OTEL_ENABLED=true` and a new `GRAFANA_ADMIN_PASSWORD`, then run:

```powershell
docker compose --profile telemetry up --build -d
Invoke-RestMethod http://127.0.0.1:8000/telemetry/status
```

Open Grafana at http://127.0.0.1:3001, Prometheus at
http://127.0.0.1:9090, and use http://127.0.0.1:4318 as the OTLP/HTTP receiver
for host applications. Containers on the Compose network should export to
`http://otel-collector:4318`. The Collector ports and dashboards are bound to
localhost; do not expose them to untrusted networks.

The profile adds local CPU, memory and disk use, but no hosted telemetry account
or paid service. Use `docker compose --profile telemetry stop grafana prometheus
otel-collector` to stop the optional services without deleting their data.


## Monitoring and incidents

The background monitor polls Docker every 10 seconds by default. It evaluates CPU and memory thresholds, container state transitions, restart-count increases, and Docker health-check status. Newly created incidents are added to a persistent SQLite investigation queue; repeated polls do not submit unchanged incidents again. One background worker runs inference sequentially with a bounded retry count and cooldown. Ollama failures are recorded against the investigation and do not stop Docker polling.

```powershell
Invoke-RestMethod http://127.0.0.1:8000/monitor/status
Invoke-RestMethod http://127.0.0.1:8000/incidents
Invoke-RestMethod http://127.0.0.1:8000/incidents/active
Invoke-RestMethod http://127.0.0.1:8000/investigations/status
Invoke-RestMethod http://127.0.0.1:8000/investigations
Invoke-RestMethod http://127.0.0.1:8000/evidence/status
```

Retrieve or manually queue an incident investigation:

```powershell
Invoke-RestMethod http://127.0.0.1:8000/incidents/1/investigation
Invoke-RestMethod -Method Post http://127.0.0.1:8000/incidents/1/investigate
```

To explicitly create a new investigation attempt for an incident, append `?force=true` to the POST URL. Investigation output is JSON and marks root-cause assessments as unconfirmed. Facts and recommendations without valid collected evidence references are omitted; confidence is constrained by evidence diversity, collection completeness, and contradictions. Corrective actions remain advisory and always require human approval.

### Staged evidence follow-ups

Investigations can request only two predefined read-only follow-ups: Docker
lifecycle events or timestamped container logs. The model cannot submit a
command, choose a container, or choose arbitrary timestamps. The dashboard
shows the suggested check, its reason and supporting evidence IDs; an operator
must explicitly approve the exact collection request.

The server binds the approval to the incident's container and calculates a
fixed incident-centered window (up to 10 minutes before and 5 minutes after,
with a hard 15-minute maximum). Each approval stores the approved request
snapshot, actor label, timestamps, scope, result and collection limitations.
Event collection is capped at 100 records with a restricted attribute allowlist.
Log collection is capped at 300 lines / 20 KB and passed through secret redaction.
Collected or unavailable evidence is added to the next investigation attempt,
which is queued automatically. No restart, stop, kill, shell command or other
state-changing action is executed.

List follow-up records:

```powershell
Invoke-RestMethod http://127.0.0.1:8000/incidents/1/investigation-followups
```

The dashboard exposes the approval action next to supported recommendations.
The equivalent API is `POST /incidents/{id}/investigation-followups` with
`source_investigation_id`, `followup_action_id` and an operator label. The
server rejects actions not requested by that completed investigation and
rejects evidence IDs that are missing or were not collected.

### Real local Ollama evaluation

The deterministic evaluation suite validates prepared outputs; it does not
measure model accuracy. To inspect actual Qwen responses against curated
evidence fixtures, start Ollama on the host and run:

```powershell
python scripts/evaluate_ollama.py --model qwen2.5:3b --max-cases 5 --output reports/ollama-evaluation.json
```

The report contains real model summaries, findings, confidence, missing
information and proposed follow-ups. It deliberately does not calculate
root-cause accuracy because the fixtures have no independently adjudicated
ground-truth labels. Review outputs manually before using them to change prompt
or validation behavior.

### Repeatable Docker failure scenarios

Start the application stack first, then run the disposable, labelled scenarios
from the project root:

```powershell
.\\scripts\\run-docker-scenarios.ps1 -ObservationSeconds 60
```

This creates a stopped container, a bounded restart loop, an unhealthy
container, a CPU-load container and an anonymous-memory allocation container.
It reports their states and matching incidents from the local API. The CPU and
memory scenarios consume temporary host resources; the memory container is
capped at 128 MiB.
Cleanup is restricted to containers carrying the test harness label:

```powershell
.\\scripts\\cleanup-docker-scenarios.ps1
```

These scripts require the Docker Engine and the `busybox:1.36.1` image (pulled
automatically if missing). They do not change existing unlabeled containers.

The Docker event collector reconnects with bounded backoff and deduplicates replayed events. SQLite retains Docker events for 14 days (maximum 20,000) and metric samples for 7 days (maximum 100,000); these defaults are configurable with `DOCKER_EVENT_RETENTION_DAYS` and `METRIC_RETENTION_DAYS`. Investigation evidence windows default to 10 minutes before and 5 minutes after the incident. Recent stdout/stderr logs are time-bounded, size-limited, and redacted. Container environment variables are never collected. Live `/metrics` snapshots report cumulative network byte counters, while persisted `metric_samples` (returned by `GET /containers/{container_id}/metric-history`) compute `network_rx_rate_bytes_per_sec` and `network_tx_rate_bytes_per_sec` with `counter_reset` tracking across consecutive polls.

The additive evidence, incident audit, knowledge, feedback and evaluation tables are created automatically on startup; existing incidents and investigation history are preserved. SQLite `user_version` is advanced to 9 for the current schema. Per-investigation run telemetry (`telemetry`) and structured evidence coverage (`evidence_coverage`) are persisted inside `investigations.structured_json` and exposed as top-level API fields without changing `user_version`. When known action intent matters, record an explicit bounded annotation through `POST /incidents/{id}/operator-actions`; a Docker stop/kill event by itself remains intent-unknown. Operator annotations appear separately as unverified context and never modify the root-cause assessment.

Example explicit test-harness context (this records a supplied annotation only; it does not stop or change a container):

```powershell
$context = @{
  action = "stop"
  action_result = "succeeded"
  actor = "test harness"
  context = "Container was intentionally stopped by this controlled test."
  source = "test_harness"
  occurred_at = "2026-11-21T15:34:14Z"
} | ConvertTo-Json

Invoke-RestMethod -Method Post `
  -Uri http://127.0.0.1:8000/incidents/10/operator-actions `
  -ContentType "application/json" `
  -Body $context
```

Incident lifecycle:

```powershell
Invoke-RestMethod -Method Post http://127.0.0.1:8000/incidents/1/acknowledge
Invoke-RestMethod -Method Post http://127.0.0.1:8000/incidents/1/resolve
```

SQLite persists in the `monitor-data` Docker named volume at `/data/incidents.db`. Rebuild and restart with:

```powershell
cd devops-ai-monitor-v2
docker compose up --build -d
docker compose ps
```

## Security
- Full architecture, env-var reference, and setup guide live in the repository root [`README.md`](../README.md) and [`docs/SECURITY.md`](docs/SECURITY.md).
- API and dashboard bind to `127.0.0.1` by default.
- Docker Engine access is routed through a read-only `docker-socket-proxy` on an internal-only Docker network (`POST=0`, mutating endpoints blocked).
- Kubernetes integration is disabled by default (`KUBERNETES_ENABLED=false`), enforces a strict HTTP `GET` allowlist, and keeps `metrics-server` `PodMetrics` (`KUBERNETES_METRICS_ENABLED=false`) and bounded redacted pod logs (`KUBERNETES_LOGS_ENABLED=false`) opt-in behind separate namespace-scoped read-only Roles.
- When `API_KEY` is configured, all endpoints except `/health`, `/ready`, and CORS `OPTIONS` require `X-API-Key` verified with constant-time comparison. `APP_ENV=production` fails closed without `API_KEY`.
- In-memory sliding-window rate limiting (`RATE_LIMIT_ENABLED=true`) and persistent SQLite `security_audit_events` (`GET /audit/security`) are built in.
- `GET /containers/{container_id}/logs` (and opt-in `GET /providers/kubernetes/logs`) caps `tail` at 300 lines / 20 KB and applies pattern-based secret redaction.
- Secret redaction is pattern-based rather than exhaustive. Treat AI output as a hypothesis requiring human approval for remediation.
