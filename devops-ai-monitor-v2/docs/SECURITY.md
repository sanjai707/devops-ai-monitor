# Security Baseline

## Current controls

- API and dashboard ports are bound to `127.0.0.1`.
- Docker socket access is mounted read-only in application intent, though Docker socket mount permissions must remain restricted.
- Ollama is local and no model beyond `qwen2.5:3b` is introduced.
- Container logs and Docker state strings are redacted for known secret patterns before AI prompts.
- Environment variable values are not included in investigation evidence.
- The direct `/analyze` path redacts known secret patterns from both Docker diagnostics and logs before constructing the Ollama prompt, caps the input at 300 lines / 20 KB, and returns a summary of the categories and limits sent without returning raw logs.
- Investigation remediation is advisory and never executed by the dashboard.
- API-key middleware requires `X-API-Key` (constant-time `hmac.compare_digest`) for all endpoints except `/health`, `/ready`, and CORS `OPTIONS` when `API_KEY` is configured, including sensitive GET routes and container logs. Production mode (`APP_ENV=production`) fails closed without `API_KEY`.
- `GET /containers/{container_id}/logs` validates `container_id`, caps `tail` at 300 lines / 20 KB, and applies pattern-based secret redaction.
- Both Compose files isolate `/var/run/docker.sock:ro` inside `tecnativa/docker-socket-proxy:0.3.0` on an internal-only `docker-proxy` network (`CONTAINERS=1`, `EVENTS=1`, `INFO=1`, `PING=1`, `VERSION=1`, `POST=0`).
- Backend and dashboard containers run as non-root `appuser` (pinned UID/GID `10001:10001`) with `HEALTHCHECK`, `no-new-privileges:true`, and `cap_drop: [ALL]`.
- Untrusted logs, knowledge, and operator annotations are scanned pre-model to replace instruction-like clauses with `[INJECTION_FILTERED]` while preserving legitimate error text, delimited with explicit data-only boundaries, and checked post-model so echoed injected claims cannot enter confirmed findings or summaries.
- In-memory sliding-window rate limiting throttles standard routes, expensive routes, and repeated auth failures (`429` + `Retry-After`, `/health` and `/ready` exempt).
- Security audit events persist in SQLite (`security_audit_events`, bounded retention via `SECURITY_AUDIT_RETENTION_DAYS`/`SECURITY_AUDIT_MAX_ROWS`) without secrets or bodies, exposed through protected `GET /audit/security`. Protected `GET /metrics` exports low-cardinality Prometheus metrics.
- Structured JSON logs redact known secret patterns; responses include `X-Request-ID` and standard security headers (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Cache-Control: no-store`).
- CORS origins are restricted by `CORS_ALLOWED_ORIGINS`.
- Remediation execution is disabled by `REMEDIATION_DISABLED=true` by default.
- Investigation follow-up collection accepts only two server-side allowlisted read-only Docker API operations: bounded lifecycle events and bounded timestamped logs. It never accepts shell commands or state-changing Docker actions.
- Follow-up collection requires a separate dashboard/API approval for the exact action recommended by a completed investigation. The server binds it to the incident container and computes the timestamp window; the client cannot override either.
- Approval snapshots, operator label, time window, collection status, result, limitations and reassessment ID are persisted in SQLite. The operator label is self-reported and is not a verified human identity.
- Production Compose requires Ollama URL, CORS origins and API key variables.

## Remaining requirements

- Authentication and role-based authorization.
- CORS policy for production.
- Rate limiting and request-size controls.
- Secure secret injection and database backups.
- Non-root container execution where feasible.
- Explicit audit history for operator actions and remediation approvals.

## Independent audit status

IMPLEMENTED / TESTED:
- Optional API-key enforcement for mutations and knowledge routes.
- CORS origin allowlisting.
- Log, evidence and operator context secret redaction patterns.
- Remediation disabled by default and no infrastructure-changing endpoint.
- Read-only Docker socket mounts in both Compose profiles.
- Pydantic request bounds and FastAPI 400/404/401/503 error responses.
- Incident and knowledge audit/version records.

VERIFIED LIMITATIONS:
- API keys are not user identities and provide no RBAC or MFA.
- Dashboard and diagnostic GET endpoints remain readable unless network
  isolation and a surrounding reverse proxy protect them.
- No TLS termination is included; exposing ports publicly is prohibited.
- No rate limiting or request-size controls at the proxy/application layer.
- Docker socket access remains a privileged capability even when mounted
  read-only.
- Approved knowledge is untrusted supporting context and cannot execute
  remediation; prompt-injection fixtures are covered, but real-model resistance
  is not proven.
- Secret redaction is pattern-based and can miss unknown secret formats. The `/analyze` input summary reports that redaction was applied; it is not a guarantee that every sensitive value was detected.
- Audit history records application actions but does not establish real-user
  identity or approval signatures.

## Staged investigation follow-up controls

- Only `docker.container-events` and `docker.container-logs` are accepted.
- The server verifies that the selected action was recommended by the completed
  investigation and that its evidence references still exist in the collected
  evidence inventory.
- Collection is fixed to the incident's container. The time range is computed
  server-side and cannot exceed 15 minutes.
- Event output is capped at 100 records and uses an event/attribute allowlist.
  Log output is capped at 300 lines / 20 KB and uses pattern-based secret
  redaction. Unknown secret formats may still pass through.
- Collection output and its limitations are stored in SQLite and included in
  the next investigation's evidence inventory. Treat this database as
  operational data: protect backups and restrict volume access.
- The approval endpoint remains subject to the existing optional API-key
  middleware. A locally empty API key does not authenticate the operator.
  `approved_by` is a label supplied by the client, not an identity assertion,
  signature or non-repudiation control.
- The Docker socket remains a privileged host capability. This feature narrows
  application behavior but does not make the Docker API socket itself
  intrinsically read-only.
- Local QA verified an approved, bounded log collection and completed
  reassessment. Approval was sent through the API with the local profile's
  empty `API_KEY`; this verifies the allowlisted collection path, not operator
  authentication or the dashboard button's browser workflow.

- `GET /health` sanitizes dependency error strings; `GET /ready` verifies security configuration and SQLite connectivity.
- See the repository root [`SECURITY.md`](../../SECURITY.md) for the consolidated security policy and residual risk list.

## Runtime authentication audit

- Local Compose (`compose.yaml`): `API_KEY` defaults to empty for local development; setting `API_KEY` in `.env` enforces auth across protected GET/POST/PUT routes and forwards `BACKEND_API_KEY` server-side from the localhost-bound dashboard proxy.
- Production Compose (`compose.production.yaml`): sets `APP_ENV=production`, requires `API_KEY`, and fails closed at startup and in middleware if absent. `BACKEND_API_KEY` defaults to empty in production so unauthenticated callers cannot inherit credentials from the dashboard proxy.
- The browser has no credential login prompt, user identity session, MFA, or RBAC.

## OpenTelemetry local profile

- OTLP receiver ports are published only on loopback (127.0.0.1).
- Collector endpoints bind to the Compose network; do not expose ports 4317 or
  4318 to untrusted networks. This first local profile does not configure
  receiver authentication or TLS.
- FastAPI and HTTPX instrumentation are enabled only when `OTEL_ENABLED=true`.
  No request/response bodies or headers are captured; URL query values are redacted.
- Grafana and Prometheus are localhost-only. Change the default Grafana password
  in `.env` before starting the telemetry profile.
- Prometheus metrics are retained for 7 days in a dedicated named volume.
- Traces are debug-exported to Collector logs, not stored in a trace backend.