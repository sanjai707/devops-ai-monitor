# Security Policy

## Reporting a Vulnerability

Please do **not** open a public GitHub issue for security vulnerabilities. Report suspected issues privately to the repository maintainer with:

- Affected component, endpoint, or file
- Steps to reproduce or minimal proof of concept
- Potential impact and any suggested mitigation

## Supported Scope

Security hardening applies to the current `integrate/production-platform` branch and active hardening branches.

## Implemented Controls

- **Fail-closed production auth:** Setting `APP_ENV=production` without `API_KEY` raises a startup error and returns `503` on protected routes.
- **Constant-time API-key enforcement:** When `API_KEY` is set, all endpoints except `/health`, `/ready`, and CORS `OPTIONS` (including sensitive GET routes and container logs) require a matching `X-API-Key` checked with `hmac.compare_digest`.
- **Log bounds & redaction:** `GET /containers/{container_id}/logs` validates `container_id`, caps `tail` to 300 lines and output to 20 KB, and runs pattern-based secret redaction before returning output.
- **Reduced Docker socket exposure:** Both Compose files isolate `/var/run/docker.sock:ro` inside `tecnativa/docker-socket-proxy:0.3.0` on an internal-only network (`docker-proxy`) with `CONTAINERS=1`, `EVENTS=1`, `INFO=1`, `PING=1`, `VERSION=1`, and `POST=0` (all mutating and unrelated endpoints denied).
- **Container hardening:** Both backend and dashboard images run as non-root `appuser` (pinned UID/GID `10001:10001`, compatible with existing and fresh `monitor-data` volumes) with `HEALTHCHECK`, `security_opt: [no-new-privileges:true]`, and `cap_drop: [ALL]` in Compose.
- **HTTP & log hygiene:** Responses include `X-Request-ID`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and `Cache-Control: no-store`. Structured JSON logs redact known secret patterns, and unhandled exceptions return generic `500` JSON errors.
- **Rate limiting:** In-memory sliding-window limiter throttles standard routes, expensive AI/evaluation routes, and repeated auth failures (`429` + `Retry-After`) keyed by client IP + truncated SHA-256 API-key fingerprint (never raw key); `/health` and `/ready` are exempt.
- **Security audit trail:** `security_audit_events` SQLite table records `auth_success`, `auth_failure`, `rate_limited`, and `mutation` metadata (timestamp, `request_id`, method, route template, status, client IP, key fingerprint — never secrets or bodies), pruned by `SECURITY_AUDIT_RETENTION_DAYS` (default `30`) and `SECURITY_AUDIT_MAX_ROWS` (default `50000`), readable via protected `GET /audit/security`.
- **Protected metrics:** `GET /metrics` exposes Prometheus-format counters, latency histogram, and investigation status gauge using low-cardinality route templates (never raw IDs or secrets).
- **Advisory-only remediation:** `REMEDIATION_DISABLED=true` by default; no state-changing Docker remediation endpoints exist.
- **Read-only Kubernetes provider (default off):** When `KUBERNETES_ENABLED=true`, `providers/kubernetes_provider.py` issues HTTP `GET` requests only (pods, deployments, nodes, redacted events), validates namespaces/names, verifies TLS by default, never parses kubeconfig files, and never logs or returns bearer tokens. Assign a strictly read-only RBAC ClusterRole/Role (`get`, `list` only).
- **Loopback defaults:** All Compose ports bind to `127.0.0.1`.

## Residual Risks & Honest Limitations

- **Shared API key is not user identity:** No login flow, RBAC, MFA, session management, or non-repudiable audit signatures exist.
- **Dashboard proxy trust model:** In `compose.yaml`, `BACKEND_API_KEY` forwards `API_KEY` server-side for localhost convenience; anyone able to reach port `3000` has authenticated proxy access to `/api/*`. In `compose.production.yaml`, `BACKEND_API_KEY` defaults to empty and must only be enabled behind external authentication and TLS.
- **Docker socket proxy trust boundary:** `CONTAINERS=1` prevents mutations (`POST=0`), but Docker Engine's container inspect endpoint still returns container metadata (which can include env vars) over the internal `docker-proxy` network. Application code never collects, persists, or sends container environment variables to Ollama, and `docker-socket-proxy` remains a high-privilege component.
- **Pattern-based redaction:** Secret redaction covers common token, key, header, URL credential, JWT, AWS key, and PEM patterns, but unknown formats or PII may still pass through.
- **No TLS termination or rate limiting:** Do not expose API, dashboard, or optional telemetry ports directly to untrusted networks.
- **Prompt injection:** Log and knowledge content are treated as untrusted data and validated deterministically, but local LLM resistance to adversarial prompts is not guaranteed.
