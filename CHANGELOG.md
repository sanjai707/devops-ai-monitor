# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- **Docker & Compose hardening**: Read-only `tecnativa/docker-socket-proxy:0.3.0` on an internal `docker-proxy` network (`POST=0`, mutating endpoints blocked), Linux `extra_hosts: host.docker.internal:host-gateway`, forwarded env vars across `compose.yaml` and `compose.production.yaml`, `no-new-privileges:true`, and `cap_drop: [ALL]` on API and dashboard services.
- **API protection & observability**: Stdlib `SlidingWindowRateLimiter` (default, expensive, and auth-failure tiers returning `429` + `Retry-After`; `/health` and `/ready` exempt; keyed by client IP + SHA-256 key fingerprint), SQLite `security_audit_events` table (schema `user_version` 9) with bounded retention and protected `GET /audit/security`, and protected low-cardinality Prometheus `GET /metrics`.
- **Reliability**: `/ready` readiness endpoint (checks production auth config and SQLite connectivity), `X-Request-ID` correlation, standard security response headers, structured JSON logging with secret redaction, consistent JSON error responses (`detail`, `error`, `request_id`), and strict `container_id` validation.
- **Prompt-injection defence**: Pre-model clause-level filtering (`[INJECTION_FILTERED]`) preserving legitimate error text, explicit untrusted-data boundary markers, and post-model omission of echoed injected claims unless independently supported by structured evidence.
- **Optional read-only Kubernetes provider**: `providers/kubernetes_provider.py` (`GET`-only REST calls for pods, deployments, nodes, and redacted events) behind `KUBERNETES_ENABLED=false`, plus protected read-only `/providers/kubernetes/*` routes. Verified with mocked unit tests (not yet tested against a live cluster).
- **Enterprise repo docs**: Root `README.md`, `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `RELEASE.md`, expanded `.env.example`, and updated `.gitignore`.
- **Supply-chain & release engineering**: `.github/dependabot.yml`, CI secret scanning (`gitleaks`), dependency audits (`pip-audit`, `npm audit`), container vulnerability scan (`Trivy`), SPDX JSON SBOM generation, and tag-triggered draft release workflow (`.github/workflows/release.yml`).
- **UI accessibility polish**: Visible `:focus-visible` outlines, `prefers-reduced-motion` support, ARIA labels, `aria-busy`/`aria-current`/`aria-pressed`, `role="alert"`/`role="status"`, table `scope="col"`, and clearer empty states.

### Changed
- **Backend & dashboard Dockerfiles**: Copy all top-level backend `*.py` modules (fixing missing engine imports such as `evidence_engine.py`, `confidence_engine.py`, `recommendation_engine.py`, `response_composer.py`), run both images as non-root `appuser` pinned to UID/GID `10001:10001` for `monitor-data` compatibility, and include `HEALTHCHECK`.
- **API authentication**: Constant-time `hmac.compare_digest` `X-API-Key` enforcement extended to sensitive `GET` routes and container logs; `APP_ENV=production` fails closed without `API_KEY`.
- **Container logs endpoint**: `GET /containers/{container_id}/logs` caps `tail` at `300` lines / `20,000` bytes and applies enhanced pattern-based secret redaction.
- **CI workflow**: Triggers on `master`, `integrate/production-platform`, `improve/incident-evaluation-reliability`, `feat/**`, PRs, and manual dispatch; uses Python `3.12`; validates all three Compose configs; builds both Docker images; and runs backend container import + `/health`/`/ready` smoke tests.

### Security
- Enhanced `redact_log_secrets` to cover `Authorization:` headers, generalized URL credentials, `X-API-Key`, and common token prefixes (`sk-`, `gh[pousr]_`, `xox[baprs]-`).
- Sanitized `/health` dependency error strings and `/metrics` / `audit` payloads to prevent leaking credentials or internal paths.

## [0.4.0] - 2026-11-26

### Added
- FastAPI Docker monitoring service, 10-second polling engine, Docker event collector, and SQLite incident persistence.
- Evidence-grounded investigation pipeline (`evidence_engine.py`, `confidence_engine.py`, `recommendation_engine.py`, `response_composer.py`) with staged human-approved read-only follow-ups.
- React + Vite + TypeScript NOC dashboard with `serve.py` reverse proxy.
- Optional OpenTelemetry + Prometheus + Grafana profile (`--profile telemetry`).
- Unified infrastructure provider foundation (`providers/base.py`, `providers/docker_provider.py`).
