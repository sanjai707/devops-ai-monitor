# Local End-to-End Test & Audit Report — DevOps AI Monitor

**Repository:** `https://github.com/sanjai707/devops-ai-monitor.git`  
**Branch tested:** `origin/hardening/provider-integration-readiness` (`56641db`) via `test/local-e2e-verification`  
**Test date:** 2026-12-17 / 2026-12-18 (IST)  
**Environment:** Windows, Python 3.14.0, Node v24.12.0, Docker Engine 29.3.1 (Linux containers), Ollama 0.40.22 (`qwen2.5:3b` on GPU)

---

## 1. Executive Summary

| Area | Result | Notes |
|---|---|---|
| Backend compile & unit suite | **PASS (81/81)** | `python -m compileall -q .` + all 9 test modules passed |
| Deterministic validator evaluation | **PASS (30/30)** | `evaluate_validator.py` + `POST /evaluation/run` both 30/30 (`pass_rate: 1.0`) |
| Frontend typecheck & Vite build | **PASS** | `tsc -b` + `vite build` succeeded cleanly (`0` npm audit vulnerabilities) |
| Playwright browser test (mocked API) | **PASS (1/1)** | Passed in 14.9s with `--reporter=list` (initial run with `html` reporter timed out at 30.8s) |
| Unmodified Docker image boot | **FAIL (Blocker)** | Crashed on boot: `ModuleNotFoundError: No module named 'confidence_engine'` |
| Docker Compose live stack (after `Dockerfile` fix) | **PASS** | Both `devops-ai-monitor` (`:8000`) & `dashboard` (`:3000`) started healthy |
| Live Playwright smoke test (unmocked dashboard) | **PASS** | Desktop (`1280x800`) & mobile (`390x844`): 0 console errors, 0 page errors, 0 5xx responses, no overflow |
| Live failure scenarios, incident lifecycle & follow-up | **PASS** | Detected unhealthy & stopped test containers; `ack`, `comment`, `resolve`, `reopen`, `suppress`, follow-up approval & 7 audit entries verified |
| Live Ollama (`qwen2.5:3b`) inference | **PASS (with concurrency note)** | `evaluate_ollama.py` completed 5/5 (avg 41.2s); solo `/analyze` succeeded (200); concurrent `/analyze` + `evaluate_ollama.py` timed out at 180s |
| SQLite hot backup & integrity check | **PASS** | `sqlite3.Connection.backup()` + `PRAGMA integrity_check` returned `ok` |
| Production Compose config validation | **PASS** | `docker compose -f compose.production.yaml config --quiet` passed |
| Telemetry Compose stack (`--profile telemetry`) | **BLOCKED (Network/CDN)** | `config --quiet` & `GET /telemetry/status` passed; Docker Hub blob downloads (`cloudfront.docker.com`) dropped with `EOF` |

---

## 2. Blocker Fixed on `test/local-e2e-verification`

**File modified:** `devops-ai-monitor-v2/Dockerfile` (line 10)

On `origin/hardening/provider-integration-readiness`, `ai_investigator.py` imports `confidence_engine`, `evidence_engine`, `recommendation_engine`, and `response_composer`, but `Dockerfile` did not copy them into `/app`. Running the unmodified image failed immediately:

```text
File "/app/ai_investigator.py", line 11, in <module>
  from confidence_engine import calculate_confidence
ModuleNotFoundError: No module named 'confidence_engine'
```

Adding `confidence_engine.py evidence_engine.py recommendation_engine.py response_composer.py` to the `COPY` line resolved container startup.

---

## 3. Detailed Test Execution Results

### 3.1 Backend Unit, Evaluation & Static Checks
- `python -m compileall -q .` -> **Exit 0**
- `python -m unittest discover -s tests -p "test_*.py" -v` -> **81 tests passed in 2.11s** (FastAPI emits a `DeprecationWarning` on Python 3.14 for `asyncio.iscoroutinefunction`).
- `python scripts/evaluate_validator.py` -> **30/30 passed** (`evidence_reference_accuracy: 0.931`, `unsupported_claim_rate: 0.1429`, `dataset_version: 3.0.0`).
- `POST /evaluation/run` on live backend -> **HTTP 200**, `total: 30`, `passed: 30`.

### 3.2 Frontend & Browser Verification
- `npm.cmd ci` -> 126 packages installed, `0 vulnerabilities` (`npm.ps1` is blocked by Windows ExecutionPolicy; `npm.cmd` and `npx.cmd` work).
- `npm.cmd run typecheck` -> **Exit 0**
- `npm.cmd run build` -> **Exit 0** (`dist/` built in 5.03s).
- `npx.cmd playwright test --reporter=list` -> **1/1 passed** (`e2e/dashboard.spec.ts`, 14.9s).
- Live unmocked Playwright check against `http://127.0.0.1:3000/`:
  - Rendered `"DevOps AI Monitor"` and live container rows (`devops-ai-monitor`).
  - `overflowDesktop: false` (`1280x800`), `overflowMobile: false` (`390x844`).
  - `consoleErrors: []`, `pageErrors: []`, `failedRequests: []`.

### 3.3 Live Docker Compose, Scenarios & Incident Lifecycle
- `GET http://127.0.0.1:8000/health` and `GET http://127.0.0.1:3000/api/health` -> `api: "ok"`, `docker.connected: true`, `ollama.connected: true` (`qwen2.5:3b`).
- `GET /providers/status` -> `docker` `healthy` (`capabilities: ["resource_inventory", "resource_lookup"]`); `kubernetes` & `aws` `disabled`.
- `GET /providers/docker/resources` -> Listed 5 containers with `resource:v1:...` canonical IDs.
- `GET /monitor/status` -> `running: true`, `poll_interval_seconds: 10.0`, `last_error: null`, `containers_observed: 5`.
- `GET /evidence/status` -> `docker_events.running: true`, `connected: true`, `reconnects: 0`.
- Live failure scenarios (`busybox:1.36.1` disposable containers `qa-unhealthy-test` and `qa-secret-stop-test`, cleaned up afterward):
  - `DockerMonitor` opened `#49` (`container_unhealthy`, `critical`) and `#50` (`container_stopped`, `critical`).
  - Investigation `#62` for `#49` completed (`confidence: "low"`, `fact_confidence: "high"`, `root_cause: "Insufficient evidence to determine the root cause."`, proposed `docker.container-logs`).
  - `POST /incidents/49/investigation-followups` -> **HTTP 200**, `reassessment_queued: true`.
  - Lifecycle transitions `acknowledge` -> `comments` -> `resolve` -> `reopen` -> `suppress` all returned **HTTP 200** with **7** `incident_audit` rows.

### 3.4 Live Ollama (`qwen2.5:3b`) Evaluation & `/analyze`
- `python scripts/evaluate_ollama.py --model qwen2.5:3b --max-cases 5`: **5/5 completed, 0 failed**, average inference latency `41.18s`.
- `POST /analyze` (`container_id: "jenkins"`, `tail: 50`) when Ollama was idle -> **HTTP 200** in `<18s`, `logs_redacted: true`, `diagnostics_redacted: true`, `container_environment_collected: false`.
- `POST /analyze` while `evaluate_ollama.py` was concurrently saturating Ollama -> **HTTP 502** (`"Ollama request failed: timed out"` at 180s).

### 3.5 SQLite Backup & Telemetry
- Online SQLite backup inside running container (`sqlite3.connect('/data/incidents.db').backup(...)`) + `PRAGMA integrity_check` -> **`ok`**.
- `.ps1` scripts (`scripts/backup-sqlite.ps1`, `scripts/run-docker-scenarios.ps1`, etc.) are blocked by Windows default PowerShell ExecutionPolicy when invoked directly.
- `docker compose --profile telemetry config --quiet` -> **Exit 0**; `GET /telemetry/status` -> `{"enabled":false,...}`. Starting `--profile telemetry` failed during Docker Hub image pulls (`otel/opentelemetry-collector-contrib:0.165.0`, `prom/prometheus:v3.16.0`, `grafana/grafana:13.3.1`) due to `production.cloudfront.docker.com` returning `EOF`.

---

## 4. Bugs & Security Gaps Confirmed During Testing

1. **Critical — `Dockerfile` omits 4 required modules (`confidence_engine.py`, `evidence_engine.py`, `recommendation_engine.py`, `response_composer.py`):** Verified by boot failure (`ModuleNotFoundError`). CI only runs `docker compose config --quiet`, not `docker compose build`.
2. **High (Security) — `GET /containers/{id}/logs` leaks unredacted secrets:** Verified live using a container logging `Authorization: Bearer fake-qa-token-12345 password=qa_secret_pw`; `GET /containers/{id}/logs` returned both secrets verbatim, unlike `POST /analyze` and `followup_collector.py`.
3. **High (API Contract) — `GET /containers/{container_id}/metric-history` fails when given a container name:** Verified live: `GET /containers/devops-ai-monitor/metric-history?minutes=15` returned `0` samples, while querying by container ID returned `22` samples, because `monitor.py` stores the full container ID while `metric-history` queries SQLite directly without resolving container names like `/diagnostics` and `/metrics` do.
4. **High (Provider Contract) — `/providers/{name}/resources/{id}` ignores `ProviderOperationError`:** Verified via `TestClient`: calling `GET /providers/dummy/resources/x` on a registered `InfrastructureProvider` without `get_resource` implemented returned **HTTP `503`** instead of **`501`** (`ProviderOperationError.status_code`), and `main.py` catches `docker.errors.NotFound` directly instead of provider-neutral errors.
5. **Medium (Functional) — Knowledge search misses multi-word investigator queries:** Verified live: after approving `"OOM Check Runbook"`, `GET /knowledge/search?q=OOM` returned `1` hit, whereas an investigator-style multi-word query (`"OOM Check Runbook memory_usage app"`) returned `0` hits because `database.search_knowledge` uses `LIKE '%<entire_string>%'`.
6. **Medium (Security) — `API_KEY` middleware leaves `GET` routes open & uses `!=`:** Verified via `TestClient`: with `API_KEY` set, `GET /incidents` returned `200` and `GET /containers/x/logs` attempted Docker lookup (`404`) without `X-API-Key`; only `POST`/`PUT` and `/knowledge*` were gated.
7. **Medium (Proxy) — `frontend/serve.py` rejects `DELETE` / `PATCH` / `OPTIONS`:** Verified live: `DELETE /api/health` and `PATCH /api/health` through port `3000` returned `501` HTML error pages from `SimpleHTTPRequestHandler`.
8. **Medium (Performance) — Retention cleanup & synchronous polling/Ollama:** `_cleanup_evidence()` runs 3 `DELETE` queries on every single metric/event insert under the global `RLock`; `DockerMonitor._poll` calls `stats(stream=False)` sequentially; `POST /analyze` uses blocking `httpx.Client` and times out if Ollama is busy with background investigations.

---

## 5. Prioritized Upgrade Recommendations

1. **Fix `Dockerfile` & CI:** Copy the 4 missing modules in `Dockerfile`, add a module-completeness unit test (similar to `test_backend_image_copies_followup_collector_module`), and add `docker compose build` + `/health` smoke check to `.github/workflows/ci.yml`.
2. **Fix API & security regressions:**
   - Apply `redact_log_secrets` in `GET /containers/{id}/logs`.
   - Resolve container name -> ID (or match `container_name`) in `GET /containers/{id}/metric-history`.
   - Catch `ProviderOperationError` in `/providers/{name}/resources*` (`exc.status_code`) and translate `docker.errors.NotFound` inside `DockerProvider.get_resource()`.
   - Switch `database.search_knowledge` to SQLite **FTS5** or tokenized `OR` keyword/tag matching.
3. **Harden serving, auth & Docker access:**
   - Use `hmac.compare_digest` in `optional_api_key_middleware` and optionally protect sensitive `GET` routes (`/containers/*/logs`, `/incidents*`, `/feedback*`).
   - Replace `frontend/serve.py` + host-built `dist/` with a multi-stage `node:22-alpine` -> `nginx:alpine` (or `caddy:alpine`) image, and add non-root `USER` to both Dockerfiles.
   - Use `tecnativa/docker-socket-proxy` (`POST=0`) instead of mounting `/var/run/docker.sock` directly into the API container.
4. **Scale & UX improvements:**
   - Move `_cleanup_evidence()` off the write hot path to a periodic timer; run `PRAGMA journal_mode = WAL` once in `initialize()`.
   - Parallelize `container.stats(stream=False)` in `DockerMonitor._poll` and add a batched `GET /containers/overview` endpoint for the dashboard.
   - Make `POST /analyze` `async` (`httpx.AsyncClient`) and document Windows `.ps1` / `npm.cmd` usage in `README.md`.
5. **Git branch consolidation:** Merge `hardening/provider-integration-readiness` (plus the `Dockerfile` fix) to `master` and rebase `feature/kubernetes-adapter-scaffold` on top.
