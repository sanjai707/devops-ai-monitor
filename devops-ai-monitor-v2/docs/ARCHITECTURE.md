# Architecture Baseline

## Runtime

- FastAPI application (`main.py`) exposes monitoring, incident, investigation, evidence, and operator-action APIs.
- `DockerMonitor` polls Docker every 10 seconds and creates incident records through `IncidentManager`.
- `DockerEventCollector` runs as a daemon thread, reconnecting to the Docker event stream with bounded backoff.
- `IncidentInvestigator` uses a single serialized worker thread and calls Ollama `qwen2.5:3b`.
- `IncidentDatabase` owns SQLite persistence in the `monitor-data` volume.
- React/Vite serves the NOC dashboard and accesses FastAPI through the same-origin `/api` proxy.

## Dependency boundaries

- Docker SDK is used by monitor, event collector, and investigation evidence collection.
- Ollama is called only from the investigation/analyze path.
- SQLite is the local persistence and initial knowledge/telemetry store.
- The frontend has no monitoring or incident-detection logic.

## Provider contract & stable identity (Phase 9A)

`providers/base.py` defines the shared `InfrastructureProvider` contract (`status`,
`health`, `list_resources`, `get_resource`, `collect_diagnostics`, `get_metrics`,
`get_events`, `get_logs`), capability flags (`ProviderCapability`), typed
`ProviderOperationError`, and `StableResourceIdentity` (`build_stable_resource_identity`).

Identity precedence (scoped by `organization_id`, `environment_id`, `provider`,
`kind`, and optional `cluster_id`/`account_id`, hashed into a collision-safe
`stable_key`):

1. `label`: explicit `devops-ai-monitor.resource-key` or compose/k8s app labels
   (includes replica/container-number so scaled peers never silently merge).
2. `name_fallback`: non-empty display name distinct from provider-native ID.
3. `native_id`: provider-native ID fallback when no label or distinct name exists.

`DockerProvider` (`providers/docker_provider.py`) implements the full contract
with behavior parity to the existing API endpoints; `main.py` reuses its snapshot
and identity helpers directly. `evidence_coverage.py` accepts
`provider_capabilities` and distinguishes `not_supported` (capability omitted by
provider) from `unavailable` (supported capability with no collected data).

Pre-9A SQLite rows in `incidents` and `investigations` are enriched additively
at read time (`provider: "docker"`, `resource_identity`) with no schema migration
(`PRAGMA user_version` stays `9`).

## Kubernetes normalised slice (Phase 9B)

`KubernetesProvider` (`providers/kubernetes_provider.py`) implements the Phase 9A
`InfrastructureProvider` contract as a default-disabled, strictly read-only slice:

- **Read-only enforcement:** `_get_json` enforces an exact HTTP `GET` path allowlist
  (`/version`, pods, deployments, nodes, events) and blocks `/secrets`, `/configmaps`,
  `/exec`, `/portforward`, `/log`, and any unknown endpoint. Container `env`,
  `envFrom`, `imagePullSecrets`, and `metadata.annotations` are never collected.
  Configuration uses env vars (`KUBERNETES_ENABLED`, `KUBERNETES_API_SERVER`,
  `KUBERNETES_BEARER_TOKEN`/`KUBERNETES_BEARER_TOKEN_FILE`, `KUBERNETES_VERIFY_TLS`,
  `KUBERNETES_CLUSTER_ID` or `KUBERNETES_CONTEXT`, `KUBERNETES_NAMESPACE`);
  kubeconfig files are never read.
- **Identity:** `StableResourceIdentity` scopes by `organization_id`,
  `environment_id`, `provider="kubernetes"`, `cluster_id`, `namespace` (for
  namespaced kinds), and `kind`. Uses object `uid` as `native_id` when present,
  with deterministic `{namespace}/{name}` (or `{name}` for nodes) fallback
  (`uid_fallback=true`). App labels include `resource_name` so scaled peer pods
  never silently merge.
- **Capability honesty:** Base slice declares `resource_inventory`,
  `resource_lookup`, `diagnostics`, and `events` only. Live `metrics-server`
  `PodMetrics` (`KUBERNETES_METRICS_ENABLED=true`, default `false`) and bounded
  redacted pod logs (`KUBERNETES_LOGS_ENABLED=true`, default `false`) are
  opt-in; their API paths are blocked at the allowlist layer (`403`) unless
  explicitly enabled. When metrics are disabled or absent/forbidden/unreachable,
  `get_metrics` returns declared requests/limits, restart counts, replica
  counts, and node allocatable/capacity with `cpu_percent`,
  `memory_usage_bytes`, and `memory_percent` set to `null`. When logs are
  enabled, `get_logs` enforces `tail<=300`, `max_bytes<=20_000`, trailing
  `100_000`-byte raw cap, and `redact_log_secrets` before final truncation,
  returning `truncated=true` whenever capped.
- **Evidence coverage:** `build_kubernetes_evidence_inventory` emits
  `inspection`, `kubernetes_event`, `metric` (`collected`/`stale`/`unavailable`
  honestly), and optional `log` (`collected`/`partial`/`unavailable`);
  `build_evidence_coverage(..., provider="kubernetes")` marks `docker_event` as
  `not_applicable` and disabled capabilities as `not_supported`.
- **RBAC (namespace-scoped, read-only, separate Roles):**
  - Base Role: `""` / `pods`, `events` — `get`, `list`, `watch`.
  - Metrics Role (optional): `metrics.k8s.io` / `pods` — `get`, `list`.
  - Logs Role (optional): `""` / `pods/log` — `get`.
- **API routes:** `GET /providers/kubernetes/{pods,deployments,nodes,events,resources,diagnostics,metrics,logs}`
  (protected by `API_KEY` middleware; disabled provider returns `503`, disabled
  logs returns `501`).

**Live local/CI validation (Phase 9C/9D, 2026-12-31):** Validated against a
disposable single-node `k3d` (`v5.8.3`, SHA-256 verified, `traefik`/`servicelb`
disabled, `metrics-server` enabled in 9D) cluster in GitHub Actions workflow
[k8s-live-validation.yml](../../.github/workflows/k8s-live-validation.yml)
(9C run #1 on `4307dec`; 9D run #4 on `32e5c64`, job `164114373735`, all steps
`success` including `always()` teardown) using
[validate_k8s_live.py](../scripts/validate_k8s_live.py) and separate
namespace-scoped read-only Roles (`create pods`, `get secrets`, and `get nodes`
all verified `no`). Live run #3 caught a real `pods/log` HTTP `406` from bare
`Accept: text/plain`, fixed in `32e5c64` with a regression test.

**Deliberately not yet built / unverified:** cluster-scoped node metrics
(`metrics.k8s.io/nodes`), deployment-aggregated PodMetrics, follow-up evidence
integration, AWS/EKS or production cluster validation, and AWS connector
implementation (AWS remains a disabled placeholder). **Residual limits:**
single-node SQLite persistence, shared API key without RBAC/OIDC, no
cross-provider incident correlation yet, and Docker `name_fallback` cannot
distinguish a recreated unnamed/unlabeled container whose name was reused by an
unrelated workload.

## Baseline state

- Docker Desktop and both Compose services were not available at the start of the quality gate.
- Docker Desktop was restarted successfully.
- Compose configuration, health, container, incident, monitor, investigation, evidence, and dashboard proxy APIs are now responding.
- Baseline unit discovery found an SQLite connection-cleanup defect on Windows, which is being corrected in the database compatibility layer.

## Preservation rules

- Existing API fields and endpoints remain available.
- Existing incident and investigation records remain in SQLite.
- Ollama model remains `qwen2.5:3b`.
- Remediation is advisory only until a separately approved allowlisted implementation exists.
