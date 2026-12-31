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
- **Capability honesty:** Declares `resource_inventory`, `resource_lookup`,
  `diagnostics`, and `events` only. Intentionally omits `metrics`
  (`metrics-server` CPU/memory usage is NOT collected), `logs`, and
  `followup_evidence`. `get_metrics` returns declared requests/limits, restart
  counts, replica counts, and node allocatable/capacity with `cpu_percent`,
  `memory_usage_bytes`, and `memory_percent` set to `null`.
- **Evidence coverage:** `build_kubernetes_evidence_inventory` emits
  `inspection`, `kubernetes_event`, and an explicit `unavailable` `metric`
  entry; `build_evidence_coverage(..., provider="kubernetes")` marks
  `docker_event` as `not_applicable` and `metric`/`log` as `not_supported` when
  omitted from `provider_capabilities`.
- **API routes:** `GET /providers/kubernetes/{pods,deployments,nodes,events,resources,diagnostics,metrics}`
  (protected by `API_KEY` middleware; return `503` when disabled).

**Live local/CI validation (Phase 9C, 2026-12-31):** Validated against a
disposable single-node `k3d` (`v5.8.3`, SHA-256 verified, `traefik`/`servicelb`/
`metrics-server` disabled) cluster in GitHub Actions workflow
[k8s-live-validation.yml](../../.github/workflows/k8s-live-validation.yml)
(run #1, commit `4307dec`, job `164103171804`, all steps `success` including
`always()` teardown) using [validate_k8s_live.py](../scripts/validate_k8s_live.py)
and a namespace-scoped read-only ServiceAccount (`pods`/`events` `get`/`list`/`watch`
only; `create pods` and `get secrets` denied).

**Deliberately not yet built / unverified:** `metrics-server` live CPU/memory
usage collection, Kubernetes pod log collection, follow-up evidence integration,
cluster-scoped node RBAC live validation, AWS/EKS or production cluster
validation, and AWS connector implementation (AWS remains a disabled
placeholder). **Residual limits:** single-node SQLite persistence, shared API
key without RBAC/OIDC, no cross-provider incident correlation yet, and Docker
`name_fallback` cannot distinguish a recreated unnamed/unlabeled container whose
name was reused by an unrelated workload.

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
