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

**Deliberately not yet built:** live Kubernetes normalized metrics/events/logs
collection and AWS connector implementation (Kubernetes remains default-off
read-only REST; AWS remains a disabled placeholder). **Residual limits:**
single-node SQLite persistence, shared API key without RBAC/OIDC, no cross-provider
incident correlation yet, and Docker `name_fallback` cannot distinguish a
recreated unnamed/unlabeled container whose name was reused by an unrelated workload.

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
