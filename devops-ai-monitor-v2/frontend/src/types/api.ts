export type ServiceState = {
  connected: boolean
  error?: string | null
  url?: string
  model?: string
}

export type HealthResponse = {
  api: string
  docker: ServiceState
  ollama: ServiceState
}

export type Container = {
  id: string
  name: string
  image: string
  status: string
}

export type ContainerDiagnostics = {
  id: string
  name: string
  image: string
  status: string
  running: boolean
  paused: boolean
  restarting: boolean
  health_status: string | null
  health_failing_streak: number
  exit_code: number | null
  oom_killed: boolean
  restart_count: number
  restart_policy: string | null
  started_at: string | null
  finished_at: string | null
  error: string | null
}

export type ContainerMetrics = {
  id: string
  name: string
  cpu_percent: number
  memory_usage_bytes: number
  memory_limit_bytes: number
  memory_percent: number
  network_rx_bytes: number
  network_tx_bytes: number
  network_interfaces: string[]
}

export type MonitorStatus = {
  running: boolean
  poll_interval_seconds: number
  poll_count: number
  last_poll_at: string | null
  last_error: string | null
  containers_observed: number
}

export type IncidentStatus =
  | 'open'
  | 'acknowledged'
  | 'investigating'
  | 'resolved'
  | 'reopened'
  | 'suppressed'
export type Severity = 'critical' | 'warning' | 'info' | string

export type Incident = {
  id: number
  fingerprint: string
  container_id: string
  container_name: string
  type: string
  severity: Severity
  title: string
  status: IncidentStatus
  evidence: Record<string, unknown>
  created_at: string
  updated_at: string
  acknowledged_at: string | null
  resolved_at: string | null
  first_seen_at?: string
  last_seen_at?: string
  event_count?: number
}

export type EvidenceCoverageState =
  | 'collected'
  | 'partial'
  | 'stale'
  | 'unavailable'
  | 'not_applicable'

export type EvidenceCoverageSource = {
  source_type: string
  state: EvidenceCoverageState | string
  collected_count: number
  expected_count: number | null
  latest_event_timestamp: string | null
  latest_collection_timestamp: string | null
  age_seconds: number | null
  freshness_status: string
  truncated: boolean
  reason: string | null
}

export type ContextCompactionOmission = {
  source_type: string
  count: number
  evidence_ids: string[]
  reason: string
}

export type ContextCompaction = {
  schema_version: string
  deterministic: boolean
  token_estimator: string
  total_token_budget: number
  estimated_tokens_before: number
  estimated_tokens_after: number
  chars_before: number
  chars_after: number
  tokens_saved: number
  reduction_percent: number
  budget_exceeded_by_required: boolean
  never_dropped_tiers: string[]
  deduplicated_counts: Record<string, number>
  metric_buckets_created: number
  metric_samples_summarized: number
  retained_evidence_ids: string[]
  omitted_count: number
  omitted_evidence: ContextCompactionOmission[]
}

export type EvidenceCoverage = {
  schema_version: string
  overall_state: EvidenceCoverageState | string
  applicable_sources: number
  collected_sources: number
  partial_sources: number
  stale_sources: number
  unavailable_sources: number
  not_applicable_sources: number
  coverage_ratio: number | null
  window?: { start: string | null; end: string | null } | null
  evaluated_at: string
  note: string
  sources: EvidenceCoverageSource[]
}

export type InvestigationTelemetry = {
  schema_version: string
  prompt_version: string
  model_name: string | null
  attempt: number
  retry_count: number
  outcome: 'completed' | 'failed' | 'retrying' | string
  error_category: string | null
  queue_wait_ms: number | null
  evidence_collection_ms: number | null
  inference_duration_ms: number | null
  ollama_total_duration_ms?: number | null
  ollama_eval_duration_ms?: number | null
  total_duration_ms: number | null
  prompt_tokens: number | null
  eval_tokens: number | null
  total_tokens: number | null
  recorded_at: string
}

export type InvestigationTelemetrySummary = {
  sample_count: number
  completed_count: number
  failed_count: number
  retrying_count: number
  token_samples: number
  total_prompt_tokens: number
  total_eval_tokens: number
  avg_inference_duration_ms: number | null
  avg_queue_wait_ms: number | null
  retry_count: number
  error_counts: Record<string, number>
  prompt_version: string | null
  schema_version: string | null
}

export type InvestigationResult = {
  summary?: string
  root_cause?: string
  confidence?: 'low' | 'medium' | 'high' | string
  confirmed_facts?: string[]
  hypotheses?: string[]
  evidence?: string[]
  missing_information?: string[]
  recommended_checks?: string[]
  suggested_remediation?: string[]
  requires_human_approval?: boolean
  what_happened?: string
  what_changed?: string
  confidence_explanation?: string
  fact_confidence?: 'low' | 'medium' | 'high' | string
  fact_confidence_explanation?: string
  evidence_facts?: Array<{
    evidence_id: string
    source_type: string
    field: string
    value: string | number | boolean
  }>
  operator_context?: Array<{
    evidence_id: string
    source: string | null
    action: string | null
    result: string | null
    context: string | null
    event_timestamp: string | null
    verification_status: 'unverified_operator_annotation' | string
  }>
  investigation_quality?: {
    fact_confidence: string
    fact_confidence_explanation: string
    root_cause_confidence: string
    root_cause_confidence_explanation: string
    verified_fact_count: number
    probable_explanation_count: number
    evidence_fact_count: number
    composer: string
  }
  evidence_coverage?: EvidenceCoverage | null
  context_compaction?: ContextCompaction | null
  telemetry?: InvestigationTelemetry | null
  findings?: InvestigationFinding[]
  contradictory_evidence?: Array<{ claim: string; evidence_ids: string[] }>
  evidence_inventory?: InvestigationEvidence[]
  timeline?: Array<{
    timestamp: string
    evidence_id: string
    source_type: string
    description: string
    relation_to_incident?: 'before' | 'at' | 'after' | 'unknown' | string
  }>
  read_only_checks?: InvestigationRecommendation[]
  corrective_actions?: InvestigationRecommendation[]
}

export type InvestigationFinding = {
  claim: string
  classification: 'confirmed_fact' | 'probable_explanation' | 'hypothesis' | 'unknown' | string
  supporting_evidence_ids: string[]
  contradictory_evidence_ids: string[]
}

export type InvestigationEvidence = {
  id: string
  source_type: string
  container_id: string | null
  event_timestamp: string | null
  collection_timestamp: string
  payload: Record<string, unknown>
  status: 'collected' | 'unavailable' | 'failed' | 'incomplete' | string
  reliability: string
  limitations: string[]
}

export type FollowupActionId = 'docker.container-events' | 'docker.container-logs'

export type InvestigationFollowup = {
  id: number
  incident_id: number
  source_investigation_id: number
  reassessment_investigation_id: number | null
  container_id: string
  action_id: FollowupActionId
  status: 'collecting' | 'collected' | 'unavailable' | 'failed' | string
  approved_by: string
  approved_at: string
  collected_at: string | null
  time_window: Record<string, string | number>
  request: Record<string, unknown>
  result: Record<string, unknown> | null
  limitations: string[]
  error_details: string | null
}

export type InvestigationRecommendation = {
  description: string
  followup_action_id?: FollowupActionId | null
  reason: string
  evidence_ids: string[]
  expected_impact: string
  risk_level: 'low' | 'medium' | 'high' | 'unknown' | string
  required_approval: boolean
  verification_steps: string[]
  rollback_considerations: string
}

export type Investigation = {
  id: number
  incident_id: number
  status: 'pending' | 'processing' | 'completed' | 'failed' | string
  summary: string | null
  root_cause: string | null
  confidence: string | null
  structured_json: InvestigationResult | null
  model_name: string | null
  investigated_at: string | null
  error_details: string | null
  attempts: number
  created_at: string
  updated_at: string
  telemetry?: InvestigationTelemetry | null
  evidence_coverage?: EvidenceCoverage | null
  context_compaction?: ContextCompaction | null
}

export type InvestigationStatus = {
  running: boolean
  processing_investigation_id: number | null
  processing_incident_id: number | null
  last_error: string | null
  last_completed_at: string | null
  queue_depth: number
  investigations: Record<string, number>
  model: string
  prompt_version?: string
  schema_version?: string
  telemetry?: InvestigationTelemetrySummary | null
}

export type MetricPoint = {
  timestamp: number
  metrics: ContainerMetrics | null
}

export type PersistedMetricSample = {
  id: number
  container_id: string
  container_name: string
  observed_at: string
  cpu_percent: number | null
  memory_usage_bytes: number | null
  memory_limit_bytes: number | null
  memory_percent: number | null
  network_rx_bytes: number | null
  network_tx_bytes: number | null
  network_rx_rate_bytes_per_sec: number | null
  network_tx_rate_bytes_per_sec: number | null
  counter_reset: number
  running: number
  restart_count: number
  health_status: string | null
}

export type MetricRollupStats = {
  min: number
  max: number
  avg: number
  p95: number
  last: number
  sample_count: number
}

export type MetricGap = {
  from_timestamp: string
  to_timestamp: string
  elapsed_seconds: number
  expected_interval_seconds: number
  missed_samples_estimate: number
  rate_suppressed: boolean
}

export type MetricRollup = {
  schema_version: string
  window?: { start: string; end: string; minutes?: number } | null
  sample_count: number
  poll_interval_seconds: number
  gap_threshold_seconds: number
  first_sample_at: string | null
  last_sample_at: string | null
  metrics: {
    cpu_percent: MetricRollupStats | null
    memory_percent: MetricRollupStats | null
    network_rx_rate_bytes_per_sec: MetricRollupStats | null
    network_tx_rate_bytes_per_sec: MetricRollupStats | null
  }
  gaps: MetricGap[]
  gap_count: number
  counter_resets: number
  interpolation: string
}

export type BaselineShadow = {
  schema_version: string
  method: string
  mode: string
  affects_alerting: boolean
  status: 'evaluated' | 'insufficient_history' | string
  sample_count: number
  latest_observed_at?: string | null
  min_samples_required: number
  fields: Record<string, {
    status: string
    baseline_sample_count?: number
    median?: number
    mad?: number
    latest?: number
    delta?: number
    modified_z?: number | null
    z_threshold?: number
    would_flag: boolean
  }>
  any_would_flag: boolean
}

export type FleetSnapshotResponse = {
  containers: Container[]
  diagnostics: Record<string, ContainerDiagnostics | null>
  metrics: Record<string, ContainerMetrics | null>
  errors: Record<string, string>
}

export type MetricHistoryResponse = {
  container_id: string
  window: { start: string; end: string; minutes: number }
  samples: PersistedMetricSample[]
  summary: {
    sample_count: number
    first_sample_at: string | null
    last_sample_at: string | null
    avg_cpu_percent: number | null
    max_cpu_percent: number | null
    avg_memory_percent: number | null
    max_memory_percent: number | null
    max_restart_count: number | null
    counter_resets: number
  }
  rollup?: MetricRollup | null
  baseline_shadow?: BaselineShadow | null
}

export type KnowledgeRecord = {
  id: number
  title: string
  content: string
  category: string
  source: string
  incident_id: number | null
  verification_status: string
  approval_status: 'proposed' | 'pending_review' | 'approved' | 'rejected' | 'deprecated' | string
  confidence: string
  version: number
  tags: string[]
  created_at: string
  updated_at: string
}

export type InvestigationFeedback = {
  incident_id: number | null
  investigation_id: number | null
  original_query: string
  model_response: Record<string, unknown>
  model_version: string
  prompt_version: string
  retrieved_knowledge_ids: number[]
  feedback_type: string
  user_correction: string | null
  occurred_at: string
  review_status: string
  proposed_knowledge_id: number | null
}
