import { AlertTriangle, BrainCircuit, ClipboardCheck, Clock, FileSearch, Gauge, Layers, ListChecks, RotateCw, ShieldCheck } from 'lucide-react'
import { useEffect, useState } from 'react'
import type {
  ContextCompaction,
  EvidenceCoverage,
  Incident,
  Investigation,
  InvestigationRecommendation,
  InvestigationFollowup,
  InvestigationStatus,
  InvestigationTelemetry,
  FollowupActionId,
} from '../types/api'
import { formatDate } from '../utils/format'
import { StatusBadge } from './StatusBadge'

const COVERAGE_SOURCE_LABELS: Record<string, string> = {
  incident: 'Incident',
  inspection: 'Inspect',
  metric: 'Metrics',
  docker_event: 'Events',
  log: 'Logs',
  operator_action: 'Operator',
  knowledge: 'Knowledge',
}

function formatDurationMs(value: number | null | undefined): string {
  if (typeof value !== 'number' || !Number.isFinite(value) || value < 0) return 'n/a'
  if (value < 1000) return `${Math.round(value)}ms`
  return `${(value / 1000).toFixed(1)}s`
}

function formatAgeSeconds(value: number | null | undefined): string {
  if (typeof value !== 'number' || !Number.isFinite(value) || value < 0) return 'age n/a'
  if (value < 60) return `${Math.round(value)}s`
  if (value < 3600) return `${Math.round(value / 60)}m`
  return `${(value / 3600).toFixed(1)}h`
}

function formatTokenSummary(telemetry: InvestigationTelemetry): string {
  if (telemetry.prompt_tokens !== null && telemetry.eval_tokens !== null) {
    return `${telemetry.prompt_tokens.toLocaleString()} in · ${telemetry.eval_tokens.toLocaleString()} out`
  }
  if (telemetry.prompt_tokens !== null) return `${telemetry.prompt_tokens.toLocaleString()} in · out n/a`
  if (telemetry.eval_tokens !== null) return `in n/a · ${telemetry.eval_tokens.toLocaleString()} out`
  return 'tokens n/a'
}

function TelemetryStrip({ telemetry }: { telemetry: InvestigationTelemetry }) {
  return (
    <div className="telemetry-strip" aria-label="Investigation run telemetry">
      <span className="telemetry-strip-label"><Gauge size={13} aria-hidden="true" /> Run telemetry</span>
      <span className="telemetry-chip"><span>Inference</span><strong>{formatDurationMs(telemetry.inference_duration_ms)}</strong></span>
      <span className="telemetry-chip"><span>Queue wait</span><strong>{formatDurationMs(telemetry.queue_wait_ms)}</strong></span>
      <span className="telemetry-chip"><span>Tokens</span><strong>{formatTokenSummary(telemetry)}</strong></span>
      <span className="telemetry-chip"><span>Version</span><strong>{telemetry.prompt_version} · {telemetry.schema_version}</strong></span>
      {telemetry.retry_count > 0 && (
        <span className="telemetry-chip telemetry-chip-warn"><span>Retries</span><strong>{telemetry.retry_count} (attempt {telemetry.attempt})</strong></span>
      )}
      {telemetry.error_category && (
        <span className="telemetry-chip telemetry-chip-error"><span>Error</span><strong>{telemetry.error_category.replaceAll('_', ' ')}</strong></span>
      )}
      <span className="telemetry-privacy">No raw prompts/logs stored</span>
    </div>
  )
}

function EvidenceCoverageStrip({
  coverage,
  compaction,
}: {
  coverage: EvidenceCoverage
  compaction?: ContextCompaction | null
}) {
  const orderedSources = [...coverage.sources].sort((a, b) => {
    const aNa = a.state === 'not_applicable' ? 1 : 0
    const bNa = b.state === 'not_applicable' ? 1 : 0
    return aNa - bNa
  })
  const notableReasons = orderedSources.filter((src) => src.reason && src.state !== 'collected' && src.state !== 'not_applicable')
  const omissionSummary = compaction && compaction.omitted_evidence.length > 0
    ? compaction.omitted_evidence
      .map((entry) => `${COVERAGE_SOURCE_LABELS[entry.source_type] || entry.source_type}: ${entry.count}`)
      .join(', ')
    : null
  return (
    <section className="coverage-strip" aria-label="Evidence coverage">
      <div className="coverage-strip-header">
        <div className="coverage-strip-title">
          <Layers size={14} aria-hidden="true" />
          <strong>Evidence coverage</strong>
          <span className={`coverage-badge coverage-${coverage.overall_state}`}>
            {coverage.overall_state.replaceAll('_', ' ')}
          </span>
          <span className="coverage-ratio">
            {coverage.collected_sources}/{coverage.applicable_sources} collected
            {coverage.partial_sources > 0 ? ` · ${coverage.partial_sources} partial` : ''}
            {coverage.stale_sources > 0 ? ` · ${coverage.stale_sources} stale` : ''}
            {coverage.unavailable_sources > 0 ? ` · ${coverage.unavailable_sources} unavailable` : ''}
          </span>
        </div>
        <span className="coverage-disclaimer">Availability &amp; freshness only — not causal confidence</span>
      </div>
      <div className="coverage-grid">
        {orderedSources.map((src) => {
          const label = COVERAGE_SOURCE_LABELS[src.source_type] || src.source_type.replaceAll('_', ' ')
          const countText = src.expected_count !== null
            ? `${src.collected_count}/${src.expected_count}`
            : src.collected_count > 0
              ? `${src.collected_count} item${src.collected_count === 1 ? '' : 's'}`
              : '0 items'
          return (
            <div
              className={`coverage-item coverage-item-${src.state}`}
              key={src.source_type}
              title={src.reason || `${label}: ${src.state}`}
            >
              <div className="coverage-item-top">
                <span className="coverage-item-name">{label}</span>
                <span className={`coverage-dot coverage-dot-${src.state}`} aria-hidden="true" />
              </div>
              <div className="coverage-item-meta">
                <span>{src.state === 'not_applicable' ? 'n/a' : src.state.replaceAll('_', ' ')}</span>
                <span>{src.state === 'not_applicable' ? '—' : `${countText} · ${formatAgeSeconds(src.age_seconds)}`}</span>
              </div>
              {src.truncated && <small className="coverage-truncated">truncated</small>}
            </div>
          )
        })}
      </div>
      {notableReasons.length > 0 && (
        <details className="coverage-reasons">
          <summary>Coverage gaps &amp; reasons ({notableReasons.length})</summary>
          <ul>
            {notableReasons.map((src) => (
              <li key={`reason-${src.source_type}`}>
                <strong>{COVERAGE_SOURCE_LABELS[src.source_type] || src.source_type}</strong> ({src.state}): {src.reason}
              </li>
            ))}
          </ul>
        </details>
      )}
      {compaction && (
        <div className="compaction-line" aria-label="Context compaction summary">
          <span className="compaction-meta">
            <strong>Context compacted</strong>
            {' · '}
            {compaction.estimated_tokens_before.toLocaleString()} → {compaction.estimated_tokens_after.toLocaleString()} est. tok
            {compaction.reduction_percent > 0 ? ` (−${compaction.reduction_percent}%)` : ''}
            {' · '}
            {compaction.omitted_count > 0
              ? `${compaction.omitted_count} omitted${omissionSummary ? ` (${omissionSummary})` : ''}`
              : '0 omitted · within budget'}
          </span>
          {compaction.omitted_evidence.length > 0 && (
            <details className="compaction-details">
              <summary>Omitted evidence IDs</summary>
              <ul>
                {compaction.omitted_evidence.map((entry) => (
                  <li key={`omit-${entry.source_type}-${entry.reason}`}>
                    <strong>{COVERAGE_SOURCE_LABELS[entry.source_type] || entry.source_type}</strong>
                    {' '}({entry.count}, {entry.reason.replaceAll('_', ' ')}):{' '}
                    <code>{entry.evidence_ids.join(', ')}</code>
                  </li>
                ))}
              </ul>
            </details>
          )}
        </div>
      )}
    </section>
  )
}

type Props = {
  incident: Incident | null
  investigation: Investigation | null
  queueStatus?: InvestigationStatus | null
  loading: boolean
  error: string | null
  busy: boolean
  followups: InvestigationFollowup[]
  followupBusyId: FollowupActionId | null
  onInvestigate: (id: number) => void
  onApproveFollowup: (actionId: FollowupActionId) => void
  onFeedback: (feedbackType: string, userCorrection?: string) => void
}

function formatElapsed(seconds: number): string {
  const safe = Math.max(0, Math.floor(seconds))
  const mins = Math.floor(safe / 60)
  const secs = safe % 60
  return mins > 0 ? `${mins}m ${String(secs).padStart(2, '0')}s` : `${secs}s`
}

function StringList({ title, items, icon: Icon, tone = '' }: {
  title: string
  items: string[]
  icon: typeof FileSearch
  tone?: string
}) {
  if (!items.length) return null
  return (
    <div className="investigation-section">
      <h4 className={tone}><Icon size={14} /> {title}</h4>
      <ul>{items.map((item, index) => <li key={`${title}-${index}`}>{item}</li>)}</ul>
    </div>
  )
}

export function InvestigationPanel({
  incident,
  investigation,
  queueStatus,
  loading,
  error,
  busy,
  followups,
  followupBusyId,
  onInvestigate,
  onApproveFollowup,
  onFeedback,
}: Props) {
  const result = investigation?.structured_json
  const hasAssessment = Boolean(
    result && (
      result.summary
      || result.root_cause
      || (result.findings && result.findings.length > 0)
      || (result.evidence_inventory && result.evidence_inventory.length > 0)
    ),
  )
  const telemetry = investigation?.telemetry || result?.telemetry || null
  const coverage = investigation?.evidence_coverage || result?.evidence_coverage || null
  const compaction = investigation?.context_compaction || result?.context_compaction || null
  const [correction, setCorrection] = useState('')
  const isInFlight = investigation?.status === 'pending' || investigation?.status === 'processing'
  const [elapsedSeconds, setElapsedSeconds] = useState(0)

  useEffect(() => {
    if (!isInFlight && !busy) {
      setElapsedSeconds(0)
      return
    }
    const anchorIso = investigation?.updated_at || investigation?.created_at
    const anchorMs = anchorIso ? Date.parse(anchorIso) : Date.now()
    const startMs = Number.isFinite(anchorMs) ? Math.min(anchorMs, Date.now()) : Date.now()
    const update = () => {
      setElapsedSeconds(Math.max(0, Math.floor((Date.now() - startMs) / 1000)))
    }
    update()
    const timer = window.setInterval(update, 1_000)
    return () => window.clearInterval(timer)
  }, [isInFlight, busy, investigation?.id, investigation?.status, investigation?.updated_at, investigation?.created_at])

  const investigateButtonLabel = busy
    ? 'Starting…'
    : investigation?.status === 'processing'
      ? 'Analyzing…'
      : investigation?.status === 'pending'
        ? 'Queued…'
        : 'Investigate'

  const evidenceById = new Map((result?.evidence_inventory || []).map((item) => [item.id, item]))

  function EvidenceRefs({ ids }: { ids: string[] }) {
    if (!ids.length) return <span className="muted-text">No validated evidence references</span>
    return (
      <div className="evidence-references">
        {ids.map((id) => {
          const item = evidenceById.get(id)
          return item ? (
            <details className="evidence-reference" key={id}>
              <summary>{id} · {item.source_type} · {item.status}</summary>
              <pre>{JSON.stringify(item.payload, null, 2)}</pre>
              {item.limitations.length > 0 && <small>{item.limitations.join(' ')}</small>}
            </details>
          ) : <span className="evidence-reference-missing" key={id}>{id} · unavailable</span>
        })}
      </div>
    )
  }

  function RecommendationList({ title, items, corrective = false }: {
    title: string
    items: InvestigationRecommendation[]
    corrective?: boolean
  }) {
    if (!items.length) return null
    return (
      <div className="investigation-section">
        <h4 className={corrective ? 'list-violet' : 'list-blue'}>{title}</h4>
        <div className="recommendation-list">
          {items.map((item, index) => (
            <article className="recommendation-card" key={`${title}-${index}`}>
              <strong>{item.description}</strong>
              <p>{item.reason}</p>
              <dl>
                <div><dt>Expected impact</dt><dd>{item.expected_impact}</dd></div>
                <div><dt>Risk</dt><dd>{item.risk_level}</dd></div>
                <div><dt>Approval</dt><dd>{item.required_approval ? 'Human approval required' : 'Read-only; no change'}</dd></div>
              </dl>
              {item.verification_steps.length > 0 && <p>Verify: {item.verification_steps.join('; ')}</p>}
              {corrective && <p>Rollback: {item.rollback_considerations}</p>}
              <EvidenceRefs ids={item.evidence_ids} />
              {!corrective && item.followup_action_id && (() => {
                const existing = followups.find((entry) =>
                  entry.source_investigation_id === investigation?.id
                  && entry.action_id === item.followup_action_id,
                )
                return (
                  <div className="followup-approval">
                    <p>Optional follow-up: collect only this container's {item.followup_action_id === 'docker.container-events' ? 'Docker lifecycle events' : 'timestamped stdout/stderr logs'} in the incident time window (maximum 15 minutes), then reassess with the new evidence.</p>
                    {existing ? (
                      <small>
                        Collection {existing.status}
                        {existing.reassessment_investigation_id
                          ? ` · reassessment #${existing.reassessment_investigation_id}`
                          : ''}
                      </small>
                    ) : (
                      <button
                        className="button-secondary"
                        disabled={followupBusyId !== null || busy || !incident || !investigation}
                        onClick={() => onApproveFollowup(item.followup_action_id as FollowupActionId)}
                      >
                        {followupBusyId === item.followup_action_id ? 'Collecting evidence…' : 'Approve collection & reassess'}
                      </button>
                    )}
                  </div>
                )
              })()}
            </article>
          ))}
        </div>
      </div>
    )
  }

  return (
    <section className="panel investigation-panel">
      <div className="panel-header">
        <div>
          <p className="eyebrow">LOCAL AI · OLLAMA</p>
          <h2><BrainCircuit size={19} /> Investigation</h2>
          <p className="section-description">{incident ? `Incident #${incident.id} · ${incident.container_name}` : 'Select an incident to inspect its investigation.'}</p>
        </div>
        {incident && (
          <button
            type="button"
            className="button-secondary"
            disabled={busy || isInFlight}
            aria-busy={busy || isInFlight}
            onClick={() => onInvestigate(incident.id)}
          >
            <RotateCw size={14} className={busy || isInFlight ? 'spin' : ''} aria-hidden="true" />
            {investigateButtonLabel}
          </button>
        )}
      </div>

      {!incident ? (
        <div className="empty-state panel-empty"><FileSearch size={21} /><span>Select an incident from the incident center.</span></div>
      ) : loading && !investigation ? (
        <div className="empty-state panel-empty"><span className="loader" /> Loading investigation…</div>
      ) : error && !investigation ? (
        <div className="inline-notice"><AlertTriangle size={15} /> {error}</div>
      ) : !investigation ? (
        <div className="empty-state panel-empty"><FileSearch size={21} /><span>No investigation exists yet. Start one when ready.</span></div>
      ) : (
        <>
          <div className="investigation-meta">
            <StatusBadge value={investigation.status} />
            {investigation.confidence && <span className={`confidence confidence-${investigation.confidence}`}>Root-cause confidence: {investigation.confidence}</span>}
            {result?.fact_confidence && <span className={`confidence confidence-${result.fact_confidence}`}>Observed-fact confidence: {result.fact_confidence}</span>}
            <span className="meta-spacer" />
            <span>{investigation.model_name || 'Model pending'}</span>
            <span>{formatDate(investigation.investigated_at || investigation.updated_at)}</span>
          </div>

          {telemetry && <TelemetryStrip telemetry={telemetry} />}

          {investigation.status === 'failed' && <div className="inline-notice notice-error" role="alert"><AlertTriangle size={15} aria-hidden="true" /><span><b>Investigation failed.</b> {investigation.error_details || 'The worker could not complete this investigation.'}</span></div>}
          {isInFlight && (
            <div className="inline-notice notice-info investigation-pending-banner" role="status" aria-live="polite">
              <span className="loader" aria-hidden="true" />
              <div className="pending-copy">
                <strong>
                  Investigation is {investigation.status}
                  {queueStatus?.model ? ` · ${queueStatus.model}` : ''}
                </strong>
                <span>
                  Local AI inference can take 30–120s. This panel refreshes every 5s; duplicate submissions are disabled while running.
                  {queueStatus && queueStatus.queue_depth > 0 ? ` Queue depth: ${queueStatus.queue_depth}.` : ''}
                </span>
              </div>
              <span className="elapsed-pill" aria-live="off" aria-label={`Elapsed time ${formatElapsed(elapsedSeconds)}`}>
                <Clock size={12} aria-hidden="true" /> {formatElapsed(elapsedSeconds)}
              </span>
            </div>
          )}

          {followups.length > 0 && (
            <div className="investigation-section followup-history">
              <h4>Approved evidence follow-ups</h4>
              <div className="followup-history-list">
                {followups.map((item) => (
                  <article className="followup-history-card" key={item.id}>
                    <div className="followup-history-heading">
                      <strong>{item.action_id === 'docker.container-events' ? 'Docker lifecycle events' : 'Timestamped container logs'}</strong>
                      <StatusBadge value={item.status} />
                    </div>
                    <p>{String(item.request.description || 'Operator-approved bounded evidence collection')}</p>
                    <small>Approved by {item.approved_by} · {formatDate(item.approved_at)}</small>
                    {item.time_window.start && item.time_window.end && (
                      <small>Evidence window: {formatDate(String(item.time_window.start))} – {formatDate(String(item.time_window.end))}</small>
                    )}
                    {item.reassessment_investigation_id && (
                      <small>Reassessment investigation #{item.reassessment_investigation_id}</small>
                    )}
                    {item.limitations.length > 0 && <small className="followup-history-limitation">{item.limitations.join(' ')}</small>}
                    {item.error_details && <small className="followup-history-limitation">{item.error_details}</small>}
                  </article>
                ))}
              </div>
            </div>
          )}

          {hasAssessment && result && (
            <div className="investigation-result">
              {coverage && <EvidenceCoverageStrip coverage={coverage} compaction={compaction} />}

              <div className="summary-box">
                <div className="summary-heading"><BrainCircuit size={15} /><span>Observation · verified summary</span></div>
                <p>{result.summary || 'No verified summary available.'}</p>
              </div>

              <div className="root-cause-box">
                <div className="summary-heading"><FileSearch size={15} /><span>Hypothesis · root-cause assessment (unconfirmed)</span></div>
                <p>{result.root_cause || 'Insufficient evidence to determine the root cause.'}</p>
              </div>
              {(result.operator_context || []).length > 0 && (
                <div className="investigation-section">
                  <h4>Unverified operator context</h4>
                  <ul>
                    {result.operator_context!.map((item) => (
                      <li key={item.evidence_id}>
                        {item.source || 'Unspecified source'} reported {item.action || 'an unspecified action'}
                        {' '}({item.result || 'outcome not recorded'})
                        {item.context ? ` — ${item.context}` : ''}{' '}
                        <small>{item.evidence_id} · Not independently verified</small>
                      </li>
                    ))}
                  </ul>
                </div>
              )}
              {result.confidence_explanation && <p className="confidence-explanation">{result.confidence_explanation}</p>}
              {result.what_happened && <div className="investigation-section"><h4>What happened</h4><p>{result.what_happened}</p></div>}
              {result.what_changed && <div className="investigation-section"><h4>Observed changes</h4><p>{result.what_changed}</p></div>}
              {result.fact_confidence_explanation && <p className="confidence-explanation">Observed facts: {result.fact_confidence_explanation}</p>}

              {(result.evidence_facts || []).length > 0 && (
                <div className="investigation-section">
                  <h4>Normalized evidence facts</h4>
                  <ul className="evidence-fact-list">
                    {result.evidence_facts!.slice(0, 30).map((fact, index) => (
                      <li key={`${fact.evidence_id}-${fact.field}-${index}`}>
                        <span className="evidence-fact-value">
                          <strong>{fact.field}</strong>: {String(fact.value)}
                        </span>
                        <small className="evidence-fact-ref">{fact.evidence_id} · {fact.source_type}</small>
                      </li>
                    ))}
                  </ul>
                </div>
              )}

              {(result.findings || []).length > 0 && (
                <div className="investigation-section">
                  <h4>Evidence-linked findings</h4>
                  <div className="finding-list">
                    {result.findings!.map((finding, index) => (
                      <article className={`finding-card finding-${finding.classification}`} key={`${finding.classification}-${index}`}>
                        <div><span className="finding-label">{finding.classification.replaceAll('_', ' ')}</span><p>{finding.claim}</p></div>
                        <div><small>Supporting evidence</small><EvidenceRefs ids={finding.supporting_evidence_ids} /></div>
                        {finding.contradictory_evidence_ids.length > 0 && <div><small>Contradictory evidence</small><EvidenceRefs ids={finding.contradictory_evidence_ids} /></div>}
                      </article>
                    ))}
                  </div>
                </div>
              )}

              {(result.findings || []).length === 0 && <>
                <StringList title="Confirmed facts" items={result.confirmed_facts || []} icon={ClipboardCheck} tone="list-green" />
                <StringList title="Hypotheses" items={result.hypotheses || []} icon={BrainCircuit} tone="list-amber" />
                <StringList title="Supporting evidence" items={result.evidence || []} icon={FileSearch} />
              </>}
              <StringList title="Contradictory evidence" items={(result.contradictory_evidence || []).map((item) => `${item.claim} [${item.evidence_ids.join(', ')}]`)} icon={AlertTriangle} tone="list-amber" />
              <StringList title="Missing information" items={result.missing_information || []} icon={AlertTriangle} tone="list-amber" />
              <RecommendationList title="Recommended read-only checks" items={result.read_only_checks || []} />
              <RecommendationList title="Corrective actions · advisory only" items={result.corrective_actions || []} corrective />
              {(result.read_only_checks || []).length === 0 && <StringList title="Recommended read-only checks" items={result.recommended_checks || []} icon={ListChecks} tone="list-blue" />}
              {(result.corrective_actions || []).length === 0 && <StringList title="Suggested remediation · advisory only" items={result.suggested_remediation || []} icon={ShieldCheck} tone="list-violet" />}
              {(result.timeline || []).length > 0 && (
                <div className="investigation-section">
                  <h4>Incident timeline · correlation is not causation</h4>
                  <ol className="investigation-timeline">
                    {result.timeline!.map((item, index) => (
                      <li key={`${item.evidence_id}-${index}`}><time>{formatDate(item.timestamp)} · {item.relation_to_incident || 'unknown'}</time><span>{item.description}</span><EvidenceRefs ids={[item.evidence_id]} /></li>
                    ))}
                  </ol>
                </div>
              )}
              {(result.evidence_inventory || []).length > 0 && (
                <details className="evidence-inventory">
                  <summary>Collected evidence inventory ({result.evidence_inventory!.length})</summary>
                  <div>{result.evidence_inventory!.map((item) => <details className="evidence-inventory-item" key={item.id}><summary>{item.id} · {item.source_type} · {item.status} · {formatDate(item.event_timestamp)}</summary><pre>{JSON.stringify(item.payload, null, 2)}</pre><small>Collected {formatDate(item.collection_timestamp)} · {item.reliability}{item.limitations.length ? ` · ${item.limitations.join(' ')}` : ''}</small></details>)}</div>
                </details>
              )}
              <div className="investigation-feedback">
                <h4>Investigation feedback</h4>
                <div className="feedback-actions">
                  <button onClick={() => onFeedback('helpful')}>Helpful</button>
                  <button onClick={() => onFeedback('not_helpful')}>Not helpful</button>
                  <button onClick={() => onFeedback('correct')}>Correct</button>
                  <button onClick={() => onFeedback('incorrect')}>Incorrect</button>
                  <button onClick={() => onFeedback('root_cause_confirmed')}>Root cause confirmed</button>
                  <button onClick={() => onFeedback('root_cause_rejected')}>Root cause rejected</button>
                </div>
                <textarea
                  value={correction}
                  onChange={(event) => setCorrection(event.target.value)}
                  placeholder="Optional correction. Corrections require human review before knowledge is approved."
                  rows={3}
                />
                <button
                  className="button-secondary"
                  disabled={!correction.trim()}
                  onClick={() => {
                    onFeedback('user_correction', correction.trim())
                    setCorrection('')
                  }}
                >
                  Submit correction
                </button>
              </div>
              <div className="approval-note"><ShieldCheck size={15} /><span>Suggestions are advisory only. Human approval is always required; nothing is executed from this dashboard.</span></div>
            </div>
          )}
        </>
      )}
    </section>
  )
}
