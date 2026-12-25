import {
  Activity,
  AlertCircle,
  AlertTriangle,
  Box,
  BrainCircuit,
  CheckCircle2,
  Container as ContainerIcon,
  Cpu,
  HardDrive,
  Monitor,
  Moon,
  Network,
  RefreshCw,
  Server,
  ShieldAlert,
  Sun,
  Zap,
  BookOpenCheck,
} from 'lucide-react'
import { useCallback, useEffect, useRef, useState } from 'react'
import { ContainerTable, type ContainerSortKey } from './components/ContainerTable'
import { ContainerDetails } from './components/ContainerDetails'
import { FleetHealthCard } from './components/FleetHealthCard'
import { IncidentCenter } from './components/IncidentCenter'
import { InvestigationHistory } from './components/InvestigationHistory'
import { InvestigationPanel } from './components/InvestigationPanel'
import { KnowledgeCenter } from './components/KnowledgeCenter'
import { MetricCard } from './components/MetricCard'
import { MetricCharts } from './components/MetricCharts'
import { StatusBadge } from './components/StatusBadge'
import { useMetrics } from './hooks/useMetrics'
import { usePolling } from './hooks/usePolling'
import { useTheme, type ThemePreference } from './hooks/useTheme'
import { api } from './services/api'
import type {
  ContainerDiagnostics,
  Investigation,
  MetricHistoryResponse,
  FollowupActionId,
} from './types/api'
import { formatDate } from './utils/format'
import {
  buildHashRoute,
  parseHashRoute,
  VIEW_META,
  type MetricRangeMinutes,
  type ViewId,
} from './utils/routing'

const navigation: Array<{ id: ViewId; label: string; icon: typeof Activity }> = [
  { id: 'overview', label: 'Overview', icon: Activity },
  { id: 'containers', label: 'Containers', icon: Server },
  { id: 'incidents', label: 'Incidents', icon: ShieldAlert },
  { id: 'investigations', label: 'Investigations', icon: BrainCircuit },
  { id: 'knowledge', label: 'Knowledge Center', icon: BookOpenCheck },
]

function asContainerSortKey(value: string): ContainerSortKey {
  if (value === 'status' || value === 'cpu_desc' || value === 'memory_desc' || value === 'restarts_desc') {
    return value
  }
  return 'name'
}

export default function App() {
  const { preference: themePreference, resolvedTheme, setPreference: setThemePreference } = useTheme()
  const loadHealth = useCallback((signal: AbortSignal) => api.health(signal), [])
  const loadContainers = useCallback((signal: AbortSignal) => api.containers(signal), [])
  const loadMonitor = useCallback((signal: AbortSignal) => api.monitorStatus(signal), [])
  const loadIncidents = useCallback((signal: AbortSignal) => api.incidents(signal), [])
  const loadInvestigations = useCallback((signal: AbortSignal) => api.investigations(signal), [])
  const loadInvestigationStatus = useCallback((signal: AbortSignal) => api.investigationStatus(signal), [])
  const loadKnowledge = useCallback((signal: AbortSignal) => api.knowledge(signal), [])

  const healthState = usePolling(loadHealth, 10_000)
  const containersState = usePolling(loadContainers, 10_000)
  const monitorState = usePolling(loadMonitor, 10_000)
  const incidentsState = usePolling(loadIncidents, 10_000)
  const investigationsState = usePolling(loadInvestigations, 10_000)
  const queueState = usePolling(loadInvestigationStatus, 5_000)
  const knowledgeState = usePolling(loadKnowledge, 15_000)

  const containers = containersState.data || []
  const incidents = incidentsState.data || []
  const investigations = investigationsState.data || []
  const runningContainers = containers.filter((container) => container.status.toLowerCase() === 'running')
  const containerKey = containers.map((container) => `${container.id}:${container.status}`).join('|')
  const metricState = useMetrics(containers, containerKey)

  const diagnosticsLoader = useCallback(async (signal: AbortSignal) => {
    const records = await Promise.all(
      containers.map(async (container) => {
        try {
          return [container.id, await api.diagnostics(container.id, signal)] as const
        } catch {
          return [container.id, null] as const
        }
      }),
    )
    return Object.fromEntries(records) as Record<string, ContainerDiagnostics | null>
  }, [containerKey])
  const diagnosticsState = usePolling(diagnosticsLoader, 10_000, [containerKey])

  const [initialRoute] = useState(() => parseHashRoute(window.location.hash))
  const [activeView, setActiveView] = useState<ViewId>(initialRoute.view)
  const [selectedContainerId, setSelectedContainerId] = useState<string | null>(initialRoute.containerId)
  const [selectedIncidentId, setSelectedIncidentId] = useState<number | null>(initialRoute.incidentId)
  const [metricRange, setMetricRange] = useState<MetricRangeMinutes>(initialRoute.range)
  const [containerSearch, setContainerSearch] = useState(initialRoute.containerSearch)
  const [containerStatus, setContainerStatus] = useState(initialRoute.containerStatus)
  const [containerSort, setContainerSort] = useState<ContainerSortKey>(asContainerSortKey(initialRoute.containerSort))
  const [incidentSearch, setIncidentSearch] = useState(initialRoute.incidentSearch)
  const [incidentSeverity, setIncidentSeverity] = useState(initialRoute.incidentSeverity)
  const [incidentStatus, setIncidentStatus] = useState(initialRoute.incidentStatus)
  const [busyIncidentId, setBusyIncidentId] = useState<number | null>(null)
  const [manualBusy, setManualBusy] = useState(false)
  const investigateLockRef = useRef(false)
  const [knowledgeBusyId, setKnowledgeBusyId] = useState<number | null>(null)
  const [followupBusyId, setFollowupBusyId] = useState<FollowupActionId | null>(null)
  const [actionError, setActionError] = useState<string | null>(null)
  const selectedIncident = incidents.find((incident) => incident.id === selectedIncidentId) || null
  const isOverview = activeView === 'overview'
  const showContainers = isOverview || activeView === 'containers'
  const showIncidents = isOverview || activeView === 'incidents'
  const showInvestigations = isOverview || activeView === 'investigations'
  const showKnowledge = isOverview || activeView === 'knowledge'

  useEffect(() => {
    const syncFromHash = () => {
      const next = parseHashRoute(window.location.hash)
      setActiveView(next.view)
      if (next.containerId !== null) setSelectedContainerId(next.containerId)
      if (next.incidentId !== null) setSelectedIncidentId(next.incidentId)
      setMetricRange(next.range)
      setContainerSearch(next.containerSearch)
      setContainerStatus(next.containerStatus)
      setContainerSort(asContainerSortKey(next.containerSort))
      setIncidentSearch(next.incidentSearch)
      setIncidentSeverity(next.incidentSeverity)
      setIncidentStatus(next.incidentStatus)
    }
    window.addEventListener('hashchange', syncFromHash)
    return () => window.removeEventListener('hashchange', syncFromHash)
  }, [])

  useEffect(() => {
    const desired = buildHashRoute({
      view: activeView,
      containerId: selectedContainerId,
      incidentId: selectedIncidentId,
      range: metricRange,
      containerSearch,
      containerStatus,
      containerSort,
      incidentSearch,
      incidentSeverity,
      incidentStatus,
    })
    if (window.location.hash !== desired) {
      window.history.replaceState(null, '', desired)
    }
  }, [
    activeView,
    selectedContainerId,
    selectedIncidentId,
    metricRange,
    containerSearch,
    containerStatus,
    containerSort,
    incidentSearch,
    incidentSeverity,
    incidentStatus,
  ])

  useEffect(() => {
    if (containers.length === 0) return
    if (!selectedContainerId) {
      setSelectedContainerId((runningContainers[0] || containers[0]).id)
    } else if (!containers.some((container) => container.id === selectedContainerId)) {
      setSelectedContainerId((runningContainers[0] || containers[0]).id)
    }
  }, [containerKey, selectedContainerId])

  useEffect(() => {
    if (incidents.length === 0) {
      return
    }
    if (!selectedIncidentId) {
      const active = incidents.find((incident) => incident.status !== 'resolved')
      setSelectedIncidentId((active || incidents[0]).id)
    } else if (!incidents.some((item) => item.id === selectedIncidentId)) {
      setSelectedIncidentId(incidents[0]?.id || null)
    }
  }, [incidents, selectedIncidentId])

  const incidentLoader = useCallback((signal: AbortSignal) => {
    if (!selectedIncidentId) return Promise.resolve(null)
    return api.investigation(selectedIncidentId, signal)
  }, [selectedIncidentId])
  const selectedInvestigationState = usePolling<Investigation | null>(
    incidentLoader,
    5_000,
    [selectedIncidentId],
  )
  const followupLoader = useCallback(
    (signal: AbortSignal) => selectedIncidentId
      ? api.investigationFollowups(selectedIncidentId, signal)
      : Promise.resolve([]),
    [selectedIncidentId],
  )
  const followupState = usePolling(followupLoader, 5_000, [selectedIncidentId])
  const displayedInvestigation = selectedInvestigationState.data?.incident_id === selectedIncidentId
    ? selectedInvestigationState.data
    : null

  const selectedMetrics = selectedContainerId ? metricState.metrics[selectedContainerId] || null : null
  const selectedContainer = containers.find((container) => container.id === selectedContainerId)
  const selectedHistory = selectedContainerId ? metricState.history[selectedContainerId] || [] : []
  const metricHistoryLoader = useCallback(
    (signal: AbortSignal) => selectedContainerId
      ? api.metricHistory(selectedContainerId, metricRange, signal)
      : Promise.resolve(null),
    [selectedContainerId, metricRange],
  )
  const persistedMetricHistoryState = usePolling<MetricHistoryResponse | null>(
    metricHistoryLoader,
    10_000,
    [selectedContainerId, metricRange],
  )

  const unhealthyCount = Object.values(diagnosticsState.data || {}).filter((item) => item?.health_status === 'unhealthy').length
  const activeIncidents = incidents.filter((incident) =>
    !['resolved', 'suppressed'].includes(incident.status),
  )
  const criticalIncidents = activeIncidents.filter((incident) => incident.severity === 'critical')
  const stoppedCount = containers.filter((container) => container.status.toLowerCase() !== 'running').length
  const healthyRunning = Math.max(0, runningContainers.length - unhealthyCount)
  const fleetHealthPct = containers.length ? `${Math.round((healthyRunning / containers.length) * 100)}%` : '—'
  const cpuSparkline = (persistedMetricHistoryState.data?.samples || [])
    .map((sample) => sample.cpu_percent)
    .filter((value): value is number => value !== null && Number.isFinite(value))
    .slice(-24)
  const lastRefresh = Math.max(
    healthState.lastUpdated || 0,
    containersState.lastUpdated || 0,
    incidentsState.lastUpdated || 0,
  )

  const handleAcknowledge = async (id: number) => {
    setBusyIncidentId(id)
    setActionError(null)
    try {
      await api.acknowledgeIncident(id)
      incidentsState.refresh()
    } catch (error) {
      setActionError(error instanceof Error ? error.message : 'Unable to acknowledge incident')
    } finally {
      setBusyIncidentId(null)
    }
  }

  const handleResolve = async (id: number) => {
    setBusyIncidentId(id)
    setActionError(null)
    try {
      await api.resolveIncident(id)
      incidentsState.refresh()
    } catch (error) {
      setActionError(error instanceof Error ? error.message : 'Unable to resolve incident')
    } finally {
      setBusyIncidentId(null)
    }
  }

  const handleInvestigating = async (id: number) => {
    setBusyIncidentId(id)
    setActionError(null)
    try {
      await api.markInvestigating(id)
      incidentsState.refresh()
    } catch (error) {
      setActionError(error instanceof Error ? error.message : 'Unable to mark incident as investigating')
    } finally {
      setBusyIncidentId(null)
    }
  }

  const handleReopen = async (id: number) => {
    setBusyIncidentId(id)
    setActionError(null)
    try {
      await api.reopenIncident(id)
      incidentsState.refresh()
    } catch (error) {
      setActionError(error instanceof Error ? error.message : 'Unable to reopen incident')
    } finally {
      setBusyIncidentId(null)
    }
  }

  const handleSuppress = async (id: number) => {
    setBusyIncidentId(id)
    setActionError(null)
    try {
      await api.suppressIncident(id, 'Suppressed by dashboard operator')
      incidentsState.refresh()
    } catch (error) {
      setActionError(error instanceof Error ? error.message : 'Unable to suppress incident')
    } finally {
      setBusyIncidentId(null)
    }
  }

  const handleKnowledgeApprove = async (id: number) => {
    setKnowledgeBusyId(id)
    setActionError(null)
    try {
      await api.approveKnowledge(id)
      knowledgeState.refresh()
    } catch (error) {
      setActionError(error instanceof Error ? error.message : 'Unable to approve knowledge')
    } finally {
      setKnowledgeBusyId(null)
    }
  }

  const handleKnowledgeReject = async (id: number) => {
    setKnowledgeBusyId(id)
    setActionError(null)
    try {
      await api.rejectKnowledge(id)
      knowledgeState.refresh()
    } catch (error) {
      setActionError(error instanceof Error ? error.message : 'Unable to reject knowledge')
    } finally {
      setKnowledgeBusyId(null)
    }
  }

  const handleKnowledgeDeprecate = async (id: number) => {
    setKnowledgeBusyId(id)
    setActionError(null)
    try {
      await api.deprecateKnowledge(id)
      knowledgeState.refresh()
    } catch (error) {
      setActionError(error instanceof Error ? error.message : 'Unable to deprecate knowledge')
    } finally {
      setKnowledgeBusyId(null)
    }
  }

  const handleInvestigate = async (id: number) => {
    if (investigateLockRef.current || manualBusy) return
    investigateLockRef.current = true
    setManualBusy(true)
    setActionError(null)
    try {
      await api.investigate(id)
      selectedInvestigationState.refresh()
      investigationsState.refresh()
      queueState.refresh()
    } catch (error) {
      setActionError(error instanceof Error ? error.message : 'Unable to queue investigation')
    } finally {
      investigateLockRef.current = false
      setManualBusy(false)
    }
  }

  const handleApproveFollowup = async (actionId: FollowupActionId) => {
    if (!selectedIncident || !displayedInvestigation) return
    setFollowupBusyId(actionId)
    setActionError(null)
    try {
      await api.approveInvestigationFollowup(selectedIncident.id, {
        source_investigation_id: displayedInvestigation.id,
        followup_action_id: actionId,
        approved_by: 'dashboard operator',
      })
      followupState.refresh()
      selectedInvestigationState.refresh()
      investigationsState.refresh()
      queueState.refresh()
    } catch (error) {
      setActionError(error instanceof Error ? error.message : 'Unable to collect approved evidence')
      followupState.refresh()
      selectedInvestigationState.refresh()
      investigationsState.refresh()
    } finally {
      setFollowupBusyId(null)
    }
  }

  const handleInvestigationFeedback = async (feedbackType: string, userCorrection?: string) => {
    if (!selectedIncident || !displayedInvestigation) return
    const result = displayedInvestigation.structured_json
    const retrievedKnowledgeIds = (result?.evidence_inventory || [])
      .filter((item) => item.source_type === 'knowledge')
      .map((item) => Number(item.payload?.knowledge_id))
      .filter((id) => Number.isFinite(id))
    try {
      await api.submitFeedback({
        incident_id: selectedIncident.id,
        investigation_id: displayedInvestigation.id,
        original_query: `Investigate incident ${selectedIncident.id}: ${selectedIncident.title}`,
        model_response: result || {},
        model_version: displayedInvestigation.model_name || 'qwen2.5:3b',
        prompt_version: 'evidence-grounded-v1',
        retrieved_knowledge_ids: retrievedKnowledgeIds,
        feedback_type: feedbackType,
        user_correction: userCorrection,
      })
      setActionError(null)
    } catch (error) {
      setActionError(error instanceof Error ? error.message : 'Unable to submit investigation feedback')
    }
  }

  const navigateTo = (view: ViewId, overrides?: { incidentId?: number | null; containerId?: string | null }) => {
    const nextIncidentId = overrides?.incidentId !== undefined ? overrides.incidentId : selectedIncidentId
    const nextContainerId = overrides?.containerId !== undefined ? overrides.containerId : selectedContainerId
    if (overrides?.incidentId !== undefined) setSelectedIncidentId(overrides.incidentId)
    if (overrides?.containerId !== undefined) setSelectedContainerId(overrides.containerId)
    setActiveView(view)
    const nextHash = buildHashRoute({
      view,
      containerId: nextContainerId,
      incidentId: nextIncidentId,
      range: metricRange,
      containerSearch,
      containerStatus,
      containerSort,
      incidentSearch,
      incidentSeverity,
      incidentStatus,
    })
    if (window.location.hash !== nextHash) {
      window.location.hash = nextHash
    }
    window.scrollTo({ top: 0, behavior: 'smooth' })
  }

  const serviceError = healthState.error || containersState.error || incidentsState.error

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-mark"><Activity size={21} /></div>
          <div><strong>Ops<span>Monitor</span></strong><small>LOCAL NOC · V2</small></div>
        </div>
        <div className="workspace-label">WORKSPACE</div>
        <nav className="side-nav" aria-label="Primary navigation">
          {navigation.map(({ id, label, icon: Icon }) => (
            <a
              key={id}
              href={VIEW_META[id].hash}
              className={activeView === id ? 'nav-item nav-item-active' : 'nav-item'}
              aria-current={activeView === id ? 'page' : undefined}
              onClick={(event) => {
                event.preventDefault()
                navigateTo(id)
              }}
            >
              <Icon size={17} aria-hidden="true" />
              <span>{label}</span>
              {id === 'incidents' && activeIncidents.length > 0 && <b className="nav-count">{activeIncidents.length}</b>}
            </a>
          ))}
        </nav>
        <div className="sidebar-bottom">
          <div className="sidebar-service">
            <span className={`service-dot ${healthState.data?.docker.connected ? 'service-up' : 'service-down'}`} />
            <span>Docker Engine</span>
            <small>{healthState.data?.docker.connected ? 'Connected' : 'Unavailable'}</small>
          </div>
          <div className="sidebar-service">
            <span className={`service-dot ${healthState.data?.ollama.connected ? 'service-up' : 'service-down'}`} />
            <span>Ollama</span>
            <small>{healthState.data?.ollama.connected ? 'Connected' : 'Unavailable'}</small>
          </div>
          <p className="sidebar-footnote">Read-only monitoring<br />Remediation is never automatic</p>
        </div>
      </aside>

      <main className="main-content">
        <header className="topbar">
          <div className="breadcrumb"><span>Operations</span><span className="breadcrumb-separator">/</span><strong>{VIEW_META[activeView].breadcrumb}</strong></div>
          <div className="topbar-right">
            <span className="local-badge"><span /> LOCAL ENVIRONMENT</span>
            <span className="topbar-divider" />
            <span className="topbar-clock">{lastRefresh ? `Updated ${formatDate(lastRefresh)}` : 'Connecting…'}</span>
            <div className="theme-toggle" role="group" aria-label="Color theme">
              {([
                { id: 'light', label: 'Light theme', icon: Sun },
                { id: 'dark', label: 'Dark theme', icon: Moon },
                { id: 'system', label: 'System theme', icon: Monitor },
              ] as Array<{ id: ThemePreference; label: string; icon: typeof Sun }>).map(({ id, label, icon: Icon }) => (
                <button
                  key={id}
                  type="button"
                  className={themePreference === id ? 'theme-toggle-button theme-toggle-active' : 'theme-toggle-button'}
                  aria-label={label}
                  aria-pressed={themePreference === id}
                  title={label}
                  onClick={() => setThemePreference(id)}
                >
                  <Icon size={14} aria-hidden="true" />
                </button>
              ))}
            </div>
            <button type="button" className="icon-button refresh-button" aria-label="Refresh dashboard data" title="Refresh dashboard data" onClick={() => { healthState.refresh(); containersState.refresh(); monitorState.refresh(); incidentsState.refresh(); investigationsState.refresh(); queueState.refresh(); knowledgeState.refresh() }}><RefreshCw size={15} aria-hidden="true" /></button>
          </div>
        </header>

        <div className="page-content">
          <section id="overview" className="hero-section">
            <div>
              <div className="hero-kicker"><span className="pulse-dot" /> LIVE MONITORING</div>
              <h1>
                {activeView === 'overview' && 'Operations overview'}
                {activeView === 'containers' && 'Container fleet'}
                {activeView === 'incidents' && 'Incident center'}
                {activeView === 'investigations' && 'AI investigations'}
                {activeView === 'knowledge' && 'Knowledge Center'}
              </h1>
              <p>
                {activeView === 'overview' && 'Docker infrastructure health, incidents, and local AI investigation in one place.'}
                {activeView === 'containers' && 'Search, filter, sort, and inspect historical resource utilization across Docker containers.'}
                {activeView === 'incidents' && 'Filter alerts by severity, status, or keyword and jump directly to AI investigation.'}
                {activeView === 'investigations' && 'Evidence-grounded local AI assessments, elapsed runtime tracking, and approved follow-ups.'}
                {activeView === 'knowledge' && 'Review and manage approved operational memory retrieved during investigations.'}
              </p>
            </div>
            <div className="monitor-status" role="status" aria-live="polite">
              <span className={`monitor-indicator ${monitorState.data?.running ? 'monitor-active' : ''}`}><Activity size={15} /></span>
              <span><strong>{monitorState.data?.running ? 'Monitor active' : 'Monitor unavailable'}</strong><small>{monitorState.data ? `Polling every ${monitorState.data.poll_interval_seconds}s` : 'Waiting for monitor status'}</small></span>
            </div>
          </section>

          {serviceError && <div className="global-error" role="alert"><AlertCircle size={16} aria-hidden="true" /><span>Backend data is unavailable: {serviceError}. Last successful data remains visible where available.</span><button type="button" onClick={() => { containersState.refresh(); healthState.refresh(); incidentsState.refresh() }}>Retry</button></div>}
          {actionError && <div className="global-error" role="alert"><AlertTriangle size={16} aria-hidden="true" /><span>{actionError}</span><button type="button" onClick={() => setActionError(null)}>Dismiss</button></div>}

          {isOverview && (
            <>
              <section className="summary-grid" aria-label="Infrastructure summary">
                <MetricCard
                  headline
                  label="Fleet availability"
                  value={containersState.loading && !containersState.data ? '—' : fleetHealthPct}
                  detail={`${healthyRunning} of ${containers.length} healthy`}
                  trend={selectedContainer ? `${selectedContainer.name} CPU` : undefined}
                  sparkline={cpuSparkline}
                  icon={CheckCircle2}
                  tone={unhealthyCount > 0 ? 'amber' : 'green'}
                />
                <MetricCard label="Containers" value={containersState.loading && !containersState.data ? '—' : containers.length} detail={`${runningContainers.length} running · ${stoppedCount} stopped`} icon={ContainerIcon} tone="neutral" />
                <MetricCard label="Stopped" value={stoppedCount} detail="Not running" icon={Box} tone={stoppedCount > 0 ? 'amber' : 'neutral'} />
                <MetricCard label="Unhealthy" value={unhealthyCount} detail="Failing probe" icon={AlertTriangle} tone={unhealthyCount > 0 ? 'red' : 'neutral'} />
                <MetricCard label="Active incidents" value={activeIncidents.length} detail="Open or in review" icon={ShieldAlert} tone={activeIncidents.length > 0 ? 'amber' : 'neutral'} />
                <MetricCard label="Critical" value={criticalIncidents.length} detail="Immediate action" icon={Zap} tone={criticalIncidents.length > 0 ? 'red' : 'neutral'} />
              </section>
              <FleetHealthCard
                totalContainers={containers.length}
                runningCount={runningContainers.length}
                stoppedCount={stoppedCount}
                unhealthyCount={unhealthyCount}
                incidents={incidents}
              />
            </>
          )}

          <div className="content-grid telemetry-grid">
            {showContainers && (
              <>
                <section id="infrastructure" className="grid-span-full">
                  <ContainerTable
                    containers={containers}
                    metrics={metricState.metrics}
                    diagnostics={diagnosticsState.data || {}}
                    selectedId={selectedContainerId}
                    lastUpdated={metricState.lastUpdated}
                    loading={containersState.loading}
                    search={containerSearch}
                    statusFilter={containerStatus}
                    sortBy={containerSort}
                    onSearchChange={setContainerSearch}
                    onStatusFilterChange={setContainerStatus}
                    onSortChange={setContainerSort}
                    onClearFilters={() => {
                      setContainerSearch('')
                      setContainerStatus('all')
                      setContainerSort('name')
                    }}
                    onSelect={setSelectedContainerId}
                  />
                </section>
                <div className="grid-span-full">
                  <ContainerDetails
                    container={selectedContainer}
                    diagnostics={selectedContainerId ? diagnosticsState.data?.[selectedContainerId] || null : null}
                  />
                </div>
                <div className="grid-span-full">
                  <MetricCharts
                    metrics={selectedMetrics}
                    history={selectedHistory}
                    persistedHistory={persistedMetricHistoryState.data}
                    historyLoading={persistedMetricHistoryState.loading}
                    historyError={persistedMetricHistoryState.error}
                    rangeMinutes={metricRange}
                    onRangeChange={setMetricRange}
                    containerName={selectedContainer?.name}
                    loading={metricState.loading}
                    theme={resolvedTheme}
                  />
                </div>
              </>
            )}
            {showIncidents && (
              <section id="incidents" className="grid-span-full">
                {incidentsState.error && <div className="inline-notice"><AlertCircle size={15} /> Incident API unavailable: {incidentsState.error}</div>}
                <IncidentCenter
                  incidents={incidents}
                  loading={incidentsState.loading}
                  selectedId={selectedIncidentId}
                  busyId={busyIncidentId}
                  search={incidentSearch}
                  severityFilter={incidentSeverity}
                  statusFilter={incidentStatus}
                  onSearchChange={setIncidentSearch}
                  onSeverityFilterChange={setIncidentSeverity}
                  onStatusFilterChange={setIncidentStatus}
                  onClearFilters={() => {
                    setIncidentSearch('')
                    setIncidentSeverity('all')
                    setIncidentStatus('active')
                  }}
                  onSelect={(incident) => {
                    setSelectedIncidentId(incident.id)
                    if (activeView === 'incidents') {
                      navigateTo('investigations', { incidentId: incident.id })
                    }
                  }}
                  onAcknowledge={handleAcknowledge}
                  onResolve={handleResolve}
                  onInvestigating={handleInvestigating}
                  onReopen={handleReopen}
                  onSuppress={handleSuppress}
                />
              </section>
            )}
            {showInvestigations && (
              <section id="investigations" className="grid-span-full">
                <div className="content-grid investigation-grid">
                  <InvestigationPanel
                    incident={selectedIncident}
                    investigation={displayedInvestigation}
                    queueStatus={queueState.data}
                    loading={selectedInvestigationState.loading}
                    error={selectedInvestigationState.error}
                    busy={manualBusy}
                    onInvestigate={handleInvestigate}
                    onApproveFollowup={handleApproveFollowup}
                    followups={followupState.data || []}
                    followupBusyId={followupBusyId}
                    onFeedback={handleInvestigationFeedback}
                  />
                  <InvestigationHistory
                    investigations={investigations}
                    loading={investigationsState.loading}
                    selectedId={selectedIncidentId}
                    onSelect={(incidentId) => {
                      setSelectedIncidentId(incidentId)
                      if (isOverview) {
                        document.querySelector('#investigations')?.scrollIntoView({ behavior: 'smooth', block: 'start' })
                      }
                    }}
                  />
                </div>
                {investigationsState.error && <div className="inline-notice"><AlertCircle size={15} /> Investigation history unavailable: {investigationsState.error}</div>}
                {queueState.error && <div className="inline-notice"><AlertCircle size={15} /> Investigation worker status unavailable: {queueState.error}</div>}
              </section>
            )}
            {showKnowledge && (
              <section id="knowledge" className="grid-span-full">
                <KnowledgeCenter
                  records={knowledgeState.data || []}
                  loading={knowledgeState.loading}
                  busyId={knowledgeBusyId}
                  onApprove={handleKnowledgeApprove}
                  onReject={handleKnowledgeReject}
                  onDeprecate={handleKnowledgeDeprecate}
                />
              </section>
            )}
          </div>

          <footer className="page-footer">
            <span><HardDrive size={13} /> Data from local Docker Engine</span>
            <span><Network size={13} /> API <StatusBadge value={healthState.data?.api === 'ok' ? 'healthy' : 'unknown'} /></span>
            <span><Cpu size={13} /> {containers.length} containers observed · {monitorState.data?.containers_observed ?? 0} in last poll</span>
            <span className="footer-model"><BrainCircuit size={13} /> {healthState.data?.ollama.model || queueState.data?.model || 'Local AI'}</span>
          </footer>
        </div>
      </main>
      <div className="sr-only" aria-live="polite">{queueState.data?.queue_depth ? `${queueState.data.queue_depth} investigations waiting` : 'No investigations waiting'}</div>
    </div>
  )
}
