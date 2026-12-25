import { Check, CheckCheck, Filter, Search, ShieldAlert, X } from 'lucide-react'
import { useMemo } from 'react'
import type { Incident } from '../types/api'
import { formatDate } from '../utils/format'
import { StatusBadge } from './StatusBadge'

type Props = {
  incidents: Incident[]
  loading: boolean
  selectedId: number | null
  busyId: number | null
  search: string
  severityFilter: string
  statusFilter: string
  onSearchChange: (value: string) => void
  onSeverityFilterChange: (value: string) => void
  onStatusFilterChange: (value: string) => void
  onClearFilters: () => void
  onSelect: (incident: Incident) => void
  onAcknowledge: (id: number) => void
  onResolve: (id: number) => void
  onInvestigating: (id: number) => void
  onReopen: (id: number) => void
  onSuppress: (id: number) => void
}

export function IncidentCenter({
  incidents,
  loading,
  selectedId,
  busyId,
  search,
  severityFilter,
  statusFilter,
  onSearchChange,
  onSeverityFilterChange,
  onStatusFilterChange,
  onClearFilters,
  onSelect,
  onAcknowledge,
  onResolve,
  onInvestigating,
  onReopen,
  onSuppress,
}: Props) {
  const activeCount = incidents.filter((incident) =>
    !['resolved', 'suppressed'].includes(incident.status),
  ).length
  const hasFilters = Boolean(search.trim()) || severityFilter !== 'all' || statusFilter !== 'active'

  const filtered = useMemo(() => {
    const needle = search.trim().toLowerCase()
    return incidents.filter((incident) => {
      const severityMatch = severityFilter === 'all' || incident.severity.toLowerCase() === severityFilter
      const statusMatch = statusFilter === 'all' || (
        statusFilter === 'active'
          ? !['resolved', 'suppressed'].includes(incident.status)
          : incident.status === statusFilter
      )
      const searchMatch = !needle || `#${incident.id} ${incident.title} ${incident.container_name} ${incident.type}`
        .toLowerCase()
        .includes(needle)
      return severityMatch && statusMatch && searchMatch
    })
  }, [incidents, search, severityFilter, statusFilter])

  return (
    <section className="panel">
      <div className="panel-header table-panel-header">
        <div>
          <p className="eyebrow">ALERT MANAGEMENT</p>
          <div className="panel-title-row">
            <h2>Incident center</h2>
            <span className={`count-chip ${activeCount ? 'count-alert' : ''}`}>
              {hasFilters ? `${filtered.length} shown · ${activeCount} active` : `${activeCount} active`}
            </span>
          </div>
          <p className="section-description">Review evidence, acknowledge alerts, and track resolution.</p>
        </div>
        <div className="table-controls">
          <label className="search-field">
            <Search size={14} aria-hidden="true" />
            <input
              aria-label="Search incidents"
              value={search}
              onChange={(event) => onSearchChange(event.target.value)}
              placeholder="Search incidents"
            />
            {search && (
              <button
                type="button"
                className="input-clear-button"
                aria-label="Clear incident search"
                onClick={() => onSearchChange('')}
              >
                <X size={12} aria-hidden="true" />
              </button>
            )}
          </label>
          <label className="select-with-icon">
            <Filter size={14} aria-hidden="true" />
            <select
              aria-label="Filter incidents by severity"
              value={severityFilter}
              onChange={(event) => onSeverityFilterChange(event.target.value)}
            >
              <option value="all">All severity</option>
              <option value="critical">Critical</option>
              <option value="warning">Warning</option>
              <option value="info">Info</option>
            </select>
          </label>
          <select
            aria-label="Filter incidents by status"
            value={statusFilter}
            onChange={(event) => onStatusFilterChange(event.target.value)}
          >
            <option value="active">Active</option>
            <option value="all">All incidents</option>
            <option value="open">Open</option>
            <option value="acknowledged">Acknowledged</option>
            <option value="investigating">Investigating</option>
            <option value="reopened">Reopened</option>
            <option value="resolved">Resolved</option>
            <option value="suppressed">Suppressed</option>
          </select>
          {hasFilters && (
            <button type="button" className="small-action clear-filter-button" onClick={onClearFilters}>
              Reset
            </button>
          )}
        </div>
      </div>
      <div className="filter-chip-row" aria-label="Quick incident severity filters">
        {[
          { value: 'all', label: 'All severities' },
          { value: 'critical', label: 'Critical', dot: 'red' },
          { value: 'warning', label: 'Warning', dot: 'amber' },
          { value: 'info', label: 'Info', dot: 'sky' },
        ].map((chip) => (
          <button
            key={chip.value}
            type="button"
            className={severityFilter === chip.value ? 'filter-chip filter-chip-active' : 'filter-chip'}
            aria-pressed={severityFilter === chip.value}
            onClick={() => onSeverityFilterChange(chip.value)}
          >
            {chip.dot && <span className={`legend-dot dot-${chip.dot}`} aria-hidden="true" />}
            {chip.label}
          </button>
        ))}
      </div>
      <div className="table-wrap table-sticky-wrap">
        <table aria-busy={loading}>
          <thead><tr><th scope="col">Incident</th><th scope="col">Severity</th><th scope="col">Status</th><th scope="col">Created</th><th scope="col">Acknowledgement</th><th scope="col">Actions</th></tr></thead>
          <tbody>
            {loading && incidents.length === 0 && [0, 1, 2].map((row) => (
              <tr className="skeleton-row" key={`inc-skeleton-${row}`} aria-hidden="true">
                <td colSpan={6}><div className="skeleton-bar" /></td>
              </tr>
            ))}
            {filtered.map((incident) => (
              <tr
                key={incident.id}
                className={`incident-row incident-severity-${incident.severity.toLowerCase()} ${selectedId === incident.id ? 'selected-row' : ''}`}
                onClick={() => onSelect(incident)}
              >
                <td><button type="button" className="incident-title-button" onClick={(event) => { event.stopPropagation(); onSelect(incident) }}><span className={`severity-mark ${incident.severity}`} /><span><strong>{incident.title}</strong><small>#{incident.id} · {incident.container_name} · {incident.type}</small></span></button></td>
                <td><StatusBadge value={incident.severity} /></td>
                <td><StatusBadge value={incident.status} /></td>
                <td className="date-cell">{formatDate(incident.created_at)}</td>
                <td>{incident.acknowledged_at ? <span className="acknowledged-label"><Check size={13} /> Acknowledged</span> : <span className="muted-text">Awaiting review</span>}</td>
                <td>
                  <div className="row-actions">
                    {incident.status === 'open' && <button type="button" className="small-action" disabled={busyId === incident.id} onClick={(event) => { event.stopPropagation(); onAcknowledge(incident.id) }}><Check size={13} /> Ack</button>}
                    {(incident.status === 'open' || incident.status === 'acknowledged') && <button type="button" className="small-action" disabled={busyId === incident.id} onClick={(event) => { event.stopPropagation(); onInvestigating(incident.id) }}>Investigating</button>}
                    {incident.status !== 'resolved' && <button type="button" className="small-action resolve-action" disabled={busyId === incident.id} onClick={(event) => { event.stopPropagation(); onResolve(incident.id) }}><CheckCheck size={13} /> Resolve</button>}
                    {(incident.status === 'resolved' || incident.status === 'suppressed') && <button type="button" className="small-action" disabled={busyId === incident.id} onClick={(event) => { event.stopPropagation(); onReopen(incident.id) }}>Reopen</button>}
                    {(incident.status === 'open' || incident.status === 'acknowledged') && <button type="button" className="small-action" disabled={busyId === incident.id} onClick={(event) => { event.stopPropagation(); onSuppress(incident.id) }}>Suppress</button>}
                  </div>
                </td>
              </tr>
            ))}
            {!loading && filtered.length === 0 && (
              <tr>
                <td colSpan={6}>
                  <div className="empty-state">
                    <span className="empty-icon"><ShieldAlert size={20} aria-hidden="true" /></span>
                    <span>{incidents.length ? 'No incidents match these filters.' : 'No incidents recorded. Monitoring is active.'}</span>
                    {incidents.length > 0 && hasFilters && (
                      <button type="button" className="small-action" onClick={onClearFilters}>Clear filters</button>
                    )}
                  </div>
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </section>
  )
}
