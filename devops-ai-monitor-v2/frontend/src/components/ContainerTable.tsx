import { ArrowUpDown, ArrowUpRight, Search, Server, X } from 'lucide-react'
import { useMemo } from 'react'
import { StatusBadge } from './StatusBadge'
import type { Container, ContainerDiagnostics, ContainerMetrics } from '../types/api'
import { formatDate, formatPercent, shortId } from '../utils/format'

export type ContainerSortKey = 'name' | 'status' | 'cpu_desc' | 'memory_desc' | 'restarts_desc'

type Props = {
  containers: Container[]
  metrics: Record<string, ContainerMetrics | null>
  diagnostics: Record<string, ContainerDiagnostics | null>
  selectedId: string | null
  lastUpdated: number | null
  loading: boolean
  search: string
  statusFilter: string
  sortBy: ContainerSortKey
  onSearchChange: (value: string) => void
  onStatusFilterChange: (value: string) => void
  onSortChange: (value: ContainerSortKey) => void
  onClearFilters: () => void
  onSelect: (id: string) => void
}

const VALID_SORT_KEYS: ContainerSortKey[] = ['name', 'status', 'cpu_desc', 'memory_desc', 'restarts_desc']

function normalizeSort(sortBy: string): ContainerSortKey {
  return VALID_SORT_KEYS.includes(sortBy as ContainerSortKey) ? (sortBy as ContainerSortKey) : 'name'
}

export function ContainerTable({
  containers,
  metrics,
  diagnostics,
  selectedId,
  lastUpdated,
  loading,
  search,
  statusFilter,
  sortBy,
  onSearchChange,
  onStatusFilterChange,
  onSortChange,
  onClearFilters,
  onSelect,
}: Props) {
  const activeSort = normalizeSort(sortBy)
  const hasFilters = Boolean(search.trim()) || statusFilter !== 'all' || activeSort !== 'name'

  const filtered = useMemo(() => {
    const needle = search.trim().toLowerCase()
    const matches = containers.filter((container) => {
      const detail = diagnostics[container.id]
      const matchesText = !needle || `${container.name} ${container.id} ${container.image}`.toLowerCase().includes(needle)
      const normalizedStatus = container.status.toLowerCase()
      const matchesStatus = statusFilter === 'all'
        || (statusFilter === 'unhealthy'
          ? detail?.health_status?.toLowerCase() === 'unhealthy'
          : normalizedStatus === statusFilter)
      return matchesText && matchesStatus
    })

    return [...matches].sort((left, right) => {
      if (activeSort === 'status') {
        const cmp = left.status.localeCompare(right.status)
        return cmp !== 0 ? cmp : left.name.localeCompare(right.name)
      }
      if (activeSort === 'cpu_desc') {
        const l = metrics[left.id]?.cpu_percent ?? -1
        const r = metrics[right.id]?.cpu_percent ?? -1
        return r !== l ? r - l : left.name.localeCompare(right.name)
      }
      if (activeSort === 'memory_desc') {
        const l = metrics[left.id]?.memory_percent ?? -1
        const r = metrics[right.id]?.memory_percent ?? -1
        return r !== l ? r - l : left.name.localeCompare(right.name)
      }
      if (activeSort === 'restarts_desc') {
        const l = diagnostics[left.id]?.restart_count ?? -1
        const r = diagnostics[right.id]?.restart_count ?? -1
        return r !== l ? r - l : left.name.localeCompare(right.name)
      }
      return left.name.localeCompare(right.name)
    })
  }, [containers, diagnostics, metrics, search, statusFilter, activeSort])

  const sortAttr = (key: ContainerSortKey): 'ascending' | 'descending' | 'none' => {
    if (activeSort !== key) return 'none'
    return key === 'name' || key === 'status' ? 'ascending' : 'descending'
  }

  return (
    <section className="panel">
      <div className="panel-header table-panel-header">
        <div>
          <p className="eyebrow">DOCKER ENGINE</p>
          <div className="panel-title-row">
            <h2>Containers</h2>
            <span className="count-chip">{filtered.length === containers.length ? containers.length : `${filtered.length} of ${containers.length}`}</span>
          </div>
          <p className="section-description">Infrastructure inventory and current resource usage.</p>
        </div>
        <div className="table-controls">
          <label className="search-field">
            <Search size={15} aria-hidden="true" />
            <input
              aria-label="Search containers"
              value={search}
              onChange={(event) => onSearchChange(event.target.value)}
              placeholder="Search containers"
            />
            {search && (
              <button
                type="button"
                className="input-clear-button"
                aria-label="Clear container search"
                onClick={() => onSearchChange('')}
              >
                <X size={12} aria-hidden="true" />
              </button>
            )}
          </label>
          <select
            aria-label="Filter containers by status"
            value={statusFilter}
            onChange={(event) => onStatusFilterChange(event.target.value)}
          >
            <option value="all">All statuses</option>
            <option value="running">Running</option>
            <option value="exited">Stopped</option>
            <option value="paused">Paused</option>
            <option value="unhealthy">Unhealthy</option>
          </select>
          <label className="select-with-icon">
            <ArrowUpDown size={14} aria-hidden="true" />
            <select
              aria-label="Sort containers"
              value={activeSort}
              onChange={(event) => onSortChange(normalizeSort(event.target.value))}
            >
              <option value="name">Sort: Name</option>
              <option value="status">Sort: Status</option>
              <option value="cpu_desc">Sort: CPU (high)</option>
              <option value="memory_desc">Sort: Memory (high)</option>
              <option value="restarts_desc">Sort: Restarts (high)</option>
            </select>
          </label>
          {hasFilters && (
            <button type="button" className="small-action clear-filter-button" onClick={onClearFilters}>
              Reset
            </button>
          )}
        </div>
      </div>
      <div className="filter-chip-row" aria-label="Quick container status filters">
        {[
          { value: 'all', label: 'All' },
          { value: 'running', label: 'Running' },
          { value: 'unhealthy', label: 'Unhealthy' },
          { value: 'exited', label: 'Stopped' },
          { value: 'paused', label: 'Paused' },
        ].map((chip) => (
          <button
            key={chip.value}
            type="button"
            className={statusFilter === chip.value ? 'filter-chip filter-chip-active' : 'filter-chip'}
            aria-pressed={statusFilter === chip.value}
            onClick={() => onStatusFilterChange(chip.value)}
          >
            {chip.label}
          </button>
        ))}
      </div>
      <div className="table-wrap table-sticky-wrap">
        <table aria-busy={loading}>
          <thead>
            <tr>
              <th scope="col" aria-sort={sortAttr('name')}>
                <button type="button" className="th-sort-button" onClick={() => onSortChange('name')}>Container</button>
              </th>
              <th scope="col" aria-sort={sortAttr('status')}>
                <button type="button" className="th-sort-button" onClick={() => onSortChange('status')}>Status</button>
              </th>
              <th scope="col">Health</th>
              <th scope="col" aria-sort={sortAttr('cpu_desc')}>
                <button type="button" className="th-sort-button" onClick={() => onSortChange('cpu_desc')}>CPU</button>
              </th>
              <th scope="col" aria-sort={sortAttr('memory_desc')}>
                <button type="button" className="th-sort-button" onClick={() => onSortChange('memory_desc')}>Memory</button>
              </th>
              <th scope="col" aria-sort={sortAttr('restarts_desc')}>
                <button type="button" className="th-sort-button" onClick={() => onSortChange('restarts_desc')}>Restarts</button>
              </th>
              <th scope="col">Last updated</th>
              <th scope="col"><span className="sr-only">Inspect</span></th>
            </tr>
          </thead>
          <tbody>
            {loading && containers.length === 0 && [0, 1, 2].map((row) => (
              <tr className="skeleton-row" key={`skeleton-${row}`} aria-hidden="true">
                <td colSpan={8}><div className="skeleton-bar" /></td>
              </tr>
            ))}
            {filtered.map((container) => {
              const metric = metrics[container.id]
              const detail = diagnostics[container.id]
              return (
                <tr key={container.id} className={selectedId === container.id ? 'selected-row' : ''} onClick={() => onSelect(container.id)}>
                  <td>
                    <div className="container-cell"><span className="container-symbol"><Server size={15} /></span><span><strong>{container.name}</strong><small>{shortId(container.id)} · {container.image}</small></span></div>
                  </td>
                  <td><StatusBadge value={container.status} /></td>
                  <td>{detail?.health_status ? <StatusBadge value={detail.health_status} /> : <span className="muted-text">No probe</span>}</td>
                  <td><MetricCell value={metric?.cpu_percent} /></td>
                  <td><MetricCell value={metric?.memory_percent} /></td>
                  <td className="numeric-cell">{detail?.restart_count ?? '—'}</td>
                  <td className="date-cell">{container.status === 'running' && metric ? formatDate(lastUpdated) : 'Unavailable'}</td>
                  <td><button type="button" className="icon-button row-open" aria-label={`View ${container.name}`} onClick={(event) => { event.stopPropagation(); onSelect(container.id) }}><ArrowUpRight size={15} /></button></td>
                </tr>
              )
            })}
            {!loading && filtered.length === 0 && (
              <tr>
                <td colSpan={8}>
                  <div className="empty-state">
                    <span className="empty-icon"><Server size={20} aria-hidden="true" /></span>
                    <span>{containers.length ? 'No containers match your filters.' : 'No containers returned by Docker.'}</span>
                    {containers.length > 0 && hasFilters && (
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

function MetricCell({ value }: { value?: number }) {
  if (value === undefined) return <span className="muted-text">—</span>
  const clamped = Math.max(0, Math.min(100, value))
  const tone = value >= 90 ? 'danger' : value >= 75 ? 'warning' : 'good'
  return (
    <div className="metric-bar-cell">
      <div className="mini-bar-track" aria-hidden="true">
        <div className={`mini-bar-fill fill-${tone}`} style={{ width: `${clamped}%` }} />
      </div>
      <span className={`metric-cell metric-${tone}`}>{formatPercent(value)}</span>
    </div>
  )
}
