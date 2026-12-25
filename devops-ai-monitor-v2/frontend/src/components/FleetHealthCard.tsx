import type { Incident } from '../types/api'

type Props = {
  totalContainers: number
  runningCount: number
  stoppedCount: number
  unhealthyCount: number
  incidents: Incident[]
}

const RADIUS = 38
const CIRCUMFERENCE = 2 * Math.PI * RADIUS

export function FleetHealthCard({
  totalContainers,
  runningCount,
  stoppedCount,
  unhealthyCount,
  incidents,
}: Props) {
  const healthyRunning = Math.max(0, runningCount - unhealthyCount)
  const fleetTotal = Math.max(1, totalContainers)

  const segments = [
    { key: 'healthy', label: 'Healthy', count: healthyRunning, color: '#22c55e' },
    { key: 'unhealthy', label: 'Unhealthy', count: unhealthyCount, color: '#ef4444' },
    { key: 'stopped', label: 'Stopped', count: stoppedCount, color: '#64748b' },
  ]

  let offset = 0
  const arcs = segments.map((segment) => {
    const length = totalContainers > 0 ? (segment.count / fleetTotal) * CIRCUMFERENCE : 0
    const arc = { ...segment, length, offset }
    offset += length
    return arc
  })

  const healthPct = totalContainers > 0 ? Math.round((healthyRunning / totalContainers) * 100) : 0

  const activeIncidents = incidents.filter((item) => !['resolved', 'suppressed'].includes(item.status))
  const criticalCount = activeIncidents.filter((item) => item.severity === 'critical').length
  const warningCount = activeIncidents.filter((item) => item.severity === 'warning').length
  const infoCount = activeIncidents.filter((item) => item.severity === 'info').length
  const resolvedCount = incidents.filter((item) => item.status === 'resolved').length
  const incTotal = Math.max(1, activeIncidents.length)

  return (
    <section className="overview-insights" aria-label="Fleet health and incident distribution">
      <article className="panel insight-card">
        <div className="insight-header">
          <div>
            <p className="eyebrow">FLEET AVAILABILITY</p>
            <h3>Container health mix</h3>
          </div>
          <span className="insight-badge">{totalContainers} total</span>
        </div>
        <div className="donut-layout">
          <div className="donut-wrap" aria-hidden="true">
            <svg width="96" height="96" viewBox="0 0 96 96">
              <circle
                cx="48"
                cy="48"
                r={RADIUS}
                fill="none"
                stroke="rgba(255,255,255,0.06)"
                strokeWidth="10"
              />
              {arcs.map((arc) => arc.length > 0 && (
                <circle
                  key={arc.key}
                  cx="48"
                  cy="48"
                  r={RADIUS}
                  fill="none"
                  stroke={arc.color}
                  strokeWidth="10"
                  strokeDasharray={`${arc.length} ${CIRCUMFERENCE - arc.length}`}
                  strokeDashoffset={-arc.offset}
                  strokeLinecap="butt"
                  transform="rotate(-90 48 48)"
                />
              ))}
            </svg>
            <div className="donut-center">
              <strong>{totalContainers > 0 ? `${healthPct}%` : '—'}</strong>
              <span>healthy</span>
            </div>
          </div>
          <ul className="insight-legend">
            {segments.map((segment) => (
              <li key={segment.key}>
                <span className="legend-dot" style={{ background: segment.color }} />
                <span className="legend-label">{segment.label}</span>
                <strong>{segment.count}</strong>
                <small>{totalContainers > 0 ? `${Math.round((segment.count / fleetTotal) * 100)}%` : '0%'}</small>
              </li>
            ))}
          </ul>
        </div>
      </article>

      <article className="panel insight-card">
        <div className="insight-header">
          <div>
            <p className="eyebrow">INCIDENT BREAKDOWN</p>
            <h3>Active severity distribution</h3>
          </div>
          <span className="insight-badge">{activeIncidents.length} active</span>
        </div>
        <div className="severity-bars">
          {[
            { label: 'Critical', count: criticalCount, tone: 'red' },
            { label: 'Warning', count: warningCount, tone: 'amber' },
            { label: 'Info', count: infoCount, tone: 'sky' },
          ].map((row) => (
            <div className="severity-bar-row" key={row.label}>
              <div className="severity-bar-meta">
                <span><i className={`legend-dot dot-${row.tone}`} />{row.label}</span>
                <strong>{row.count}</strong>
              </div>
              <div className="mini-bar-track">
                <div
                  className={`mini-bar-fill fill-${row.tone}`}
                  style={{ width: `${activeIncidents.length > 0 ? (row.count / incTotal) * 100 : 0}%` }}
                />
              </div>
            </div>
          ))}
        </div>
        <p className="insight-footnote">{resolvedCount} resolved incident{resolvedCount === 1 ? '' : 's'} retained in history</p>
      </article>
    </section>
  )
}
