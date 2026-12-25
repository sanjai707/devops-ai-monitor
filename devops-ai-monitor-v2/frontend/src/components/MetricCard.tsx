import type { LucideIcon } from 'lucide-react'

type Props = {
  label: string
  value: number | string
  detail: string
  trend?: string
  icon: LucideIcon
  tone: 'neutral' | 'blue' | 'green' | 'amber' | 'red'
  headline?: boolean
  sparkline?: number[]
}

function Sparkline({ points, stroke }: { points: number[]; stroke: string }) {
  if (points.length < 2) return null
  const width = 92
  const height = 28
  const min = Math.min(...points)
  const max = Math.max(...points)
  const span = Math.max(1, max - min)
  const coords = points.map((value, index) => {
    const x = (index / (points.length - 1)) * width
    const y = height - 3 - ((value - min) / span) * (height - 6)
    return `${x.toFixed(1)},${y.toFixed(1)}`
  })
  const d = `M ${coords.join(' L ')}`
  const areaD = `${d} L ${width},${height} L 0,${height} Z`

  return (
    <svg className="kpi-sparkline" width={width} height={height} viewBox={`0 0 ${width} ${height}`} aria-hidden="true">
      <path d={areaD} fill={stroke} fillOpacity="0.12" />
      <path d={d} fill="none" stroke={stroke} strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  )
}

export function MetricCard({ label, value, detail, trend, icon: Icon, tone, headline = false, sparkline }: Props) {
  const sparkStroke = tone === 'red' ? 'var(--red)' : tone === 'amber' ? 'var(--amber)' : tone === 'green' ? 'var(--green)' : 'var(--accent)'
  return (
    <article className={`metric-card metric-card-${tone} ${headline ? 'metric-card-headline' : ''}`}>
      <div className="metric-card-top">
        <p>{label}</p>
        <div className={`metric-icon metric-icon-${tone}`} aria-hidden="true">
          <Icon size={14} strokeWidth={1.9} />
        </div>
      </div>
      <div className="metric-card-row">
        <div className="metric-card-value">
          <strong>{value}</strong>
          {trend && <span className={`metric-trend metric-trend-${tone}`}>{trend}</span>}
        </div>
        {sparkline && sparkline.length >= 2 && <Sparkline points={sparkline} stroke={sparkStroke} />}
      </div>
      <span className="metric-card-detail">{detail}</span>
    </article>
  )
}
