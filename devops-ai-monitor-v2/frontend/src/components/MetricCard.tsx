import type { LucideIcon } from 'lucide-react'

type Props = {
  label: string
  value: number | string
  detail: string
  trend?: string
  icon: LucideIcon
  tone: 'blue' | 'green' | 'amber' | 'red'
}

export function MetricCard({ label, value, detail, trend, icon: Icon, tone }: Props) {
  return (
    <article className={`metric-card metric-card-${tone}`}>
      <div className="metric-card-top">
        <p>{label}</p>
        <div className={`metric-icon metric-icon-${tone}`} aria-hidden="true">
          <Icon size={15} strokeWidth={2} />
        </div>
      </div>
      <div className="metric-card-value">
        <strong>{value}</strong>
        {trend && <span className={`metric-trend metric-trend-${tone}`}>{trend}</span>}
      </div>
      <span className="metric-card-detail">{detail}</span>
    </article>
  )
}
