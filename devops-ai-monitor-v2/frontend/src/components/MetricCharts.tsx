import { Activity, ArrowDownToLine, ArrowUpFromLine, Clock, Cpu, MemoryStick } from 'lucide-react'
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import { formatBytes, formatDate, formatPercent } from '../utils/format'
import { METRIC_TIME_RANGES, metricRangeLabel, type MetricRangeMinutes } from '../utils/routing'
import type { ContainerMetrics, MetricHistoryResponse, MetricPoint } from '../types/api'

type ChartDatum = {
  time: string
  cpu: number | null
  memory: number | null
  networkRx: number | null
  networkTx: number | null
  networkRxRate: number | null
  networkTxRate: number | null
}

type Props = {
  metrics: ContainerMetrics | null
  history: MetricPoint[]
  containerName?: string
  loading: boolean
  persistedHistory?: MetricHistoryResponse | null
  historyLoading?: boolean
  historyError?: string | null
  rangeMinutes: MetricRangeMinutes
  onRangeChange: (minutes: MetricRangeMinutes) => void
}

function formatAxisTime(value: string | number, rangeMinutes: MetricRangeMinutes): string {
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return '—'
  if (rangeMinutes >= 1440) {
    return date.toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' })
  }
  return date.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: rangeMinutes <= 15 ? '2-digit' : undefined })
}

function UsageChart({ title, dataKey, color, data, formatter, emptyMessage, badgeText }: {
  title: string
  dataKey: keyof Omit<ChartDatum, 'time'>
  color: string
  data: ChartDatum[]
  formatter: (value: number) => string
  emptyMessage: string
  badgeText: string
}) {
  const validPointCount = data.filter((point) => point[dataKey] !== null).length
  return (
    <div className="chart-panel">
      <div className="chart-title">
        <span>{title}</span>
        <span className="chart-live"><i /> {badgeText}</span>
      </div>
      <div className="chart-area">
        {validPointCount < 2 ? (
          <div className="chart-empty"><Activity size={17} aria-hidden="true" /><span>{emptyMessage}</span></div>
        ) : (
          <ResponsiveContainer width="100%" height="100%">
            <AreaChart data={data} margin={{ top: 12, right: 14, left: 4, bottom: 2 }}>
              <defs>
                <linearGradient id={`fill-${dataKey}`} x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor={color} stopOpacity={0.32} />
                  <stop offset="70%" stopColor={color} stopOpacity={0.07} />
                  <stop offset="100%" stopColor={color} stopOpacity={0.0} />
                </linearGradient>
              </defs>
              <CartesianGrid stroke="rgba(255,255,255,0.06)" strokeDasharray="3 4" vertical={false} />
              <XAxis
                dataKey="time"
                tickLine={false}
                axisLine={false}
                tick={{ fill: '#7c8599', fontSize: 11 }}
                minTickGap={34}
              />
              <YAxis
                width={66}
                tickLine={false}
                axisLine={false}
                tick={{ fill: '#7c8599', fontSize: 11 }}
                tickFormatter={(value) => formatter(Number(value))}
              />
              <Tooltip
                contentStyle={{
                  background: 'rgba(20, 23, 31, 0.96)',
                  border: '1px solid rgba(255,255,255,0.12)',
                  borderRadius: 10,
                  boxShadow: '0 14px 36px rgba(0,0,0,0.48)',
                  color: '#eef1f6',
                  fontSize: 12,
                }}
                labelStyle={{ color: '#9aa3b5', marginBottom: 4 }}
                formatter={(value) => [value === null || value === undefined ? 'No sample' : formatter(Number(value)), title]}
              />
              <Area type="monotone" dataKey={dataKey} stroke={color} strokeWidth={2} fill={`url(#fill-${dataKey})`} connectNulls={false} isAnimationActive={false} activeDot={{ r: 4, strokeWidth: 0, fill: color }} />
            </AreaChart>
          </ResponsiveContainer>
        )}
      </div>
    </div>
  )
}

function CurrentValue({ icon: Icon, label, value, tone }: {
  icon: typeof Cpu
  label: string
  value: string
  tone: string
}) {
  return (
    <div className="current-value">
      <span className={`current-icon ${tone}`}><Icon size={15} /></span>
      <div><small>{label}</small><strong>{value}</strong></div>
    </div>
  )
}

export function MetricCharts({
  metrics,
  history,
  containerName,
  loading,
  persistedHistory,
  historyLoading = false,
  historyError = null,
  rangeMinutes,
  onRangeChange,
}: Props) {
  const windowMatches = persistedHistory?.window?.minutes === rangeMinutes
  const persistedSamples = windowMatches ? (persistedHistory?.samples || []) : []
  const persistedData: ChartDatum[] = persistedSamples.flatMap((sample) => sample.observed_at ? [{
    time: formatAxisTime(sample.observed_at, rangeMinutes),
    cpu: sample.cpu_percent,
    memory: sample.memory_percent,
    networkRx: sample.network_rx_bytes,
    networkTx: sample.network_tx_bytes,
    networkRxRate: sample.network_rx_rate_bytes_per_sec,
    networkTxRate: sample.network_tx_rate_bytes_per_sec,
  }] : [])

  const canFallbackToSession = rangeMinutes <= 60 && !historyLoading && !historyError && persistedData.length === 0
  const rollingData: ChartDatum[] = canFallbackToSession
    ? history.flatMap((point) => point.metrics ? [{
      time: formatAxisTime(point.timestamp, rangeMinutes),
      cpu: point.metrics.cpu_percent,
      memory: point.metrics.memory_percent,
      networkRx: point.metrics.network_rx_bytes,
      networkTx: point.metrics.network_tx_bytes,
      networkRxRate: null,
      networkTxRate: null,
    }] : [])
    : []

  const usingPersisted = persistedData.length > 0
  const usingSession = !usingPersisted && rollingData.length > 0
  const data = usingPersisted ? persistedData : rollingData
  const rangeDescription = metricRangeLabel(rangeMinutes)
  const sampleCount = windowMatches ? (persistedHistory?.summary?.sample_count ?? persistedData.length) : 0

  const badgeText = usingPersisted
    ? 'Persisted'
    : usingSession
      ? 'Session'
      : 'No data'

  const emptyMessage = historyLoading
    ? `Loading ${rangeDescription}…`
    : historyError
      ? `History unavailable for ${rangeDescription}`
      : !containerName
        ? 'Select a container to inspect metric history'
        : `No samples recorded in the ${rangeDescription}`

  const available = Boolean(metrics)
  const rx = metrics?.network_rx_bytes
  const tx = metrics?.network_tx_bytes

  return (
    <section className="panel metrics-panel">
      <div className="panel-header metrics-panel-header">
        <div>
          <p className="eyebrow">LIVE TELEMETRY</p>
          <h2>Resource utilization</h2>
          <p className="section-description">
            {containerName
              ? `Selected: ${containerName} · ${usingPersisted ? `${sampleCount} persisted samples (${rangeDescription})` : usingSession ? `Live session samples (${rangeDescription})` : `No persisted samples in ${rangeDescription}`}`
              : 'Select a container to view its metric history.'}
          </p>
        </div>
        <div className="metrics-header-controls">
          <div className="time-range-group" role="group" aria-label="Metric history time range">
            <Clock size={13} aria-hidden="true" className="time-range-icon" />
            {METRIC_TIME_RANGES.map((item) => (
              <button
                key={item.minutes}
                type="button"
                className={rangeMinutes === item.minutes ? 'time-range-button time-range-active' : 'time-range-button'}
                aria-pressed={rangeMinutes === item.minutes}
                aria-label={`Show ${item.description}`}
                onClick={() => onRangeChange(item.minutes)}
              >
                {item.label}
              </button>
            ))}
          </div>
          <span className="refresh-label"><i className="pulse-dot" /> Live poll 7s</span>
        </div>
      </div>
      <div className="current-values">
        <CurrentValue icon={Cpu} label="CPU utilization" value={available ? formatPercent(metrics?.cpu_percent) : 'Unavailable'} tone="blue" />
        <CurrentValue icon={MemoryStick} label="Memory utilization" value={available ? formatPercent(metrics?.memory_percent) : 'Unavailable'} tone="violet" />
        <CurrentValue icon={ArrowDownToLine} label="Network received" value={available ? formatBytes(rx) : 'Unavailable'} tone="green" />
        <CurrentValue icon={ArrowUpFromLine} label="Network sent" value={available ? formatBytes(tx) : 'Unavailable'} tone="amber" />
      </div>
      {historyError && (
        <div className="inline-notice notice-error" role="alert">
          Metric history API error for {rangeDescription}: {historyError}.
        </div>
      )}
      {!historyLoading && !historyError && containerName && !usingPersisted && !usingSession && (
        <div className="inline-notice" role="status">
          No persisted metric samples were recorded for <b>{containerName}</b> during the {rangeDescription}. Charts remain empty rather than showing synthetic zero values.
        </div>
      )}
      {!available && !loading && (
        <div className="inline-notice">
          Live metrics are unavailable for this container right now. Stopped containers do not expose live Docker stats.
        </div>
      )}
      <div className="chart-grid">
        <UsageChart title="CPU utilization" dataKey="cpu" color="#7c84ff" data={data} formatter={(value) => `${value.toFixed(0)}%`} emptyMessage={emptyMessage} badgeText={badgeText} />
        <UsageChart title="Memory utilization" dataKey="memory" color="#a78bfa" data={data} formatter={(value) => `${value.toFixed(0)}%`} emptyMessage={emptyMessage} badgeText={badgeText} />
        <UsageChart title="Network RX · cumulative" dataKey="networkRx" color="#22c55e" data={data} formatter={formatBytes} emptyMessage={emptyMessage} badgeText={badgeText} />
        <UsageChart title="Network TX · cumulative" dataKey="networkTx" color="#f59e0b" data={data} formatter={formatBytes} emptyMessage={emptyMessage} badgeText={badgeText} />
        <UsageChart title="Network RX · throughput" dataKey="networkRxRate" color="#38bdf8" data={data} formatter={(value) => `${formatBytes(value)}/s`} emptyMessage={usingSession ? 'Throughput requires persisted samples' : emptyMessage} badgeText={usingSession ? 'Unavailable' : badgeText} />
        <UsageChart title="Network TX · throughput" dataKey="networkTxRate" color="#f472b6" data={data} formatter={(value) => `${formatBytes(value)}/s`} emptyMessage={usingSession ? 'Throughput requires persisted samples' : emptyMessage} badgeText={usingSession ? 'Unavailable' : badgeText} />
      </div>
      <div className="network-note">
        <span><ArrowDownToLine size={13} /> RX <b>{available ? formatBytes(rx) : 'Unavailable'}</b></span>
        <span><ArrowUpFromLine size={13} /> TX <b>{available ? formatBytes(tx) : 'Unavailable'}</b></span>
        <p>Docker provides cumulative bytes since interface creation; throughput rates are computed from persisted samples.</p>
      </div>
      <span className="sr-only">Last metric refresh: {formatDate(Date.now())}</span>
    </section>
  )
}
