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
  theme?: 'dark' | 'light'
}

function formatAxisTime(value: string | number, rangeMinutes: MetricRangeMinutes): string {
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return '—'
  if (rangeMinutes >= 1440) {
    return date.toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' })
  }
  return date.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: rangeMinutes <= 15 ? '2-digit' : undefined })
}

function UsageChart({ title, dataKey, color, data, formatter, emptyMessage, badgeText, theme }: {
  title: string
  dataKey: keyof Omit<ChartDatum, 'time'>
  color: string
  data: ChartDatum[]
  formatter: (value: number) => string
  emptyMessage: string
  badgeText: string
  theme: 'dark' | 'light'
}) {
  const isLight = theme === 'light'
  const gridColor = isLight ? '#e6e9f0' : '#262b35'
  const tickColor = isLight ? '#606878' : '#7e8694'
  const tooltipStyle = {
    background: isLight ? '#ffffff' : '#14161c',
    border: isLight ? '1px solid #d5dae3' : '1px solid #303642',
    borderRadius: 8,
    boxShadow: isLight ? '0 8px 24px rgba(15, 23, 42, 0.12)' : '0 8px 24px rgba(0,0,0,0.45)',
    color: isLight ? '#14171f' : '#e6e9ef',
    fontSize: 12,
  }
  const tooltipLabelColor = isLight ? '#606878' : '#9aa2b1'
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
                  <stop offset="0%" stopColor={color} stopOpacity={isLight ? 0.18 : 0.2} />
                  <stop offset="100%" stopColor={color} stopOpacity={0.0} />
                </linearGradient>
              </defs>
              <CartesianGrid stroke={gridColor} strokeDasharray="2 4" vertical={false} />
              <XAxis
                dataKey="time"
                tickLine={false}
                axisLine={false}
                tick={{ fill: tickColor, fontSize: 11 }}
                minTickGap={34}
              />
              <YAxis
                width={66}
                tickLine={false}
                axisLine={false}
                tick={{ fill: tickColor, fontSize: 11 }}
                tickFormatter={(value) => formatter(Number(value))}
              />
              <Tooltip
                contentStyle={tooltipStyle}
                labelStyle={{ color: tooltipLabelColor, marginBottom: 4 }}
                formatter={(value) => [value === null || value === undefined ? 'No sample' : formatter(Number(value)), title]}
              />
              <Area type="monotone" dataKey={dataKey} stroke={color} strokeWidth={1.75} fill={`url(#fill-${dataKey})`} connectNulls={false} isAnimationActive={false} activeDot={{ r: 3.5, strokeWidth: 0, fill: color }} />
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
  theme = 'dark',
}: Props) {
  const isLight = theme === 'light'
  const palette = {
    cpu: isLight ? '#4f5ae0' : '#6e7bf2',
    memory: isLight ? '#647087' : '#8c96b0',
    rx: isLight ? '#1f86a8' : '#52a8c7',
    tx: isLight ? '#738096' : '#6f7d91',
  }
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
      {windowMatches && persistedHistory?.rollup && persistedHistory.rollup.sample_count > 0 && (
        <div className="rollup-strip" aria-label="Metric rollup summary">
          <span className="rollup-label">Rollup ({persistedHistory.rollup.sample_count} samples)</span>
          {persistedHistory.rollup.metrics.cpu_percent && (
            <span className="rollup-chip">
              <span>CPU avg/p95/max</span>
              <strong>
                {formatPercent(persistedHistory.rollup.metrics.cpu_percent.avg)} / {formatPercent(persistedHistory.rollup.metrics.cpu_percent.p95)} / {formatPercent(persistedHistory.rollup.metrics.cpu_percent.max)}
              </strong>
            </span>
          )}
          {persistedHistory.rollup.metrics.memory_percent && (
            <span className="rollup-chip">
              <span>Mem avg/p95/max</span>
              <strong>
                {formatPercent(persistedHistory.rollup.metrics.memory_percent.avg)} / {formatPercent(persistedHistory.rollup.metrics.memory_percent.p95)} / {formatPercent(persistedHistory.rollup.metrics.memory_percent.max)}
              </strong>
            </span>
          )}
          <span className={`rollup-chip ${persistedHistory.rollup.gap_count > 0 ? 'rollup-chip-warn' : ''}`}>
            <span>Gaps</span>
            <strong>{persistedHistory.rollup.gap_count}</strong>
          </span>
          <span className={`rollup-chip ${persistedHistory.rollup.counter_resets > 0 ? 'rollup-chip-warn' : ''}`}>
            <span>Resets</span>
            <strong>{persistedHistory.rollup.counter_resets}</strong>
          </span>
          {persistedHistory.baseline_shadow && (
            <span className="rollup-chip">
              <span>Shadow baseline</span>
              <strong>
                {persistedHistory.baseline_shadow.status === 'evaluated'
                  ? (persistedHistory.baseline_shadow.any_would_flag ? 'deviation noted' : 'within band')
                  : 'warming up'}
              </strong>
            </span>
          )}
        </div>
      )}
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
        <UsageChart theme={theme} title="CPU utilization" dataKey="cpu" color={palette.cpu} data={data} formatter={(value) => `${value.toFixed(0)}%`} emptyMessage={emptyMessage} badgeText={badgeText} />
        <UsageChart theme={theme} title="Memory utilization" dataKey="memory" color={palette.memory} data={data} formatter={(value) => `${value.toFixed(0)}%`} emptyMessage={emptyMessage} badgeText={badgeText} />
        <UsageChart theme={theme} title="Network RX · cumulative" dataKey="networkRx" color={palette.rx} data={data} formatter={formatBytes} emptyMessage={emptyMessage} badgeText={badgeText} />
        <UsageChart theme={theme} title="Network TX · cumulative" dataKey="networkTx" color={palette.tx} data={data} formatter={formatBytes} emptyMessage={emptyMessage} badgeText={badgeText} />
        <UsageChart theme={theme} title="Network RX · throughput" dataKey="networkRxRate" color={palette.rx} data={data} formatter={(value) => `${formatBytes(value)}/s`} emptyMessage={usingSession ? 'Throughput requires persisted samples' : emptyMessage} badgeText={usingSession ? 'Unavailable' : badgeText} />
        <UsageChart theme={theme} title="Network TX · throughput" dataKey="networkTxRate" color={palette.tx} data={data} formatter={(value) => `${formatBytes(value)}/s`} emptyMessage={usingSession ? 'Throughput requires persisted samples' : emptyMessage} badgeText={usingSession ? 'Unavailable' : badgeText} />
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
