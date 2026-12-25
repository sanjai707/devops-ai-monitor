export type ViewId = 'overview' | 'containers' | 'incidents' | 'investigations' | 'knowledge'

export type MetricRangeMinutes = 5 | 15 | 60 | 360 | 1440 | 10080

export const METRIC_TIME_RANGES: ReadonlyArray<{ minutes: MetricRangeMinutes; label: string; description: string }> = [
  { minutes: 5, label: '5m', description: 'last 5 minutes' },
  { minutes: 15, label: '15m', description: 'last 15 minutes' },
  { minutes: 60, label: '1h', description: 'last 1 hour' },
  { minutes: 360, label: '6h', description: 'last 6 hours' },
  { minutes: 1440, label: '24h', description: 'last 24 hours' },
  { minutes: 10080, label: '7d', description: 'last 7 days' },
]

export const VIEW_META: Record<ViewId, { label: string; breadcrumb: string; hash: string }> = {
  overview: { label: 'Overview', breadcrumb: 'Overview', hash: '#/overview' },
  containers: { label: 'Containers', breadcrumb: 'Containers', hash: '#/containers' },
  incidents: { label: 'Incidents', breadcrumb: 'Incident center', hash: '#/incidents' },
  investigations: { label: 'Investigations', breadcrumb: 'AI investigations', hash: '#/investigations' },
  knowledge: { label: 'Knowledge Center', breadcrumb: 'Knowledge Center', hash: '#/knowledge' },
}

export type RouteState = {
  view: ViewId
  containerId: string | null
  incidentId: number | null
  range: MetricRangeMinutes
  containerSearch: string
  containerStatus: string
  containerSort: string
  incidentSearch: string
  incidentSeverity: string
  incidentStatus: string
}

const VALID_RANGES = new Set<number>(METRIC_TIME_RANGES.map((item) => item.minutes))

export function isValidMetricRange(value: number): value is MetricRangeMinutes {
  return VALID_RANGES.has(value)
}

export function normalizeView(raw: string): ViewId {
  const cleaned = raw.replace(/^#\/?/, '').split('?')[0].trim().toLowerCase()
  switch (cleaned) {
    case 'containers':
    case 'infrastructure':
      return 'containers'
    case 'incidents':
      return 'incidents'
    case 'investigations':
      return 'investigations'
    case 'knowledge':
      return 'knowledge'
    case 'overview':
    case '':
    default:
      return 'overview'
  }
}

export function parseHashRoute(hash: string): RouteState {
  const trimmed = hash.trim()
  const [rawPath, rawQuery = ''] = trimmed.split('?')
  const params = new URLSearchParams(rawQuery)
  const view = normalizeView(rawPath)

  const parsedIncident = Number(params.get('incident'))
  const incidentId = Number.isInteger(parsedIncident) && parsedIncident > 0 ? parsedIncident : null

  const parsedRange = Number(params.get('range'))
  const range: MetricRangeMinutes = isValidMetricRange(parsedRange) ? parsedRange : 60

  return {
    view,
    containerId: params.get('container')?.trim() || null,
    incidentId,
    range,
    containerSearch: params.get('cq') || '',
    containerStatus: params.get('cstatus') || 'all',
    containerSort: params.get('csort') || 'name',
    incidentSearch: params.get('iq') || '',
    incidentSeverity: params.get('isev') || 'all',
    incidentStatus: params.get('istatus') || 'active',
  }
}

export function buildHashRoute(state: Partial<RouteState> & { view: ViewId }): string {
  const params = new URLSearchParams()
  if (state.containerId) params.set('container', state.containerId)
  if (state.incidentId && state.incidentId > 0) params.set('incident', String(state.incidentId))
  if (state.range && state.range !== 60) params.set('range', String(state.range))
  if (state.containerSearch) params.set('cq', state.containerSearch)
  if (state.containerStatus && state.containerStatus !== 'all') params.set('cstatus', state.containerStatus)
  if (state.containerSort && state.containerSort !== 'name') params.set('csort', state.containerSort)
  if (state.incidentSearch) params.set('iq', state.incidentSearch)
  if (state.incidentSeverity && state.incidentSeverity !== 'all') params.set('isev', state.incidentSeverity)
  if (state.incidentStatus && state.incidentStatus !== 'active') params.set('istatus', state.incidentStatus)
  const query = params.toString()
  return query ? `#/${state.view}?${query}` : `#/${state.view}`
}

export function metricRangeLabel(minutes: MetricRangeMinutes): string {
  return METRIC_TIME_RANGES.find((item) => item.minutes === minutes)?.description || `last ${minutes} minutes`
}
