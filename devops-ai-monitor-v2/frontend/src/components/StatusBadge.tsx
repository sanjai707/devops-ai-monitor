type Props = {
  value: string | null | undefined
}

const BADGE_STYLES: Record<string, string> = {
  running: 'badge badge-green',
  healthy: 'badge badge-green',
  completed: 'badge badge-green',
  approved: 'badge badge-green',
  open: 'badge badge-red',
  critical: 'badge badge-red',
  unhealthy: 'badge badge-red',
  failed: 'badge badge-red',
  rejected: 'badge badge-red',
  warning: 'badge badge-amber',
  pending: 'badge badge-amber',
  paused: 'badge badge-amber',
  restarting: 'badge badge-amber',
  reopened: 'badge badge-amber',
  acknowledged: 'badge badge-accent',
  processing: 'badge badge-accent',
  investigating: 'badge badge-accent',
  info: 'badge badge-sky',
  exited: 'badge badge-slate',
  dead: 'badge badge-slate',
  resolved: 'badge badge-slate',
  suppressed: 'badge badge-slate',
  deprecated: 'badge badge-slate',
  unknown: 'badge badge-slate',
}

export function StatusBadge({ value }: Props) {
  const status = (value || 'unknown').toLowerCase()
  const label = status.replaceAll('_', ' ')

  return (
    <span className={BADGE_STYLES[status] || BADGE_STYLES.unknown}>
      <span className="badge-dot" aria-hidden="true" />
      {label}
    </span>
  )
}
