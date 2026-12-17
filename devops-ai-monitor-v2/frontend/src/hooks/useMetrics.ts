import { useEffect, useState } from 'react'
import type { Container, ContainerMetrics, MetricPoint } from '../types/api'

const HISTORY_LIMIT = 48

export function useMetrics(
  containers: Container[],
  containerKey: string,
  metrics: Record<string, ContainerMetrics | null>,
  snapshotAt: number | null,
) {
  const [history, setHistory] = useState<Record<string, MetricPoint[]>>({})

  useEffect(() => {
    if (snapshotAt === null) return
    const running = containers.filter((container) => container.status === 'running')
    const runningIds = new Set(running.map((container) => container.id))
    setHistory((previous) => {
      const updated = Object.fromEntries(
        Object.entries(previous).filter(([id]) => runningIds.has(id)),
      ) as Record<string, MetricPoint[]>
      for (const container of running) {
        updated[container.id] = [
          ...(previous[container.id] || []),
          { timestamp: snapshotAt, metrics: metrics[container.id] ?? null },
        ].slice(-HISTORY_LIMIT)
      }
      return updated
    })
  // The overview timestamp marks each successful combined snapshot.
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [containerKey, snapshotAt])

  return {
    metrics,
    history,
    loading: snapshotAt === null,
    lastUpdated: snapshotAt,
  }
}
