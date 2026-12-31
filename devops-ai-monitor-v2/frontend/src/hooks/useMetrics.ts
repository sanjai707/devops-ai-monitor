import { useCallback, useEffect, useState } from 'react'
import { api } from '../services/api'
import type { Container, ContainerDiagnostics, ContainerMetrics, MetricPoint } from '../types/api'

const HISTORY_LIMIT = 48

export function useFleetSnapshot(pollIntervalMs = 7000) {
  const [containers, setContainers] = useState<Container[] | null>(null)
  const [diagnostics, setDiagnostics] = useState<Record<string, ContainerDiagnostics | null>>({})
  const [metrics, setMetrics] = useState<Record<string, ContainerMetrics | null>>({})
  const [history, setHistory] = useState<Record<string, MetricPoint[]>>({})
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [lastUpdated, setLastUpdated] = useState<number | null>(null)
  const [refreshTick, setRefreshTick] = useState(0)

  const refresh = useCallback(() => {
    setRefreshTick((tick) => tick + 1)
  }, [])

  useEffect(() => {
    let cancelled = false
    let timeout: ReturnType<typeof setTimeout> | undefined
    let controller: AbortController | null = null

    const poll = async () => {
      controller = new AbortController()
      try {
        const snapshot = await api.fleetSnapshot(controller.signal)
        if (cancelled) return
        const timestamp = Date.now()
        const runningIds = new Set(
          snapshot.containers
            .filter((container) => container.status.toLowerCase() === 'running')
            .map((container) => container.id),
        )
        const nextMetrics: Record<string, ContainerMetrics | null> = {}
        for (const container of snapshot.containers) {
          if (runningIds.has(container.id)) {
            nextMetrics[container.id] = snapshot.metrics[container.id] ?? null
          }
        }
        setContainers(snapshot.containers)
        setDiagnostics(snapshot.diagnostics || {})
        setMetrics(nextMetrics)
        setHistory((previous) => {
          const updated: Record<string, MetricPoint[]> = {}
          for (const container of snapshot.containers) {
            if (!runningIds.has(container.id)) continue
            updated[container.id] = [
              ...(previous[container.id] || []),
              { timestamp, metrics: nextMetrics[container.id] ?? null },
            ].slice(-HISTORY_LIMIT)
          }
          return updated
        })
        setError(null)
        setLastUpdated(timestamp)
      } catch (err) {
        if (cancelled || (err instanceof DOMException && err.name === 'AbortError')) return
        setError(err instanceof Error ? err.message : 'Unable to fetch fleet snapshot')
      } finally {
        if (!cancelled) {
          setLoading(false)
          timeout = setTimeout(poll, pollIntervalMs)
        }
      }
    }

    void poll()

    return () => {
      cancelled = true
      controller?.abort()
      if (timeout) clearTimeout(timeout)
    }
  }, [pollIntervalMs, refreshTick])

  return { containers, diagnostics, metrics, history, loading, error, lastUpdated, refresh }
}
