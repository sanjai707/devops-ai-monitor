import { useEffect, useState } from 'react'

export type PollState<T> = {
  data: T | null
  error: string | null
  loading: boolean
  lastUpdated: number | null
  refresh: () => void
}

export function usePolling<T>(
  loader: (signal: AbortSignal) => Promise<T>,
  intervalMs: number,
  dependencies: unknown[] = [],
): PollState<T> {
  const [data, setData] = useState<T | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [loading, setLoading] = useState(true)
  const [lastUpdated, setLastUpdated] = useState<number | null>(null)
  const [refreshVersion, setRefreshVersion] = useState(0)

  useEffect(() => {
    let cancelled = false
    let timeout: ReturnType<typeof setTimeout> | undefined
    const controller = new AbortController()

    let inFlight = false

    const poll = async () => {
      if (cancelled || document.hidden || inFlight) return
      inFlight = true
      try {
        const result = await loader(controller.signal)
        if (!cancelled) {
          setData(result)
          setError(null)
          setLastUpdated(Date.now())
        }
      } catch (pollError) {
        if (!cancelled && !controller.signal.aborted) {
          setError(pollError instanceof Error ? pollError.message : 'Unable to load data')
        }
      } finally {
        inFlight = false
        if (!cancelled) {
          setLoading(false)
          if (!document.hidden) timeout = setTimeout(poll, intervalMs)
        }
      }
    }

    const onVisibilityChange = () => {
      if (document.hidden) {
        if (timeout) clearTimeout(timeout)
        timeout = undefined
      } else {
        void poll()
      }
    }
    document.addEventListener('visibilitychange', onVisibilityChange)

    setLoading((current) => current && data === null)
    void poll()

    return () => {
      cancelled = true
      document.removeEventListener('visibilitychange', onVisibilityChange)
      controller.abort()
      if (timeout) clearTimeout(timeout)
    }
    // Loaders are memoized at call sites; extra dependencies control refetches.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [intervalMs, refreshVersion, ...dependencies])

  return {
    data,
    error,
    loading,
    lastUpdated,
    refresh: () => setRefreshVersion((version) => version + 1),
  }
}
