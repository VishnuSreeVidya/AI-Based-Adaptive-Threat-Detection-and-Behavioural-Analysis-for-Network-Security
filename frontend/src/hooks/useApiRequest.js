import { useCallback, useEffect, useRef, useState } from 'react'

/**
 * Generic request hook built on the API service layer.
 *
 * - `lazy: true` -> do not auto-run on mount; use `trigger(args)`.
 * - `interval > 0` -> lightweight REST polling (no WebSockets in Phase 12).
 *
 * Returns { data, error, loading, trigger, retry }.
 * At most one request is in flight at any time.
 */
export function useApiRequest(fn, { lazy = false, interval = 0 } = {}) {
  const [data, setData] = useState(undefined)
  const [error, setError] = useState(null)
  const [loading, setLoading] = useState(!lazy)
  const inFlight = useRef(false)
  const fnRef = useRef(fn)
  fnRef.current = fn

  const run = useCallback(async (...args) => {
    if (inFlight.current) {
      return undefined
    }
    inFlight.current = true
    setLoading(true)
    setError(null)
    try {
      const result = await fnRef.current(...args)
      setData(result)
      setError(null)
      return result
    } catch (err) {
      setError(err)
      setData(undefined)
      return undefined
    } finally {
      inFlight.current = false
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    if (!lazy) {
      run()
    }
  }, [lazy, run])

  useEffect(() => {
    if (!interval || lazy) return undefined
    const id = setInterval(() => run(), interval)
    return () => clearInterval(id)
  }, [interval, lazy, run])

  const trigger = useCallback((...args) => run(...args), [run])
  const retry = useCallback(() => run(), [run])

  return { data, error, loading, trigger, retry }
}