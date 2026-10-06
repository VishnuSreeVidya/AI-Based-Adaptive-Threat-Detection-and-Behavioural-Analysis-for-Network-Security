import React from 'react'
import { FEATURE_LABELS } from '../../constants'
import { humanizeKey, clampScore, cn } from '../../utils/format'

// Feature keys the backend returns (sandbox collector aggregates).
const NUMERIC_FEATURE_KEYS = [
  'file_count',
  'bytes_read',
  'bytes_written',
  'data_volume',
  'connection_count',
  'failed_login_count',
  'new_destination_count',
  'destination_count',
  'access_frequency',
  'duration',
]

const EXCLUDED_KEYS = new Set(['scenario_id', 'event_count', 'behaviour_features'])

function numericValue(v) {
  const n = Number(v)
  return Number.isFinite(n) ? n : NaN
}

/**
 * Horizontal comparison bars for behaviour features.
 * Only renders keys the backend actually returned, normalised to the max
 * value within a single result so relative shape is preserved.
 */
export function DeviationBars({ deviations, className = '' }) {
  if (!deviations || typeof deviations !== 'object') return null

  const entries = []
  for (const key of NUMERIC_FEATURE_KEYS) {
    if (!(key in deviations)) continue
    let value = deviations[key]
    if (key === 'duration') value = Number(value).toFixed(1)
    const v = numericValue(deviations[key])
    if (!Number.isNaN(v)) entries.push({ key, value: v, display: value })
  }
  // Always show data the backend returned even if not in the curated list.
  for (const [key, value] of Object.entries(deviations)) {
    if (EXCLUDED_KEYS.has(key) || NUMERIC_FEATURE_KEYS.includes(key)) continue
    if (value && typeof value === 'object') continue
    const v = numericValue(value)
    if (!Number.isNaN(v)) entries.push({ key, value: v, display: value })
  }
  if (entries.length === 0) return null

  const max = Math.max(...entries.map((e) => e.value), 1)
  const median = entries.reduce((s, e) => s + e.value, 0) / entries.length
  const zone = clampScore((median / max) * 100)

  return (
    <div className={cn('bars', className)}>
      {entries.map((e) => {
        const fill = Math.max(0, Math.min(100, (e.value / max) * 100))
        const tone = fill >= 80 ? 'high' : fill >= 50 ? 'medium' : 'low'
        const label = FEATURE_LABELS[e.key] || humanizeKey(e.key)
        return (
          <div className="bar-row" key={e.key}>
            <span className="bar-label" title={label}>{label}</span>
            <span className="bar-track">
              <span
                className={cn('bar-fill', `bar-fill--${tone}`)}
                style={{ width: `${fill}%` }}
              />
            </span>
            <span className="bar-value">{e.display}</span>
          </div>
        )
      })}
    </div>
  )
}

export default DeviationBars