import { RISK_ZONES } from '../constants'

/** Clamp a numeric score to the valid 0-100 range. */
export function clampScore(value) {
  const n = Number(value)
  if (!Number.isFinite(n)) return 0
  return Math.min(100, Math.max(0, n))
}

/** Format a risk score with a single decimal. */
export function formatScore(value) {
  const n = Number(value)
  if (!Number.isFinite(n)) return '—'
  return `${Math.round(n * 10) / 10}`
}

/** Map a risk score to its zone descriptor. */
export function zoneForScore(value) {
  const score = clampScore(value)
  const zone = RISK_ZONES.find((z) => score >= z.min && score < z.max) || RISK_ZONES[RISK_ZONES.length - 1]
  return { ...zone, score }
}

/** Humanise a snake_case/camelCase backend key into a display label. */
export function humanizeKey(key) {
  const s = String(key)
    .replace(/_/g, ' ')
    .replace(/([a-z])([A-Z])/g, '$1 $2')
    .toLowerCase()
  return s.charAt(0).toUpperCase() + s.slice(1)
}

/** Format a unix epoch timestamp as HH:MM:SS. */
export function formatTime(ts) {
  const n = Number(ts)
  if (!Number.isFinite(n) || n <= 0) return '—'
  const d = new Date(n * 1000)
  return d.toLocaleTimeString('en-GB', { hour12: false })
}

/** Label + indicator class for a risk value (not colour-dependent alone). */
export function riskDisplay(value) {
  const zone = zoneForScore(value)
  return {
    label: zone.label,
    className: zone.className,
    dotClass: zone.dotClass,
  }
}

export function cn(...parts) {
  return parts.filter(Boolean).join(' ')
}
