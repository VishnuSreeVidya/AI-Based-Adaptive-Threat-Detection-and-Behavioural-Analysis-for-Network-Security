import React from 'react'
import { RISK_ZONES } from '../../constants'
import { zoneForScore, formatScore, cn } from '../../utils/format'

const ARC_LENGTH = Math.PI * 80 // semicircle radius 80

function arcSlice(startFrac, endFrac, color, key) {
  const from = startFrac * ARC_LENGTH
  const len = (endFrac - startFrac) * ARC_LENGTH
  return (
    <path
      key={key}
      d="M 20 100 A 80 80 0 0 1 180 100"
      fill="none"
      stroke={color}
      strokeWidth="13"
      strokeLinecap="butt"
      strokeDasharray={`${len} ${ARC_LENGTH - len} ${ARC_LENGTH}`}
      strokeDashoffset={-from}
      opacity="0.35"
    />
  )
}

/**
 * Semicircular risk gauge (0-100). The numerical meaning of the score is
 * never distorted: the needle/arc are strictly proportional to the value.
 */
export function RiskGauge({ value, size = 260 }) {
  const zone = zoneForScore(value)
  const v = zone.score
  const theta = Math.PI * (1 - v / 100)
  const needleTip = {
    x: 100 - 68 * Math.cos(theta),
    y: 100 - 68 * Math.sin(theta),
  }

  return (
    <div className="gauge-wrap">
      <svg
        viewBox="0 0 200 116"
        style={{ width: '100%', maxWidth: size, height: 'auto' }}
        role="img"
        aria-label={`Risk score ${formatScore(v)} out of 100, category ${zone.label}`}
      >
        <path d="M 20 100 A 80 80 0 0 1 180 100" fill="none" stroke="rgba(148,163,184,0.14)" strokeWidth="13" />
        {RISK_ZONES.map((z, i) =>
          arcSlice(
            z.min / 100,
            z.max / 100,
            {
              low: 'var(--low)',
              medium: 'var(--medium)',
              high: 'var(--high)',
            }[z.label.toLowerCase()],
            i
          )
        )}
        <line x1="100" y1="100" x2={needleTip.x} y2={needleTip.y} stroke="var(--text)" strokeWidth="3" strokeLinecap="round" />
        <circle cx="100" cy="100" r="5" fill="var(--text)" />
        <text x="100" y="37" textAnchor="middle" fontSize="27" fontWeight="700" fill="var(--text)">
          {formatScore(v)}
        </text>
      </svg>
      <div className={cn('state-chip', `badge badge--${zone.label.toLowerCase()}`)} style={{ fontSize: 15 }}>
        <span className={`dot dot-${zone.label.toLowerCase()}`} aria-hidden="true" />
        {zone.label}
      </div>
      <div className="gauge__legend" aria-hidden="true">
        {RISK_ZONES.map((z) => (
          <span key={z.label} style={{ color: `var(--${z.label.toLowerCase()})` }}>
            {z.rangeLabel} {z.label}
          </span>
        ))}
      </div>
    </div>
  )
}

export default RiskGauge