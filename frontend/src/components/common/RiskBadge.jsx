import React from 'react'
import { Badge } from './Badge'
import { zoneForScore } from '../../utils/format'

/**
 * Badge that shows risk/category text plus a visual dot indicator.
 * Accepts either a numeric risk score or a category string.
 */
export function RiskBadge({ value, children }) {
  if (typeof value === 'number' && Number.isFinite(value)) {
    const zone = zoneForScore(value)
    return <Badge tone={zone.label.toLowerCase()}>{children || zone.label}</Badge>
  }
  const tone = String(value || '').toUpperCase()
  if (tone === 'LOW' || tone === 'MEDIUM' || tone === 'HIGH') {
    return <Badge tone={tone.toLowerCase()}>{children || tone}</Badge>
  }
  return <Badge tone="info">{children || value || '—'}</Badge>
}

export default RiskBadge

