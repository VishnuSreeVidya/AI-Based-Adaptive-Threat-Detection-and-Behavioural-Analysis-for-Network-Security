import React, { useEffect, useMemo, useState } from 'react'
import { PageHead } from '../components/common/PageHead'
import { Card } from '../components/common/Card'
import { Badge } from '../components/common/Badge'
import { RiskBadge } from '../components/common/RiskBadge'
import { EmptyState, ErrorState, LoadingState } from '../components/common/States'
import { BehaviourReport } from '../components/monitoring/BehaviourReport'
import { ActivityAlerts } from '../components/monitoring/ActivityAlerts'
import { IncidentTimeline } from '../components/monitoring/IncidentTimeline'
import { useApiRequest } from '../hooks/useApiRequest'
import { api } from '../services/api'
import { MONITORING_STATES, POLL_INTERVALS, DEFAULT_POLL_INTERVAL } from '../constants'
import { formatScore, formatTime } from '../utils/format'

const STATE_TONE = { RUNNING: 'low', PAUSED: 'medium', STOPPED: 'neutral' }
const STATUS_TONE = { NORMAL: 'low', SUSPICIOUS: 'medium', 'KNOWN ATTACK': 'high', ANOMALOUS: 'high', UNKNOWN: 'info' }
const TIME_RANGES = [
  { id: '1h', label: 'Last 1 hour', seconds: 60 * 60 },
  { id: '24h', label: 'Last 24 hours', seconds: 24 * 60 * 60 },
  { id: '7d', label: 'Last 7 days', seconds: 7 * 24 * 60 * 60 },
  { id: 'all', label: 'All available records', seconds: null },
]

function StatusBadge({ status }) {
  const value = status || 'UNKNOWN'
  return <Badge tone={STATUS_TONE[value] || 'info'}>{value}</Badge>
}

const LIST_TONE = { ACTIVE: 'info', ALLOWED: 'low', BLOCKED: 'high', VERIFIED: 'medium' }
function rowListStatus(event) { return event?.user_review?.list_status || 'ACTIVE' }
function effectiveRisk(event) { return event?.user_review?.verification_risk || event.risk_category || '\u2014' }
const ACTION_LABELS = { LOW: 'LOW', MEDIUM: 'MEDIUM', HIGH: 'Review \u00B7 HIGH' }
function actionLabel(event) {
  if (!event) return null
  const category = event.user_review?.verification_risk || event.risk_category
  return ACTION_LABELS[category] || null
}

function toTs(value) { const n = Number(value); return Number.isFinite(n) && n > 0 ? n : null }
function formatDateTime(ts) {
  const n = toTs(ts)
  if (!n) return 'Unavailable'
  return new Date(n * 1000).toLocaleString('en-GB', { hour12: false })
}
function shortWindowId(value) {
  const s = String(value || '').trim()
  if (!s) return 'N/A'
  return s.length > 10 ? `${s.slice(0, 6)}...${s.slice(-4)}` : s
}
function riskLevel(score) {
  const n = Number(score)
  if (!Number.isFinite(n)) return 'UNKNOWN'
  if (n >= 70) return 'HIGH'
  if (n >= 30) return 'MEDIUM'
  return 'LOW'
}
function statusLabel(status) {
  const s = String(status || '').toUpperCase()
  if (s === 'KNOWN ATTACK') return 'Known Attack'
  if (s === 'SUSPICIOUS') return 'Suspicious'
  if (s === 'ANOMALOUS') return 'Anomalous'
  if (s === 'NORMAL') return 'Normal'
  return status || 'Unknown'
}
function statusTone(status) {
  const s = String(status || '').toUpperCase()
  if (s === 'KNOWN ATTACK') return 'high'
  if (s === 'SUSPICIOUS' || s === 'ANOMALOUS') return 'medium'
  if (s === 'NORMAL') return 'low'
  return 'neutral'
}
function severityForEvent(e) {
  const explicit = e?.severity || e?.risk_category || e?.user_review?.verification_risk
  if (explicit) return String(explicit)
  return riskLevel(e?.refined_risk_score)
}
function dedupeEvents(events) {
  const out = []
  const seen = new Map()
  for (const e of events) {
    const id = e && e.window_id ? String(e.window_id) : null
    if (!id) { out.push(e); continue }
    if (seen.has(id)) out[seen.get(id)] = e
    else { seen.set(id, out.length); out.push(e) }
  }
  return out
}
function filterByRange(events, rangeId) {
  const range = TIME_RANGES.find((r) => r.id === rangeId) || TIME_RANGES[TIME_RANGES.length - 1]
  if (!range.seconds) return { filtered: events, excludedMissing: 0 }
  const now = Date.now() / 1000
  const cutoff = now - range.seconds
  let excludedMissing = 0
  const filtered = events.filter((e) => {
    const ts = toTs(e?.timestamp)
    if (!ts) { excludedMissing += 1; return false }
    return ts >= cutoff
  })
  return { filtered, excludedMissing }
}
function pickLatest(events) {
  if (!events.length) return null
  let best = null
  let bestTs = -1
  for (const e of events) {
    const ts = toTs(e?.timestamp)
    if (ts !== null && ts >= bestTs) { bestTs = ts; best = e }
  }
  return best || events[events.length - 1]
}

const RISK_DENSE_LIMIT = 140
const RISK_RENDER_BINS = 120
const ACTIVITY_BAR_LIMIT = 60
const ACTIVITY_RENDER_BINS = 48

function buildAxisTicks(totalCount, plotWidth, minSpacing = 84) {
  if (totalCount <= 1) return totalCount === 1 ? [0] : []
  const maxTicks = Math.max(2, Math.floor(plotWidth / minSpacing) + 1)
  const desired = Math.min(6, maxTicks, totalCount)
  const step = (totalCount - 1) / Math.max(1, desired - 1)
  const out = []
  for (let i = 0; i < desired; i += 1) {
    const idx = i === desired - 1 ? totalCount - 1 : Math.round(i * step)
    if (out.length === 0 || out[out.length - 1] !== idx) out.push(idx)
  }
  if (out.length >= 2) {
    const lastIdx = totalCount - 1
    const prevIdx = out[out.length - 2]
    const pxGap = ((lastIdx - prevIdx) / Math.max(1, totalCount - 1)) * plotWidth
    if (pxGap < minSpacing * 0.72) out.splice(out.length - 2, 1)
  }
  return out
}

function buildRiskBuckets(points, maxBins = RISK_RENDER_BINS) {
  const binCount = Math.min(maxBins, points.length)
  const buckets = []
  for (let b = 0; b < binCount; b += 1) {
    const start = Math.floor((b * points.length) / binCount)
    const end = Math.max(start + 1, Math.floor(((b + 1) * points.length) / binCount))
    const slice = points.slice(start, end)
    let minP = slice[0]
    let maxP = slice[0]
    let sum = 0
    for (const p of slice) {
      if (p.score < minP.score) minP = p
      if (p.score > maxP.score) maxP = p
      sum += p.score
    }
    const lastP = slice[slice.length - 1]
    const firstP = slice[0]
    buckets.push({
      key: `rb-${b}-${lastP.key}`,
      start,
      end: end - 1,
      count: slice.length,
      min: minP.score,
      max: maxP.score,
      avg: sum / slice.length,
      minPoint: minP,
      maxPoint: maxP,
      firstPoint: firstP,
      lastPoint: lastP,
      shortTime: lastP.shortTime,
      isLatest: end - 1 === points.length - 1,
    })
  }
  return buckets
}

function buildActivityBuckets(points, maxBins = ACTIVITY_RENDER_BINS) {
  const binCount = Math.min(maxBins, points.length)
  const buckets = []
  for (let b = 0; b < binCount; b += 1) {
    const start = Math.floor((b * points.length) / binCount)
    const end = Math.max(start + 1, Math.floor(((b + 1) * points.length) / binCount))
    const slice = points.slice(start, end)
    let normal = 0
    let suspicious = 0
    let knownAttack = 0
    let scoreSum = 0
    let scoreCount = 0
    let maxScore = null
    for (const p of slice) {
      const det = String(p.rawDetection || '').toUpperCase()
      if (det === 'KNOWN ATTACK') knownAttack += 1
      else if (det === 'SUSPICIOUS' || det === 'ANOMALOUS') suspicious += 1
      else normal += 1
      if (p.hasScore) {
        scoreSum += p.score
        scoreCount += 1
        if (maxScore === null || p.score > maxScore) maxScore = p.score
      }
    }
    const firstP = slice[0]
    const lastP = slice[slice.length - 1]
    buckets.push({
      key: `ab-${b}-${lastP.key}`,
      start,
      end: end - 1,
      count: slice.length,
      normal,
      suspicious,
      knownAttack,
      avgScore: scoreCount > 0 ? scoreSum / scoreCount : null,
      maxScore,
      firstPoint: firstP,
      lastPoint: lastP,
      shortLabel: lastP.shortLabel,
      isLatest: end - 1 === points.length - 1,
    })
  }
  return buckets
}

function GraphDetails({ point, bucketMeta }) {
  if (!point) return <div className="graph-meta" style={{ marginTop: 10 }}>Hover or tap the chart to inspect window details.</div>
  return (
    <div className="notice notice--info" style={{ marginTop: 12 }}>
      <div style={{ width: '100%', minWidth: 0 }}>
        <div className="graph-details__head">
          <strong>{bucketMeta ? `Selected bin (${bucketMeta.count} windows — latest shown):` : 'Selected window:'}</strong>{' '}
          <span className="mono">{point.window_id}</span>
        </div>
        <div className="graph-details__grid">
          <div><span className="muted">Timestamp:</span> {point.timeLabel}</div>
          <div><span className="muted">Risk score:</span> <span className="mono">{point.scoreLabel}</span></div>
          <div><span className="muted">Risk level:</span> {point.level}</div>
          <div><span className="muted">Detection:</span> {point.detection}</div>
          <div><span className="muted">Activity/Scenario:</span> {point.activity}</div>
          {point.severity ? <div><span className="muted">Severity:</span> {point.severity}</div> : null}
          {bucketMeta?.rangeText ? <div><span className="muted">Bin range:</span> {bucketMeta.rangeText}</div> : null}
          {bucketMeta?.scoreRange ? <div><span className="muted">Bin risk (min–avg–max):</span> <span className="mono">{bucketMeta.scoreRange}</span></div> : null}
          {bucketMeta?.countsText ? <div><span className="muted">Bin categories:</span> {bucketMeta.countsText}</div> : null}
        </div>
      </div>
    </div>
  )
}

function pointerToIndex(event, svgRect, padX, padR, totalWidth, count) {
  if (!svgRect || !svgRect.width || count <= 0) return null
  const clientX = event.touches ? event.touches[0]?.clientX : event.clientX
  if (typeof clientX !== 'number') return null
  const svgX = ((clientX - svgRect.left) / svgRect.width) * totalWidth
  const plotW = Math.max(1, totalWidth - padX - padR)
  const ratio = Math.max(0, Math.min(1, (svgX - padX) / plotW))
  return Math.max(0, Math.min(count - 1, Math.round(ratio * Math.max(0, count - 1))))
}

function pointerToBandIndex(event, svgRect, padX, padR, totalWidth, count) {
  if (!svgRect || !svgRect.width || count <= 0) return null
  const clientX = event.touches ? event.touches[0]?.clientX : event.clientX
  if (typeof clientX !== 'number') return null
  const svgX = ((clientX - svgRect.left) / svgRect.width) * totalWidth
  const plotW = Math.max(1, totalWidth - padX - padR)
  const ratio = Math.max(0, Math.min(0.999999, (svgX - padX) / plotW))
  return Math.max(0, Math.min(count - 1, Math.floor(ratio * count)))
}

function tooltipStyleForRatio(ratio) {
  const pct = Math.max(0, Math.min(100, ratio * 100))
  if (pct > 62) {
    return { right: `${Math.max(2, 100 - pct + 2)}%`, top: 10 }
  }
  return { left: `${Math.max(2, pct + 2)}%`, top: 10 }
}

function RiskTrend({ events, rangeLabel }) {
  const [hoverIdx, setHoverIdx] = useState(null)
  const points = useMemo(() => events.map((e, idx) => {
    const score = Number(e?.refined_risk_score)
    return {
      key: `${e?.window_id || 'w'}-${idx}`,
      score: Number.isFinite(score) ? score : null,
      window_id: e?.window_id || 'N/A',
      ts: toTs(e?.timestamp),
      timeLabel: formatDateTime(e?.timestamp),
      shortTime: toTs(e?.timestamp) ? formatTime(e?.timestamp) : shortWindowId(e?.window_id),
      scoreLabel: Number.isFinite(score) ? formatScore(score) : 'N/A',
      detection: statusLabel(e?.detection_status),
      activity: e?.scenario || e?.activity_id || 'N/A',
      level: e?.risk_category || riskLevel(score),
    }
  }).filter((p) => p.score !== null), [events])

  const isDense = points.length > RISK_DENSE_LIMIT
  const buckets = useMemo(
    () => (isDense ? buildRiskBuckets(points, RISK_RENDER_BINS) : []),
    [isDense, points]
  )

  if (points.length < 2) {
    return <EmptyState title="Insufficient data for visualization" hint={`At least two monitoring windows with risk values are required to draw a trend (${rangeLabel}).`} />
  }

  const W = 760, H = 280, padX = 44, padR = 16, padY = 20, padB = 44, max = 100
  const plotW = W - padX - padR
  const series = isDense ? buckets : points
  const x = (i) => padX + (i / Math.max(series.length - 1, 1)) * plotW
  const y = (v) => H - padB - (Math.max(0, Math.min(max, v)) / max) * (H - padY - padB)

  const linePath = series
    .map((item, idx) => `${idx === 0 ? 'M' : 'L'} ${x(idx).toFixed(1)} ${y(isDense ? item.avg : item.score).toFixed(1)}`)
    .join(' ')
  const areaPath = `${linePath} L ${x(series.length - 1).toFixed(1)} ${y(0).toFixed(1)} L ${x(0).toFixed(1)} ${y(0).toFixed(1)} Z`

  let envelopePath = ''
  if (isDense) {
    const upper = buckets.map((b, idx) => `${idx === 0 ? 'M' : 'L'} ${x(idx).toFixed(1)} ${y(b.max).toFixed(1)}`).join(' ')
    const lower = buckets.slice().reverse().map((b, rIdx) => {
      const idx = buckets.length - 1 - rIdx
      return `L ${x(idx).toFixed(1)} ${y(b.min).toFixed(1)}`
    }).join(' ')
    envelopePath = `${upper} ${lower} Z`
  }

  const latestIdx = series.length - 1
  const latestRealPoint = points[points.length - 1]
  const tickIndices = buildAxisTicks(series.length, plotW, 92)
  const clampedHover = hoverIdx !== null && hoverIdx < series.length ? hoverIdx : null
  const activeItem = clampedHover !== null ? series[clampedHover] : null
  const activePoint = activeItem ? (isDense ? activeItem.lastPoint : activeItem) : null
  const activeY = activeItem ? y(isDense ? activeItem.avg : activeItem.score) : 0
  const activeRatio = clampedHover !== null ? clampedHover / Math.max(series.length - 1, 1) : 0

  const bucketMeta = activeItem && isDense ? {
    count: activeItem.count,
    rangeText: activeItem.firstPoint.shortTime === activeItem.lastPoint.shortTime
      ? activeItem.lastPoint.shortTime
      : `${activeItem.firstPoint.shortTime} – ${activeItem.lastPoint.shortTime}`,
    scoreRange: `${formatScore(activeItem.min)} – ${formatScore(activeItem.avg)} – ${formatScore(activeItem.max)}`,
  } : null

  const handlePointer = (e) => {
    const rect = e.currentTarget.ownerSVGElement?.getBoundingClientRect()
    const idx = pointerToIndex(e, rect, padX, padR, W, series.length)
    if (idx !== null) setHoverIdx(idx)
  }

  const showAllDots = !isDense && points.length <= 60

  return (
    <div>
      <div className="chart-plot">
        <div className="chart-wrap">
          <svg
            className="chart-svg"
            viewBox={`0 0 ${W} ${H}`}
            width="100%"
            role="img"
            aria-label={`Refined risk score across ${points.length} monitoring windows`}
            onMouseLeave={() => setHoverIdx(null)}
          >
            <defs>
              <linearGradient id="riskAreaSubtle" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="var(--accent)" stopOpacity={isDense ? '0.09' : '0.14'} />
                <stop offset="100%" stopColor="var(--accent)" stopOpacity="0.01" />
              </linearGradient>
            </defs>
            <rect x={padX} y={y(30)} width={plotW} height={y(0) - y(30)} fill="var(--low)" fillOpacity="0.08" />
            <rect x={padX} y={y(70)} width={plotW} height={y(30) - y(70)} fill="var(--medium)" fillOpacity="0.08" />
            <rect x={padX} y={y(100)} width={plotW} height={y(70) - y(100)} fill="var(--high)" fillOpacity="0.07" />
            {[{ v: 0, l: '0' }, { v: 30, l: '30' }, { v: 70, l: '70' }, { v: 100, l: '100' }].map((tick) => (
              <g key={tick.v}>
                <line
                  x1={padX}
                  y1={y(tick.v)}
                  x2={W - padR}
                  y2={y(tick.v)}
                  stroke={tick.v === 30 ? 'var(--medium)' : tick.v === 70 ? 'var(--high)' : 'var(--border)'}
                  strokeOpacity={tick.v === 30 || tick.v === 70 ? 0.65 : 0.9}
                  strokeWidth={tick.v === 30 || tick.v === 70 ? 1.25 : 1}
                  strokeDasharray={tick.v === 30 || tick.v === 70 ? '5 4' : '2 4'}
                />
                <text x={padX - 8} y={y(tick.v) + 4} fontSize="10.5" fill="var(--text-dim)" textAnchor="end">{tick.l}</text>
              </g>
            ))}
            {[{ v: 15, l: 'LOW', c: 'var(--low)' }, { v: 50, l: 'MEDIUM', c: 'var(--medium)' }, { v: 85, l: 'HIGH', c: 'var(--high)' }].map((zone) => (
              <text key={zone.l} x={W - padR - 6} y={y(zone.v) + 3} fontSize="9.5" fontWeight="700" fill={zone.c} fillOpacity="0.72" textAnchor="end">{zone.l}</text>
            ))}
            <path d={areaPath} fill="url(#riskAreaSubtle)" />
            {isDense && envelopePath ? (
              <path d={envelopePath} fill="var(--accent)" fillOpacity="0.16" stroke="none" />
            ) : null}
            <path
              d={linePath}
              fill="none"
              stroke="var(--accent)"
              strokeWidth={isDense ? 1.55 : 1.9}
              strokeLinejoin="round"
              strokeLinecap="round"
            />
            {showAllDots ? points.map((p, idx) => (
              <circle
                key={p.key}
                cx={x(idx)}
                cy={y(p.score)}
                r={idx === latestIdx ? 0 : 2.6}
                fill="var(--panel-solid)"
                stroke="var(--accent)"
                strokeWidth="1.35"
              />
            )) : null}
            {clampedHover !== null ? (
              <g pointerEvents="none">
                <line x1={x(clampedHover)} y1={padY} x2={x(clampedHover)} y2={y(0)} stroke="var(--accent)" strokeOpacity="0.45" strokeWidth="1" strokeDasharray="3 3" />
                {isDense ? (
                  <line x1={x(clampedHover)} y1={y(activeItem.max)} x2={x(clampedHover)} y2={y(activeItem.min)} stroke="var(--accent)" strokeOpacity="0.7" strokeWidth="3" strokeLinecap="round" />
                ) : null}
                <circle cx={x(clampedHover)} cy={activeY} r="4.5" fill="var(--panel-solid)" stroke="var(--accent)" strokeWidth="2" />
              </g>
            ) : null}
            <g pointerEvents="none">
              <circle cx={x(latestIdx)} cy={y(latestRealPoint.score)} r="8.5" fill="none" stroke="var(--accent)" strokeOpacity="0.28" strokeWidth="1.5" />
              <circle cx={x(latestIdx)} cy={y(latestRealPoint.score)} r="4.5" fill="var(--accent)" stroke="var(--panel-solid)" strokeWidth="1.75" />
            </g>
            {tickIndices.map((idx, tPos) => {
              const item = series[idx]
              const anchor = tPos === 0 ? 'start' : tPos === tickIndices.length - 1 ? 'end' : 'middle'
              return (
                <text key={`rt-${idx}`} x={x(idx)} y={H - 18} fontSize="10" fill="var(--text-dim)" textAnchor={anchor}>
                  {item.shortTime}
                </text>
              )
            })}
            <text x={padX + plotW / 2} y={H - 3} fontSize="10" fill="var(--text-dim)" textAnchor="middle">
              Timestamp (or window ID when unavailable)
            </text>
            <rect
              x={padX}
              y={padY}
              width={plotW}
              height={H - padY - padB}
              fill="transparent"
              style={{ cursor: 'crosshair' }}
              onMouseMove={handlePointer}
              onClick={handlePointer}
              onTouchMove={handlePointer}
            />
          </svg>
        </div>
        {activePoint ? (
          <div className="graph-tooltip" style={tooltipStyleForRatio(activeRatio)} role="tooltip">
            <div className="graph-tooltip__title">
              {isDense ? `${activeItem.count} windows (latest: ${activePoint.window_id})` : activePoint.window_id}
            </div>
            <div className="graph-tooltip__row"><span className="graph-tooltip__key">Timestamp</span><span className="graph-tooltip__val">{activePoint.timeLabel}</span></div>
            {isDense ? (
              <>
                <div className="graph-tooltip__row"><span className="graph-tooltip__key">Mean risk</span><span className="graph-tooltip__val">{formatScore(activeItem.avg)}</span></div>
                <div className="graph-tooltip__row"><span className="graph-tooltip__key">Min / Max</span><span className="graph-tooltip__val">{formatScore(activeItem.min)} / {formatScore(activeItem.max)}</span></div>
              </>
            ) : null}
            <div className="graph-tooltip__row"><span className="graph-tooltip__key">{isDense ? 'Latest risk' : 'Risk score'}</span><span className="graph-tooltip__val">{activePoint.scoreLabel}</span></div>
            <div className="graph-tooltip__row"><span className="graph-tooltip__key">Risk level</span><span className="graph-tooltip__val">{activePoint.level}</span></div>
          </div>
        ) : null}
      </div>
      <div className="chart-legend">
        <span className="legend-item"><span className="legend-swatch legend-swatch--line" />{isDense ? 'Mean risk line' : 'Risk score'}</span>
        {isDense ? <span className="legend-item"><span className="legend-swatch legend-swatch--band" />Min–max envelope</span> : null}
        <span className="legend-item"><span className="legend-swatch legend-swatch--low" />LOW (0-29)</span>
        <span className="legend-item"><span className="legend-swatch legend-swatch--medium" />MEDIUM (30-69)</span>
        <span className="legend-item"><span className="legend-swatch legend-swatch--high" />HIGH (70-100)</span>
        <span className="latest-pill">Latest: {latestRealPoint.window_id}</span>
      </div>
      {isDense ? (
        <div className="chart-note">
          Visual summary only: {points.length.toLocaleString()} records grouped into {buckets.length} chronological bins (min–max band + mean line). Original records and the highlighted latest window are unmodified.
        </div>
      ) : null}
      <GraphDetails point={activePoint} bucketMeta={bucketMeta} />
    </div>
  )
}

function ActivityChart({ events, rangeLabel }) {
  const [hoverIdx, setHoverIdx] = useState(null)
  const points = useMemo(() => events.map((e, idx) => {
    const score = Number(e?.refined_risk_score)
    const safe = Number.isFinite(score) ? score : 0
    const detection = String(e?.detection_status || '').toUpperCase()
    return {
      key: `${e?.window_id || 'w'}-${idx}`,
      score: safe,
      hasScore: Number.isFinite(score),
      window_id: e?.window_id || 'N/A',
      timeLabel: formatDateTime(e?.timestamp),
      shortLabel: toTs(e?.timestamp) ? formatTime(e?.timestamp) : shortWindowId(e?.window_id),
      scoreLabel: Number.isFinite(score) ? formatScore(score) : 'N/A',
      rawDetection: detection,
      detection: statusLabel(e?.detection_status),
      activity: e?.scenario || e?.activity_id || 'N/A',
      severity: severityForEvent(e),
      level: e?.risk_category || riskLevel(score),
      tone: statusTone(detection),
      color: detection === 'KNOWN ATTACK' ? 'var(--high)' : (detection === 'SUSPICIOUS' || detection === 'ANOMALOUS') ? 'var(--medium)' : 'var(--low)',
    }
  }), [events])

  const isDense = points.length > ACTIVITY_BAR_LIMIT
  const buckets = useMemo(
    () => (isDense ? buildActivityBuckets(points, ACTIVITY_RENDER_BINS) : []),
    [isDense, points]
  )

  if (points.length < 1) {
    return <EmptyState title="No monitoring activity" hint={`Processed monitoring windows will appear here as activity data (${rangeLabel}).`} />
  }

  const W = 760, H = 280, padX = 44, padR = 16, padY = 24, padB = 44
  const plotW = W - padX - padR
  const plotH = H - padY - padB
  const series = isDense ? buckets : points
  const slotW = plotW / series.length
  const barW = Math.max(2, Math.min(36, slotW * (isDense ? 0.72 : 0.62)))
  const latestIdx = series.length - 1
  const latestRealPoint = points[points.length - 1]
  const tickIndices = buildAxisTicks(series.length, plotW, 92)
  const clampedHover = hoverIdx !== null && hoverIdx < series.length ? hoverIdx : null
  const activeItem = clampedHover !== null ? series[clampedHover] : null
  const activePoint = activeItem ? (isDense ? activeItem.lastPoint : activeItem) : null
  const activeRatio = clampedHover !== null ? (clampedHover + 0.5) / series.length : 0

  const maxCount = isDense ? Math.max(1, ...buckets.map((b) => b.count)) : 100
  const yMax = isDense ? Math.ceil(maxCount / Math.max(1, Math.ceil(maxCount / 4))) * Math.max(1, Math.ceil(maxCount / 4)) : 100
  const y = (v) => H - padB - (Math.max(0, Math.min(yMax, v)) / Math.max(1, yMax)) * plotH
  const yTicks = isDense
    ? Array.from(new Set([0, Math.round(yMax / 2), yMax])).sort((a, b) => a - b)
    : [0, 30, 70, 100]

  const bucketMeta = activeItem && isDense ? {
    count: activeItem.count,
    rangeText: activeItem.firstPoint.shortLabel === activeItem.lastPoint.shortLabel
      ? activeItem.lastPoint.shortLabel
      : `${activeItem.firstPoint.shortLabel} – ${activeItem.lastPoint.shortLabel}`,
    countsText: `${activeItem.normal} Normal · ${activeItem.suspicious} Suspicious/Anomalous · ${activeItem.knownAttack} Known Attack`,
    scoreRange: activeItem.maxScore !== null
      ? `avg ${formatScore(activeItem.avgScore)} · peak ${formatScore(activeItem.maxScore)}`
      : null,
  } : null

  const handlePointer = (e) => {
    const rect = e.currentTarget.ownerSVGElement?.getBoundingClientRect()
    const idx = pointerToBandIndex(e, rect, padX, padR, W, series.length)
    if (idx !== null) setHoverIdx(idx)
  }

  return (
    <div>
      <div className="chart-plot">
        <div className="chart-wrap">
          <svg
            className="chart-svg"
            viewBox={`0 0 ${W} ${H}`}
            width="100%"
            role="img"
            aria-label={isDense
              ? `Detection category counts across ${buckets.length} bins for ${points.length} monitoring windows`
              : `Monitoring activity risk scores colored by detection category for ${points.length} windows`}
            onMouseLeave={() => setHoverIdx(null)}
          >
            {yTicks.map((tick) => (
              <g key={tick}>
                <line x1={padX} y1={y(tick)} x2={W - padR} y2={y(tick)} stroke="var(--border)" strokeDasharray="3 4" />
                <text x={padX - 8} y={y(tick) + 4} fontSize="10.5" fill="var(--text-dim)" textAnchor="end">{tick}</text>
              </g>
            ))}
            {isDense ? (
              <text x={padX} y={13} fontSize="9.5" fontWeight="600" fill="var(--text-dim)">Windows per bin</text>
            ) : null}
            {series.map((item, idx) => {
              const cx = padX + (idx + 0.5) * slotW
              const xLeft = cx - barW / 2
              const isLatest = idx === latestIdx
              const isHover = clampedHover === idx
              const rx = Math.min(3, barW / 2)

              if (isDense) {
                const nH = (item.normal / yMax) * plotH
                const sH = (item.suspicious / yMax) * plotH
                const kH = (item.knownAttack / yMax) * plotH
                const baseY = y(0)
                const topY = baseY - nH - sH - kH
                return (
                  <g key={item.key} pointerEvents="none">
                    {isHover ? (
                      <rect x={cx - slotW / 2} y={padY} width={slotW} height={plotH} fill="var(--accent)" fillOpacity="0.09" />
                    ) : null}
                    {nH > 0 ? <rect x={xLeft} y={baseY - nH} width={barW} height={nH} fill="var(--low)" opacity={isHover || isLatest ? 0.96 : 0.78} /> : null}
                    {sH > 0 ? <rect x={xLeft} y={baseY - nH - sH} width={barW} height={sH} fill="var(--medium)" opacity={isHover || isLatest ? 0.96 : 0.8} /> : null}
                    {kH > 0 ? <rect x={xLeft} y={topY} width={barW} height={kH} fill="var(--high)" opacity={isHover || isLatest ? 0.96 : 0.84} /> : null}
                    {isLatest ? (
                      <g>
                        <rect x={xLeft - 1} y={topY - 1} width={barW + 2} height={Math.max(2, baseY - topY) + 1} fill="none" stroke="var(--text)" strokeOpacity="0.45" strokeWidth="1.2" rx={rx} />
                        <text x={Math.min(W - padR, cx)} y={Math.max(13, topY - 6)} fontSize="9.5" fontWeight="700" fill="var(--text-muted)" textAnchor="end">Latest</text>
                      </g>
                    ) : null}
                  </g>
                )
              }

              const top = y(item.score)
              const h = Math.max(2, y(0) - top)
              return (
                <g key={item.key} pointerEvents="none">
                  {isHover ? (
                    <rect x={cx - slotW / 2} y={padY} width={slotW} height={plotH} fill="var(--accent)" fillOpacity="0.08" />
                  ) : null}
                  <rect
                    x={xLeft}
                    y={top}
                    width={barW}
                    height={h}
                    rx={rx}
                    fill={item.color}
                    opacity={isHover || isLatest ? 0.96 : 0.78}
                    stroke={isLatest ? 'var(--text)' : 'none'}
                    strokeOpacity="0.35"
                  />
                  {isLatest ? (
                    <text x={Math.min(W - padR, cx)} y={Math.max(13, top - 6)} fontSize="9.5" fontWeight="700" fill="var(--text-muted)" textAnchor={points.length > 8 ? 'end' : 'middle'}>Latest</text>
                  ) : null}
                </g>
              )
            })}
            {tickIndices.map((idx, tPos) => {
              const item = series[idx]
              const cx = padX + (idx + 0.5) * slotW
              const anchor = tPos === 0 ? 'start' : tPos === tickIndices.length - 1 ? 'end' : 'middle'
              return (
                <text key={`at-${idx}`} x={cx} y={H - 18} fontSize="10" fill="var(--text-dim)" textAnchor={anchor}>
                  {item.shortLabel}
                </text>
              )
            })}
            <text x={padX + plotW / 2} y={H - 3} fontSize="10" fill="var(--text-dim)" textAnchor="middle">
              Timestamp (or window ID when unavailable)
            </text>
            <rect
              x={padX}
              y={padY}
              width={plotW}
              height={plotH}
              fill="transparent"
              style={{ cursor: 'crosshair' }}
              onMouseMove={handlePointer}
              onClick={handlePointer}
              onTouchMove={handlePointer}
            />
          </svg>
        </div>
        {activeItem ? (
          <div className="graph-tooltip" style={tooltipStyleForRatio(activeRatio)} role="tooltip">
            <div className="graph-tooltip__title">
              {isDense ? `${activeItem.count} windows (${bucketMeta.rangeText})` : activePoint.window_id}
            </div>
            {isDense ? (
              <>
                <div className="graph-tooltip__row"><span className="graph-tooltip__key">Normal</span><span className="graph-tooltip__val">{activeItem.normal}</span></div>
                <div className="graph-tooltip__row"><span className="graph-tooltip__key">Suspicious / Anomalous</span><span className="graph-tooltip__val">{activeItem.suspicious}</span></div>
                <div className="graph-tooltip__row"><span className="graph-tooltip__key">Known Attack</span><span className="graph-tooltip__val">{activeItem.knownAttack}</span></div>
                <div className="graph-tooltip__row"><span className="graph-tooltip__key">Latest window</span><span className="graph-tooltip__val">{activePoint.window_id}</span></div>
                <div className="graph-tooltip__row"><span className="graph-tooltip__key">Latest risk</span><span className="graph-tooltip__val">{activePoint.scoreLabel} ({activePoint.level})</span></div>
              </>
            ) : (
              <>
                <div className="graph-tooltip__row"><span className="graph-tooltip__key">Timestamp</span><span className="graph-tooltip__val">{activePoint.timeLabel}</span></div>
                <div className="graph-tooltip__row"><span className="graph-tooltip__key">Detection</span><span className="graph-tooltip__val">{activePoint.detection}</span></div>
                <div className="graph-tooltip__row"><span className="graph-tooltip__key">Risk score</span><span className="graph-tooltip__val">{activePoint.scoreLabel}</span></div>
                <div className="graph-tooltip__row"><span className="graph-tooltip__key">Risk level</span><span className="graph-tooltip__val">{activePoint.level}</span></div>
              </>
            )}
          </div>
        ) : null}
      </div>
      <div className="chart-legend">
        <span className="legend-item"><span className="legend-swatch legend-swatch--low" />Normal</span>
        <span className="legend-item"><span className="legend-swatch legend-swatch--medium" />Suspicious / Anomalous</span>
        <span className="legend-item"><span className="legend-swatch legend-swatch--high" />Known Attack</span>
        <span className="latest-pill">Latest: {latestRealPoint.window_id}</span>
      </div>
      {isDense ? (
        <div className="chart-note">
          Visual grouping only: {points.length.toLocaleString()} records shown as stacked detection-category counts across {buckets.length} chronological bins (separate from risk level). All original records remain intact.
        </div>
      ) : null}
      <GraphDetails point={activePoint} bucketMeta={bucketMeta} />
    </div>
  )
}
export function Monitoring() {
  const [poll, setPoll] = useState(DEFAULT_POLL_INTERVAL)
  const [controlError, setControlError] = useState(null)
  const [controlBusy, setControlBusy] = useState(null)
  const [reportWindowId, setReportWindowId] = useState(null)
  const [rangeId, setRangeId] = useState('all')
  const [sourceDraft, setSourceDraft] = useState(null)
  const [replayFileDraft, setReplayFileDraft] = useState(null)
  const [sourceBusy, setSourceBusy] = useState(false)
  const [sourceError, setSourceError] = useState(null)

  const [report, setReport] = useState(null)
  const [reportLoading, setReportLoading] = useState(false)
  const [reportError, setReportError] = useState(null)
  const [busyAction, setBusyAction] = useState(null)
  const [updated, setUpdated] = useState(false)
  const [confirmation, setConfirmation] = useState(null)
  const [pageNotice, setPageNotice] = useState(null)
  const [localStatusUpdates, setLocalStatusUpdates] = useState({})

  const status = useApiRequest(api.monitoring.status, { interval: poll })
  const active = useApiRequest(api.monitoring.active, { interval: poll })
  const history = useApiRequest(api.monitoring.history, { interval: poll })
  const timeline = useApiRequest(() => api.monitoring.timeline(200), { interval: poll })
  const alertsReq = useApiRequest(api.monitoring.alerts, { interval: poll })
  const activitiesReq = useApiRequest(api.monitoring.activities, { interval: poll })

  const state = status.data?.state
  const recovery = status.data?.runtime_state?.recovery
  const sourceStatus = status.data?.source
  const activeSourceType = sourceStatus?.type === 'replay' || status.data?.source_type === 'replay' ? 'replay' : 'controlled'
  const activeReplay = activeSourceType === 'replay' ? sourceStatus?.replay || null : null
  const availableReplayFiles = Array.isArray(sourceStatus?.available_replay_files) && sourceStatus.available_replay_files.length > 0
    ? sourceStatus.available_replay_files
    : ['normal_metadata.json']
  const selectedSourceType = sourceDraft || activeSourceType
  const selectedReplayFile = replayFileDraft || activeReplay?.file || availableReplayFiles[0]
  const sourceUnchanged = selectedSourceType === activeSourceType && (
    selectedSourceType === 'controlled' || selectedReplayFile === (activeReplay?.file || '')
  )
  const activeList = useMemo(() => dedupeEvents(active.data?.events || []), [active.data])
  const historyList = useMemo(() => dedupeEvents(history.data?.events || []), [history.data])
  const timelineEntries = timeline.data?.entries || []

  const { filtered: filteredActive, excludedMissing } = useMemo(() => filterByRange(activeList, rangeId), [activeList, rangeId])
  const latest = useMemo(() => pickLatest(activeList), [activeList])
  const selectedRange = TIME_RANGES.find((r) => r.id === rangeId) || TIME_RANGES[TIME_RANGES.length - 1]

  async function loadReport(windowId) {
    if (!windowId) return
    setReportLoading(true); setReportError(null); setConfirmation(null)
    try {
      const data = await api.monitoring.review(windowId)
      setReport(data?.report || data)
    } catch (e) { setReportError(e) }
    finally { setReportLoading(false) }
  }

  useEffect(() => {
    if (reportWindowId) { setUpdated(false); setReport(null); loadReport(reportWindowId) }
    else { setReport(null); setReportError(null); setConfirmation(null); setUpdated(false) }
  }, [reportWindowId])

  async function refreshAll() {
    await Promise.all([status.retry(), active.retry(), history.retry(), timeline.retry(), alertsReq.retry(), activitiesReq.retry()])
  }

  async function applySource() {
    if (sourceBusy || state !== 'STOPPED' || sourceUnchanged) return
    setSourceBusy(true)
    setSourceError(null)
    try {
      await api.monitoring.source({
        source_type: selectedSourceType,
        replay_file: selectedSourceType === 'replay' ? selectedReplayFile : null,
      })
      setSourceDraft(null)
      setReplayFileDraft(null)
      await status.retry()
    } catch (e) {
      setSourceError(e)
    } finally {
      setSourceBusy(false)
    }
  }

  async function handleReportAction(action) {
    if (!reportWindowId) return
    if (action === 'CLOSE') { setReportWindowId(null); return }
    setBusyAction(action); setReportError(null)
    try {
      const res = await api.monitoring.action(reportWindowId, action)
      if (action === 'VERIFY') {
        const analysis = res?.analysis || res
        setReport({ ...(analysis || {}), window_id: reportWindowId })
        setConfirmation({ message: res?.message || 'Action recorded.', notice: res?.notice })
        setUpdated(true)
      } else {
        setReportWindowId(null)
        setLocalStatusUpdates((prev) => ({ ...prev, [reportWindowId]: res?.list_status || (action === 'BLOCK' ? 'BLOCKED' : 'ALLOWED') }))
        setPageNotice({ action, window_id: reportWindowId, message: res?.message || 'Action recorded.', notice: res?.notice })
      }
      await refreshAll()
    } catch (e) { setReportError(e) }
    finally { setBusyAction(null) }
  }

  const overview = useMemo(() => {
    const total = activeList.length
    const normal = activeList.filter((e) => String(e.detection_status).toUpperCase() === 'NORMAL').length
    const suspicious = activeList.filter((e) => ['SUSPICIOUS', 'ANOMALOUS'].includes(String(e.detection_status).toUpperCase())).length
    const known = activeList.filter((e) => String(e.detection_status).toUpperCase() === 'KNOWN ATTACK').length
    const high = activeList.filter((e) => String(e.risk_category).toUpperCase() === 'HIGH' || Number(e.refined_risk_score) >= 70).length
    return { total, normal, suspicious, known, high }
  }, [activeList])

  async function runAction(name, fn) {
    setControlError(null)
    setControlBusy(name)
    try {
      await fn()
      await Promise.all([status.retry(), active.retry(), history.retry(), timeline.retry(), alertsReq.retry(), activitiesReq.retry()])
    } catch (e) { setControlError(e) }
    finally { setControlBusy(null) }
  }

  const busy = (name) => controlBusy === name
  const canStart = state === 'STOPPED' && !controlBusy
  const canPause = state === 'RUNNING' && !controlBusy
  const canResume = state === 'PAUSED' && !controlBusy
  const canStop = (state === 'RUNNING' || state === 'PAUSED') && !controlBusy

  function renderActionCell(e) {
    const review = e?.user_review
    const ls = localStatusUpdates[e.window_id] || review?.list_status
    if (ls === 'BLOCKED' || ls === 'ALLOWED' || ls === 'VERIFIED') {
      return <Badge tone={LIST_TONE[ls] || 'neutral'}>{ls}</Badge>
    }
    const label = actionLabel(e)
    if (!label) return <span className="muted">—</span>
    return (
      <button type="button" className="btn btn--sm btn--ghost" onClick={() => setReportWindowId(e.window_id)}>
        {label}
      </button>
    )
  }

  return (
    <div>
      <PageHead
        eyebrow="Operations"
        title="Continuous Monitoring"
        lead="Processed monitoring windows from the real backend pipeline. This view tracks analysed activity windows (not raw packet capture) and updates by polling."
      />
      {recovery && recovery.status !== 'not_loaded' ? (
        <div className="notice notice--info" data-testid="runtime-recovery-status" role="status" style={{ marginBottom: 14 }}>
          <div style={{ width: '100%' }}>
            <strong>Runtime state:</strong>{' '}
            {recovery.restored
              ? `Restored from snapshot (${recovery.windows ?? 0} windows, ${recovery.activities ?? 0} activities, ${recovery.alerts ?? 0} alerts). Monitoring remains STOPPED.`
              : recovery.status === 'no_snapshot'
                ? 'No saved snapshot found. Monitoring starts STOPPED.'
                : 'Snapshot was not restored. Monitoring starts STOPPED and existing saved data was left unchanged.'}
          </div>
        </div>
      ) : null}
      {pageNotice ? (
        <div className="notice notice--info" data-testid="page-notice" role="status" style={{ marginBottom: 14 }}>
          <div style={{ width: '100%' }}>
            <strong>{pageNotice.action} {pageNotice.window_id}</strong>
            <div>{pageNotice.message}</div>
            {pageNotice.notice ? <div className="muted small">{pageNotice.notice}</div> : null}
          </div>
        </div>
      ) : null}

      <Card
        title="Monitoring controls"
        sub="Start, pause, resume, or stop the monitoring pipeline. Status updates automatically."
        actions={<Badge tone={STATE_TONE[state] || 'neutral'}>{state || 'UNKNOWN'}</Badge>}
      >
        <div className="controls-row">
          <button className="btn btn--primary" type="button" disabled={!canStart} onClick={() => runAction('start', api.monitoring.start)}>
            {busy('start') ? 'Starting…' : 'START MONITORING'}
          </button>
          <button className="btn" type="button" disabled={!canPause} onClick={() => runAction('pause', api.monitoring.pause)}>
            {busy('pause') ? 'Pausing…' : 'PAUSE'}
          </button>
          <button className="btn" type="button" disabled={!canResume} onClick={() => runAction('resume', api.monitoring.resume)}>
            {busy('resume') ? 'Resuming…' : 'RESUME'}
          </button>
          <button className="btn btn--danger" type="button" disabled={!canStop} onClick={() => runAction('stop', api.monitoring.stop)}>
            {busy('stop') ? 'Stopping…' : 'STOP MONITORING'}
          </button>
          <div className="controls-row__spacer" />
          <label className="field field--inline" htmlFor="poll-interval">
            <span className="field__label">Poll interval</span>
            <select id="poll-interval" className="select poll-select" value={poll} onChange={(e) => setPoll(Number(e.target.value))}>
              {POLL_INTERVALS.map((p) => <option key={p.value} value={p.value}>{p.label}</option>)}
            </select>
          </label>
        </div>
        <div className="controls-row" style={{ marginTop: 12 }}>
          <label className="field field--inline" htmlFor="monitoring-source">
            <span className="field__label">Monitoring source</span>
            <select
              id="monitoring-source"
              className="select"
              value={selectedSourceType}
              disabled={state !== 'STOPPED' || sourceBusy}
              onChange={(e) => { setSourceDraft(e.target.value); setSourceError(null) }}
            >
              <option value="controlled">Controlled scenarios</option>
              <option value="replay">Replay metadata</option>
            </select>
          </label>
          {selectedSourceType === 'replay' ? (
            <label className="field field--inline" htmlFor="replay-file">
              <span className="field__label">Replay file</span>
              <select
                id="replay-file"
                className="select"
                value={selectedReplayFile}
                disabled={state !== 'STOPPED' || sourceBusy}
                onChange={(e) => { setReplayFileDraft(e.target.value); setSourceError(null) }}
              >
                {availableReplayFiles.map((name) => (
                  <option key={name} value={name}>{name}</option>
                ))}
              </select>
            </label>
          ) : null}
          <button
            type="button"
            className="btn btn--sm"
            disabled={state !== 'STOPPED' || sourceBusy || sourceUnchanged}
            onClick={applySource}
          >
            {sourceBusy ? 'Applying…' : 'Apply source'}
          </button>
          <span className="muted small">Stop monitoring to change sources.</span>
        </div>
        <div className="notice notice--info" data-testid="monitoring-source-status" style={{ marginTop: 12 }}>
          <div style={{ width: '100%' }}>
            <div>
              <strong>Active source:</strong>{' '}
              {activeSourceType === 'replay' ? 'Replay metadata' : 'Controlled scenarios'}{' '}
              <span className="muted small">({activeSourceType})</span>
            </div>
            {activeSourceType === 'replay' && activeReplay ? (
              <div className="muted small" data-testid="replay-provenance">
                Replay provenance: <span className="mono">{activeReplay.file}</span> · {activeReplay.event_count ?? '—'} events · {activeReplay.format || 'json'}
                {activeReplay.truncated ? ' · truncated to 5 events' : ''}
                {activeReplay.activity_id ? ` · activity ${activeReplay.activity_id}` : ''}
              </div>
            ) : null}
          </div>
        </div>
        {sourceError ? <div style={{ marginTop: 12 }}><ErrorState error={sourceError} onRetry={() => setSourceError(null)} /></div> : null}
        {controlError ? <div style={{ marginTop: 12 }}><ErrorState error={controlError} onRetry={() => setControlError(null)} /></div> : null}
      </Card>

      <div className="grid grid--4" style={{ marginTop: 14 }}>
        <Card className="summary__card" pad>
          <div className="summary__label">State</div>
          <div className="summary__value"><Badge tone={STATE_TONE[state] || 'neutral'}>{state || '—'}</Badge></div>
          <div className="summary__sub">Monitoring service state</div>
        </Card>
        <Card className="summary__card" pad>
          <div className="summary__label">Events observed</div>
          <div className="summary__value mono">{status.data ? status.data.events_count : '—'}</div>
          <div className="summary__sub">Telemetry windows collected</div>
        </Card>
        <Card className="summary__card" pad>
          <div className="summary__label">Analysed windows</div>
          <div className="summary__value mono">{status.data ? status.data.results_count : '—'}</div>
          <div className="summary__sub">Completed analysis results</div>
        </Card>
        <Card className="summary__card" pad>
          <div className="summary__label">High-risk windows</div>
          <div className="summary__value mono">{activeList.length ? overview.high : '—'}</div>
          <div className="summary__sub">Current active high-risk count</div>
        </Card>
      </div>

      {status.error ? <div style={{ marginTop: 14 }}><ErrorState error={status.error} onRetry={status.retry} /></div> : null}

      <div className="grid grid--2" style={{ marginTop: 14 }}>
        <Card title="Risk trend" sub="Refined risk score over processed monitoring windows (real data).">
          <div className="graph-controls">
            <div className="graph-controls__left">
              <span className="graph-controls__label">Time range</span>
              {TIME_RANGES.map((r) => (
                <button key={r.id} type="button" className={`range-btn${rangeId === r.id ? ' range-btn--active' : ''}`} onClick={() => setRangeId(r.id)}>
                  {r.label}
                </button>
              ))}
            </div>
            <div className="graph-meta">Showing: {selectedRange.label}</div>
          </div>

          {active.loading && activeList.length === 0 ? <LoadingState label="Loading monitoring data…" skeleton /> : null}
          {active.error && activeList.length === 0 ? <ErrorState error={active.error} onRetry={active.retry} /> : null}
          {!active.loading && !active.error && activeList.length === 0 ? (
            <EmptyState title="No monitoring data yet" hint="Start monitoring to collect real analysis windows. Graphs will appear when processed windows are available." />
          ) : null}
          {activeList.length > 0 ? (
            <>
              {latest ? (
                <div className="latest-summary" aria-label="Latest monitoring activity summary">
                  <div className="latest-summary__item"><div className="latest-summary__label">Latest timestamp</div><div className="latest-summary__value">{formatDateTime(latest.timestamp)}</div></div>
                  <div className="latest-summary__item"><div className="latest-summary__label">Latest window ID</div><div className="latest-summary__value mono">{latest.window_id || 'N/A'}</div></div>
                  <div className="latest-summary__item"><div className="latest-summary__label">Latest risk score</div><div className="latest-summary__value mono">{Number.isFinite(Number(latest.refined_risk_score)) ? Number(latest.refined_risk_score).toFixed(1) : 'N/A'}</div></div>
                  <div className="latest-summary__item"><div className="latest-summary__label">Detection category</div><div className="latest-summary__value">{statusLabel(latest.detection_status)}</div></div>
                  <div className="latest-summary__item"><div className="latest-summary__label">Severity</div><div className="latest-summary__value">{severityForEvent(latest)}</div></div>
                </div>
              ) : null}
              {rangeId !== 'all' && excludedMissing > 0 ? (
                <div className="notice notice--warn" style={{ marginBottom: 12 }}>
                  {excludedMissing} record(s) have missing/invalid timestamps and are excluded from this time filter. Select "All available records" to include them.
                </div>
              ) : null}
              {filteredActive.length === 0 ? (
                <EmptyState title="No records in selected time range" hint={`No monitoring windows fall within "${selectedRange.label}". Try a wider range or "All available records".`} />
              ) : (
                <RiskTrend events={filteredActive} rangeLabel={selectedRange.label} />
              )}
            </>
          ) : null}
        </Card>

        <Card
          title="Activity monitoring"
          sub={filteredActive.length > ACTIVITY_BAR_LIMIT
            ? 'Detection category counts across time bins (not risk level).'
            : 'Risk score per processed window, colored by detection category (not risk level).'}
        >
          <div className="graph-controls">
            <div className="graph-controls__left">
              <span className="graph-controls__label">Time range</span>
              <span className="graph-meta">Uses the same filter: <strong>{selectedRange.label}</strong></span>
            </div>
            <div className="graph-meta">{filteredActive.length} shown</div>
          </div>
          {active.loading && activeList.length === 0 ? <LoadingState label="Loading monitoring data…" skeleton /> : null}
          {!active.loading && !active.error && activeList.length === 0 ? (
            <EmptyState title="No activity data" hint="Processed monitoring windows will appear here once available." />
          ) : null}
          {activeList.length > 0 && filteredActive.length === 0 ? (
            <EmptyState title="No records in selected time range" hint={`No monitoring windows fall within "${selectedRange.label}".`} />
          ) : null}
          {filteredActive.length > 0 ? <ActivityChart events={filteredActive} rangeLabel={selectedRange.label} /> : null}
          <div className="notice notice--info" style={{ marginTop: 12 }}>
            Detection category reflects model outcome (Normal / Suspicious or Anomalous / Known Attack). Risk level (LOW/MEDIUM/HIGH) is shown separately in tooltips and table.
          </div>
        </Card>
      </div>

      <div style={{ marginTop: 14 }}>
        <ActivityAlerts alerts={alertsReq.data?.alerts || []} activities={activitiesReq.data?.activities || []} loading={alertsReq.loading || activitiesReq.loading} error={alertsReq.error || activitiesReq.error} onRetry={() => { alertsReq.retry(); activitiesReq.retry() }} />
      </div>

      <div style={{ marginTop: 14 }}>
        <IncidentTimeline entries={timelineEntries} count={timeline.data?.count} truncated={timeline.data?.truncated} loading={timeline.loading} error={timeline.error} onRetry={timeline.retry} />
      </div>
      <div style={{ marginTop: 14 }}>
        <Card
          title="Active monitoring"
          sub="Currently tracked monitoring windows and their latest analysis outcome."
          actions={<span className="muted small">{activeList.length} item(s)</span>}
        >
          {active.loading && activeList.length === 0 ? <LoadingState label="Loading active monitoring…" skeleton /> : null}
          {active.error && activeList.length === 0 ? <ErrorState error={active.error} onRetry={active.retry} /> : null}
          {!active.loading && !active.error && activeList.length === 0 ? (
            <EmptyState title="No active monitoring items" hint="When monitoring produces active windows, they will appear here with risk, status, and review actions." />
          ) : null}
          {activeList.length > 0 ? (
            <div className="table-wrap">
              <table className="table" data-testid="active-table">
                <thead>
                  <tr>
                    <th>Time</th>
                    <th>Window</th>
                    <th>Activity</th>
                    <th>Detection</th>
                    <th>Malicious probability</th>
                    <th>Anomaly score</th>
                    <th>Risk score</th>
                    <th>Risk level</th>
                    <th>Decision</th>
                    <th>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {activeList.map((e, i) => (
                    <tr key={e.window_id || i}>
                      <td className="mono" title={formatDateTime(e.timestamp)}>{formatTime(e.timestamp)}</td>
                      <td className="mono">{e.window_id || '—'}</td>
                      <td className="mono">{e.activity_id || e.scenario || '—'}</td>
                      <td><StatusBadge status={e.detection_status} /></td>
                      <td className="mono">{typeof e.malicious_probability === 'number' ? e.malicious_probability.toFixed(3) : '—'}</td>
                      <td className="mono">{typeof e.anomaly_score === 'number' ? e.anomaly_score.toFixed(3) : '—'}</td>
                      <td className="mono">{typeof e.refined_risk_score === 'number' ? formatScore(e.refined_risk_score) : '—'}</td>
                      <td><RiskBadge value={effectiveRisk(e)}>{effectiveRisk(e)}</RiskBadge></td>
                      <td className="muted">{e.decision || '—'}</td>
                      <td>{renderActionCell(e)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : null}
        </Card>
      </div>

      <div style={{ marginTop: 14 }}>
        <Card
          title="Monitoring history"
          sub="Previously recorded monitoring windows (real backend history)."
          actions={<span className="muted small">{historyList.length} item(s)</span>}
        >
          {history.loading && historyList.length === 0 ? <LoadingState label="Loading history…" skeleton /> : null}
          {history.error && historyList.length === 0 ? <ErrorState error={history.error} onRetry={history.retry} /> : null}
          {!history.loading && !history.error && historyList.length === 0 ? (
            <EmptyState title="No security history" hint="Resolved or previously recorded monitoring windows will appear here." />
          ) : null}
          {historyList.length > 0 ? (
            <div className="table-wrap">
              <table className="table" data-testid="history-table">
                <thead>
                  <tr>
                    <th>Time</th>
                    <th>Window</th>
                    <th>Detection</th>
                    <th>Risk score</th>
                    <th>Risk level</th>
                    <th>Decision</th>
                    <th>List status</th>
                  </tr>
                </thead>
                <tbody>
                  {historyList.map((e, i) => (
                    <tr key={e.window_id || i}>
                      <td className="mono" title={formatDateTime(e.timestamp)}>{formatTime(e.timestamp)}</td>
                      <td className="mono">{e.window_id || '—'}</td>
                      <td><StatusBadge status={e.detection_status} /></td>
                      <td className="mono">{typeof e.refined_risk_score === 'number' ? formatScore(e.refined_risk_score) : '—'}</td>
                      <td><RiskBadge value={effectiveRisk(e)}>{effectiveRisk(e)}</RiskBadge></td>
                      <td className="muted">{e.decision || '—'}</td>
                      <td><Badge tone={LIST_TONE[rowListStatus(e)] || 'neutral'}>{rowListStatus(e)}</Badge></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : null}
        </Card>
      </div>

      <BehaviourReport
        open={Boolean(reportWindowId)}
        report={report}
        loading={reportLoading}
        error={reportError}
        busyAction={busyAction}
        verificationInProgress={busyAction === 'VERIFY'}
        updated={updated}
        verificationCount={report?.verification_count || report?.verification?.count || 0}
        confirmation={confirmation}
        onClose={() => setReportWindowId(null)}
        onAction={handleReportAction}
        onRetry={() => loadReport(reportWindowId)}
      />
    </div>
  )
}

export default Monitoring
















