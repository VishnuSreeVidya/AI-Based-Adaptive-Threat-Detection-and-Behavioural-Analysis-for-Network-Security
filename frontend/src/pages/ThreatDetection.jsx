import React, { useState } from 'react'
import { PageHead } from '../components/common/PageHead'
import { Card } from '../components/common/Card'
import { Badge } from '../components/common/Badge'
import { RiskBadge } from '../components/common/RiskBadge'
import { RiskFlow } from '../components/common/RiskFlow'
import { RiskGauge } from '../components/common/RiskGauge'
import { ErrorState } from '../components/common/States'
import { useApiRequest } from '../hooks/useApiRequest'
import { api } from '../services/api'
import { formatScore } from '../utils/format'

const EXAMPLE_FEATURES = {
  flow_duration: 2.5,
  Header_Length: 180,
  'Protocol Type': 6,
  Rate: 14.2,
  'Tot size': 2400,
  rst_count: 4,
}

function parseFeatures(text) {
  try {
    const v = JSON.parse(text)
    if (Array.isArray(v) || v === null || typeof v !== 'object') {
      throw new Error('Features must be a JSON object')
    }
    return v
  } catch (err) {
    throw new Error(`Invalid JSON: ${err.message}`)
  }
}

export function ThreatDetection() {
  const [featuresText, setFeaturesText] = useState(JSON.stringify(EXAMPLE_FEATURES, null, 2))
  const [featuresError, setFeaturesError] = useState(null)

  const detect = useApiRequest((features = {}) => api.detect(features), { lazy: true })
  const risk = useApiRequest(
    () =>
      api.risk({
        initial_risk_score: detect.data?.initial_risk_score ?? 10,
        malicious_probability: detect.data?.malicious_probability ?? 0.1,
        anomaly_score: detect.data?.anomaly_score ?? 0.1,
        behaviour_deviation_score: 5.0,
      }),
    { lazy: true }
  )

  const runDetection = () => {
    setFeaturesError(null)
    let features
    try {
      features = parseFeatures(featuresText)
    } catch (err) {
      setFeaturesError(err.message)
      return
    }
    detect.trigger(features)
  }

  const d = detect.data

  return (
    <div>
      <PageHead
        title="Threat Detection"
        desc="Known-attack classification and unknown/anomaly detection over the provided feature vector (Phase 3 + Phase 4 models exposed by the Phase 11 API)."
      />

      <div className="grid grid--2">
        <Card title="Analysis Input" sub="POST /api/v1/detection/analyze">
          <p style={{ marginTop: 0, color: 'var(--text-muted)', fontSize: 12.5 }}>
            Provide a feature vector as a JSON object using the dataset's 41 feature names (an example subset is
            pre-filled). Features you omit are scored as 0.0 and reported back as a missing-feature count — the
            response is a real Phase 3/Phase 4 model prediction, not a placeholder. Only numeric feature values are
            accepted by the backend — no files, commands or executables are ever processed by this dashboard.
          </p>
          <div className="field">
            <label className="field__label" htmlFor="features-json">Features (JSON object)</label>
            <textarea id="features-json" className="textarea mono" value={featuresText}
              onChange={(e) => setFeaturesText(e.target.value)} spellCheck="false" />
          </div>
          {featuresError ? <p role="alert" style={{ color: 'var(--high)', fontSize: 12.5 }}>{featuresError}</p> : null}
          <button type="button" className="btn btn--primary" disabled={detect.loading} onClick={runDetection}>
            {detect.loading ? 'Detecting…' : 'Run Detection'}
          </button>
          {detect.error ? (
            <div style={{ marginTop: 12 }}>
              <ErrorState error={detect.error} onRetry={runDetection} />
            </div>
          ) : null}
        </Card>

        <Card title="Detection Result" sub="classification · anomaly · risk">
          {!detect.loading && !detect.data ? (
            <div className="center-state">
              <div className="center-state__title">No analysis available</div>
              <div className="center-state__hint">Run a detection with the feature vector on the left.</div>
            </div>
          ) : null}
          {detect.loading ? (
            <div className="center-state"><div className="spinner" /><div className="center-state__title">Detecting…</div></div>
          ) : null}
          {d ? (
            <div>
              <div className="kv"><span className="kv__key">Classification</span><span className="kv__value"><RiskBadge value={d.classification}>{d.classification}</RiskBadge></span></div>
              <div className="kv"><span className="kv__key">Malicious probability</span><span className="kv__value">{formatScore(d.malicious_probability * 100)}%</span></div>
              <div className="kv"><span className="kv__key">Anomaly score</span><span className="kv__value">{formatScore(d.anomaly_score * 100)}%</span></div>
              <div className="kv"><span className="kv__key">Initial risk score</span><span className="kv__value">{formatScore(d.initial_risk_score)}</span></div>
              <div className="kv"><span className="kv__key">Initial risk category</span><span className="kv__value"><RiskBadge value={d.initial_risk_category}>{d.initial_risk_category}</RiskBadge></span></div>
              {typeof d.missing_feature_count === 'number' && d.missing_feature_count > 0 ? (
                <div className="kv"><span className="kv__key">Features defaulted to 0.0</span><span className="kv__value">{d.missing_feature_count}</span></div>
              ) : null}
            </div>
          ) : null}
        </Card>
      </div>

      <div style={{ marginTop: 14 }}>
        <div className="notice notice--warn">
          <Badge tone="high" dot={false}>KNOWN vs UNKNOWN</Badge>
          <span>
            A <strong>KNOWN ATTACK</strong> is reported by the classification result, while an{' '}
            <strong>UNKNOWN PATTERN</strong> is reported by the anomaly score. An anomaly is a{' '}
            <strong>threat candidate</strong>, not a confirmed attack — verification happens in the
            Threat Knowledge Base lifecycle (Phase 10) and is never asserted by this page alone.
          </span>
        </div>
      </div>

      <div style={{ marginTop: 14 }}>
        <Card title="Adaptive Risk Refinement" sub="POST /api/v1/risk/evaluate · seeded from the detection result">
          <div className="grid grid--3">
            <div>
              <div className="kv"><span className="kv__key">Initial risk (from detection)</span><span className="kv__value">{d ? formatScore(d.initial_risk_score) : '—'}</span></div>
              <div className="kv"><span className="kv__key">Malicious probability</span><span className="kv__value">{d ? formatScore(d.malicious_probability * 100) + '%' : '—'}</span></div>
              <div className="kv"><span className="kv__key">Anomaly score</span><span className="kv__value">{d ? formatScore(d.anomaly_score * 100) + '%' : '—'}</span></div>
            </div>
            <div>
              <button type="button" className="btn" disabled={!d || risk.loading} onClick={() => risk.trigger()}>
                {risk.loading ? 'Evaluating…' : 'Evaluate Refined Risk'}
              </button>
              {risk.error ? (
                <div style={{ marginTop: 10 }}>
                  <ErrorState error={risk.error} onRetry={() => risk.trigger()} />
                </div>
              ) : null}
              {!d ? (
                <div className="center-state__hint" style={{ marginTop: 10 }}>
                  Run a detection first to seed the risk inputs.
                </div>
              ) : null}
            </div>
            <div>
              {risk.data ? (
                <div className="grid grid--2" style={{ gap: 16 }}>
                  <RiskGauge value={risk.data.refined_risk_score} size={220} />
                  <RiskFlow model={risk.data} />
                </div>
              ) : (
                <div className="center-state__hint">
                  The refined risk and decision trace will appear here.
                </div>
              )}
            </div>
          </div>
        </Card>
      </div>
    </div>
  )
}

export default ThreatDetection