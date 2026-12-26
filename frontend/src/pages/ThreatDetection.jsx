import React, { useState } from 'react'
import { PageHead } from '../components/common/PageHead'
import { Card } from '../components/common/Card'
import { Badge } from '../components/common/Badge'
import { RiskBadge } from '../components/common/RiskBadge'
import { ErrorState } from '../components/common/States'
import { RiskEvaluation } from '../components/risk/RiskEvaluation'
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

function fmtRaw(value, digits = 4) {
  const n = Number(value)
  return Number.isFinite(n) ? n.toFixed(digits) : '—'
}

export function ThreatDetection() {
  const [featuresText, setFeaturesText] = useState(JSON.stringify(EXAMPLE_FEATURES, null, 2))
  const [featuresError, setFeaturesError] = useState(null)

  const detect = useApiRequest((features = {}) => api.detect(features), { lazy: true })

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
        desc="Analyze a network traffic feature set to classify known malicious patterns and identify unusual behaviour. Results are based on the real backend detection models."
      />

      <div className="grid grid--2">
        <Card title="Analysis Input" sub="Provide traffic features for detection">
          <p style={{ marginTop: 0, color: 'var(--text-muted)', fontSize: 13, lineHeight: 1.7, marginBottom: 14 }}>
            Enter a JSON object with traffic feature values. The system uses the Random Forest model to classify traffic as
            <strong> Benign</strong> or <strong>Malicious</strong>, and the GCAE model to measure unusual behaviour through anomaly scoring.
          </p>
          <div className="field">
            <label className="field__label" htmlFor="features-json">Traffic features (JSON object)</label>
            <textarea id="features-json" className="textarea mono" value={featuresText}
              onChange={(e) => setFeaturesText(e.target.value)} spellCheck="false" />
          </div>
          {featuresError ? <p role="alert" style={{ color: 'var(--high)', fontSize: 12.5, marginTop: 0 }}>{featuresError}</p> : null}
          <div className="inline-meta">
            <button type="button" className="btn btn--primary" disabled={detect.loading} onClick={runDetection}>
              {detect.loading ? 'Detecting...' : 'Run Detection'}
            </button>
            <button type="button" className="btn btn--ghost" onClick={() => { setFeaturesText(JSON.stringify(EXAMPLE_FEATURES, null, 2)); setFeaturesError(null) }}>
              Load example
            </button>
          </div>
          <div className="notice notice--info" style={{ marginTop: 14 }}>
            <span>Only numeric feature values are accepted. This page does not upload files, run commands, or execute code.</span>
          </div>
          {detect.error ? (
            <div style={{ marginTop: 12 }}>
              <ErrorState error={detect.error} onRetry={runDetection} />
            </div>
          ) : null}
        </Card>

        <Card title="Detection Result" sub="Classification and anomaly analysis">
          {!detect.loading && !detect.data ? (
            <div className="center-state">
              <div className="center-state__title">No analysis available</div>
              <div className="center-state__hint">Run a detection to see classification, anomaly, and risk results.</div>
            </div>
          ) : null}
          {detect.loading ? (
            <div className="center-state"><div className="spinner" /><div className="center-state__title">Detecting...</div><div className="center-state__hint">Analyzing the provided traffic features.</div></div>
          ) : null}
          {d ? (
            <div>
              <div className="notice notice--info" style={{ marginBottom: 14 }}>
                <div>
                  <strong>Result summary:</strong> The traffic was classified as <strong>{d.classification}</strong>.
                  {typeof d.is_anomalous === 'boolean' ? (d.is_anomalous ? ' The anomaly check also flagged unusual behaviour.' : ' The anomaly check did not flag unusual behaviour.') : ''}
                </div>
              </div>
              <div className="kv"><span className="kv__key">Classification</span><span className="kv__value"><RiskBadge value={d.classification}>{d.classification}</RiskBadge></span></div>
              <div className="kv"><span className="kv__key">Malicious probability</span><span className="kv__value">{formatScore(d.malicious_probability * 100)}%</span></div>
              <div className="kv"><span className="kv__key">Benign probability</span><span className="kv__value">{typeof d.benign_probability === 'number' ? `${formatScore(d.benign_probability * 100)}%` : '—'}</span></div>
              <div className="kv"><span className="kv__key">Classifier confidence</span><span className="kv__value">{typeof d.confidence === 'number' ? `${formatScore(d.confidence * 100)}%` : '—'}</span></div>
              <div className="kv"><span className="kv__key">Anomaly score</span><span className="kv__value">{formatScore(d.anomaly_score * 100)}%</span></div>
              <div className="kv"><span className="kv__key">Anomaly flag (reconstruction error &gt; threshold)</span><span className="kv__value">{typeof d.is_anomalous === 'boolean' ? <Badge tone={d.is_anomalous ? 'high' : 'low'}>{d.is_anomalous ? 'Anomalous' : 'Normal'}</Badge> : '—'}</span></div>
              <div className="kv"><span className="kv__key">Reconstruction error</span><span className="kv__value">{typeof d.reconstruction_error === 'number' ? fmtRaw(d.reconstruction_error) : '—'}</span></div>
              <div className="kv"><span className="kv__key">Anomaly score threshold</span><span className="kv__value">{typeof d.anomaly_score_threshold === 'number' ? fmtRaw(d.anomaly_score_threshold) : '—'}</span></div>
              <div className="kv"><span className="kv__key">Initial risk score</span><span className="kv__value">{formatScore(d.initial_risk_score)}</span></div>
              <div className="kv"><span className="kv__key">Initial risk category</span><span className="kv__value"><RiskBadge value={d.initial_risk_category}>{d.initial_risk_category}</RiskBadge></span></div>
              {typeof d.missing_feature_count === 'number' && d.missing_feature_count > 0 ? (
                <div className="kv"><span className="kv__key">Features defaulted to 0.0</span><span className="kv__value">{d.missing_feature_count}</span></div>
              ) : null}
              {d.anomaly_explanation && Array.isArray(d.anomaly_explanation.top_contributors) && d.anomaly_explanation.top_contributors.length > 0 ? (
                <div style={{ marginTop: 16 }}>
                  <div className="report__sub-title">Why the GCAE reconstruction error occurred</div>
                  <div className="report__hint" style={{ marginBottom: 8 }}>
                    Values are in model-scaled feature space (StandardScaler units). Contribution share = feature squared error / total squared error.
                  </div>
                  <div className="table-wrap">
                    <table className="table report__table">
                      <thead>
                        <tr>
                          <th>Feature (model-scaled)</th>
                          <th>Input</th>
                          <th>Reconstructed</th>
                          <th>Squared error</th>
                          <th>Share</th>
                        </tr>
                      </thead>
                      <tbody>
                        {d.anomaly_explanation.top_contributors.map((row) => (
                          <tr key={row.feature}>
                            <td className="mono">{row.feature}</td>
                            <td className="mono">{fmtRaw(row.input_value)}</td>
                            <td className="mono">{fmtRaw(row.reconstructed_value)}</td>
                            <td className="mono">{fmtRaw(row.squared_error)}</td>
                            <td className="mono">{formatScore(Number(row.contribution) * 100)}%</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                  <div className="notice notice--warn" style={{ marginTop: 10 }}>
                    <span>{d.anomaly_explanation.disclaimer || 'Anomaly is not proof of attack; feature contributions explain reconstruction error only.'}</span>
                  </div>
                </div>
              ) : null}
            </div>
          ) : null}
        </Card>
      </div>

      <div className="section-spacer">
        <div className="notice notice--warn">
          <Badge tone="info" dot={false}>How to read this</Badge>
          <span>
            <strong>Random Forest</strong> classifies traffic as <strong>BENIGN</strong> or <strong>MALICIOUS</strong> based on learned known patterns.
            <strong> GCAE</strong> detects unusual behaviour by comparing traffic to normal patterns. A high anomaly score means the activity is unusual; it does not, by itself, confirm malicious activity or a verified threat.
          </span>
        </div>
      </div>

      <div className="section-spacer">
        <Card
          title="Adaptive Risk Evaluation"
          sub="Evaluate how behaviour and anomaly signals influence risk"
        >
          <RiskEvaluation
            defaults={{
              initial_risk_score: 62,
              malicious_probability: 0.8,
              anomaly_score: 0.7,
              behaviour_deviation_score: 72,
            }}
          />
        </Card>
      </div>
    </div>
  )
}

export default ThreatDetection

