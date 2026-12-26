// Shared constants for the Phase 12 security dashboard.

// Risk thresholds mirror the Phase 8/9 backend (RefinementConfig defaults).
export const RISK_ZONES = [
  { min: 0, max: 30, rangeLabel: '0-29', label: 'LOW', className: 'risk-low', dotClass: 'dot-low' },
  { min: 30, max: 70, rangeLabel: '30-69', label: 'MEDIUM', className: 'risk-medium', dotClass: 'dot-medium' },
  { min: 70, max: 100, rangeLabel: '70-100', label: 'HIGH', className: 'risk-high', dotClass: 'dot-high' },
]

export const MONITORING_STATES = {
  STOPPED: { label: 'Stopped', className: 'state-stopped' },
  RUNNING: { label: 'Running', className: 'state-running' },
  PAUSED: { label: 'Paused', className: 'state-paused' },
}

// Controlled Phase 14 telemetry scenarios for POST /monitoring/process.
export const MONITORING_SCENARIOS = ['NORMAL', 'SUSPICIOUS', 'HIGH_RISK', 'ANOMALOUS']

// Controlled Phase 6 sandbox scenarios exposed by the backend.
export const SCENARIOS = [
  {
    id: 'NORMAL_BEHAVIOUR',
    label: 'Normal Behaviour',
    description: 'Baseline read/write activity on controlled fixture files.',
  },
  {
    id: 'HIGH_DATA_VOLUME',
    label: 'High Data Volume',
    description: 'Bulk data ingestion driven by the controlled fixture.',
  },
  {
    id: 'HIGH_FILE_ACTIVITY',
    label: 'High File Activity',
    description: 'Rapid file operations on sandbox-owned fixtures.',
  },
  {
    id: 'HIGH_CONNECTION_ACTIVITY',
    label: 'High Connection Activity',
    description: 'Simulated elevated connection/destination counts.',
  },
  {
    id: 'FAILED_LOGIN_ACTIVITY',
    label: 'Failed Login Activity',
    description: 'Simulated authentication failure events.',
  },
  {
    id: 'NEW_DESTINATION',
    label: 'New Destination',
    description: 'Simulated connection to a new destination.',
  },
  {
    id: 'MULTI_FACTOR_SUSPICIOUS_BEHAVIOUR',
    label: 'Multi-Factor Suspicious Behaviour',
    description: 'Combination of several suspicious behaviour signals.',
  },
]

// Labels for behaviour feature keys returned by the backend.
export const FEATURE_LABELS = {
  scenario_id: 'Scenario',
  file_count: 'File Operations',
  bytes_read: 'Bytes Read',
  bytes_written: 'Bytes Written',
  data_volume: 'Data Volume',
  connection_count: 'Connections',
  failed_login_count: 'Failed Logins',
  new_destination_count: 'New Destinations',
  destination_count: 'Destinations',
  access_frequency: 'Access Frequency',
  duration: 'Duration (s)',
  event_count: 'Event Count',
}

export const NAV_ITEMS = [
  { to: '/', label: 'Dashboard', end: true },
  { to: '/threat-detection', label: 'Threat Detection' },
  { to: '/behaviour-analysis', label: 'Behaviour Analysis' },
  { to: '/monitoring', label: 'Continuous Monitoring' },
  { to: '/sandbox', label: 'Sandbox Analysis' },
  { to: '/threat-knowledge-base', label: 'Threat Knowledge Base' },
  { to: '/system-status', label: 'System / API Status' },
]

export const CANDIDATE_LIFECYCLE = [
  { state: 'ANOMALY', note: 'Unverified pattern flagged by anomaly detection' },
  { state: 'THREAT_CANDIDATE', note: 'Promoted to a candidate for review' },
  { state: 'UNDER_REVIEW', note: 'Awaiting verification against knowledge base' },
  { state: 'VERIFIED_THREAT', note: 'Confirmed as a threat' },
  { state: 'REJECTED / BENIGN', note: 'Terminal states for non-threats' },
]

export const POLL_INTERVALS = [
  { value: 5000, label: '5 s' },
  { value: 8000, label: '8 s' },
  { value: 15000, label: '15 s' },
  { value: 30000, label: '30 s' },
  { value: 0, label: 'Off' },
]

export const DEFAULT_POLL_INTERVAL = 8000