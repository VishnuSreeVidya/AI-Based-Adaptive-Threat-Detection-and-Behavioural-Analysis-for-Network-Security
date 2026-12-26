# AI-Based Adaptive Threat Detection and Behavioural Analysis for Network Security

## Overview

Final-year major project prototype combining supervised known-threat classification, graph-based anomaly detection, fuzzy initial risk scoring, synthetic behavioural baseline deviation analysis, adaptive risk refinement, continuous controlled monitoring, post-ALLOW drift alerting, a human-reviewed Threat Knowledge Base (TKB), atomic local runtime snapshot recovery, a FastAPI REST backend, and a React 18 / Vite 5 security dashboard.

All monitoring and sandbox operations are strictly **controlled, local, and metadata-only** — there is no live packet capture, no malware execution, no OS firewall modification, and no automatic model retraining.

## Implementation Status

| Component | Status | Notes |
| --- | --- | --- |
| Preprocessing pipeline (Phase 2) | Implemented | `IoT_Intrusion.csv` deduplicated (983,019 rows, 41 features, train-only `StandardScaler`) |
| Known-threat classifier (Phase 3) | Implemented | Binary Random Forest (`n_estimators=120`, threshold `0.05`) |
| Anomaly detector (Phase 4) | Implemented | GCAE (`19,017` params, threshold `0.09075428`) + baseline Autoencoder (`0.02080734`) |
| Initial risk scoring (Phase 5) | Implemented | Mamdani fuzzy inference engine (`ml/risk/fuzzy_engine.py`) |
| Controlled sandbox (Phase 6) | Implemented | Deterministic synthetic scenarios under `sandbox/` |
| Behaviour baseline & deviation (Phase 7) | Implemented | `diverse_normal_v1` baseline (48 synthetic samples, seed `20260101`) |
| Adaptive risk decision (Phase 8) | Implemented | Bounded refinement (`max_behavioural_adjustment=30.0`), override rules, explainability |
| Continuous monitoring & replay (Phases 9, 14+) | Implemented | Controlled source + allowlisted local metadata replay (`monitoring/replay_source.py`, max 5 events/window) |
| Activity tracking & post-ALLOW alerts | Implemented | Correlates observations by `activity_id` with alert lifecycle (`acknowledge`/`resolve`/`reopen`) |
| User review workflow & decision journal | Implemented | `ALLOW` / `VERIFY` (max 1) / `BLOCK` (in-place); append-only `data/processed/user_decisions.jsonl` |
| Threat Knowledge Base & review audit (Phase 10+) | Implemented | Atomic JSON saves (`os.replace`), human review statuses, persisted `review_audit` history |
| Controlled learning approval | Implemented | Explicit human approval gate for `VERIFIED_THREAT` candidates (`learning_service.py`) |
| Runtime snapshot persistence & recovery | Implemented | Atomic JSON snapshot (`data/processed/runtime_state.json`), validation & rollback, always restores into `STOPPED` |
| FastAPI REST API (Phase 11+) | Implemented | 32 unique endpoints across health, detection, risk, behaviour, sandbox, monitoring, threats |
| React security dashboard (Phase 12+) | Implemented | 7 routed pages; live status checks only probe 5 safe GET endpoints |
| Live packet capture / PostgreSQL / OS firewall | Not implemented | `LocalNetworkMonitoringSource` is a stub; persistence uses local JSON/JSONL files |

## Project Structure

- `backend/` - FastAPI application (`api/routes/`, `api/schemas/`, `core/`, `services/`)
- `ml/` - Preprocessing, Random Forest classification, GCAE/Autoencoder anomaly detection, fuzzy & adaptive risk, behaviour baseline, Threat Knowledge Base, held-out utilities
- `monitoring/` - Orchestrator, controlled telemetry source, allowlisted local metadata replay source (`monitoring/replay_fixtures/`), 41-feature adapter
- `sandbox/` - Safety-bounded synthetic behavioural scenario runner and fixtures
- `frontend/` - React 18 + Vite 5 SOC dashboard and Vitest test suite
- `tests/` - Pytest backend and ML test suite (with shared production-file isolation in `tests/conftest.py`)
- `docs/` - Phase reports, dataset analysis, and consolidated final project report
- `data/` - Data storage (`raw/`, `processed/`, `features/`, `models/`)

## Setup Instructions

### 1. Create and activate Python virtual environment

**Windows (PowerShell):**
```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
```

**Windows (Command Prompt):**
```cmd
python -m venv venv
venv\Scripts\activate.bat
```

**Linux/macOS:**
```bash
python -m venv venv
source venv/bin/activate
```

### 2. Install Python dependencies

```bash
pip install -r requirements.txt
```

### 3. Configure environment variables

Copy the example environment file and update values as needed:
```bash
cp .env.example .env
```

The full set of supported keys is in `.env.example`. Keys are case-sensitive: use the exact UPPERCASE spelling shown there. The following values are repaired to a safe default when they are blank or malformed, so a bad `.env` entry can never abort startup:

| Variable | Default | Blank / invalid value falls back to |
| --- | --- | --- |
| `DEBUG` | `True` | `True` |
| `LOG_LEVEL` | `INFO` | `INFO` |
| `MONITORING_WINDOW_INTERVAL` | `3.0` | `3.0` |

`LOG_LEVEL` is case-insensitive; recognised values are `CRITICAL`, `ERROR`, `WARNING`, `INFO`, `DEBUG`, `NOTSET`. Any blank or unrecognised value falls back to `INFO`.

`MONITORING_WINDOW_INTERVAL` must be a positive number of seconds; blank, non-numeric, non-positive, `nan` or `inf` values fall back to `3.0`.

User decision audit records are appended as JSONL (one record per line) to `data/processed/user_decisions.jsonl`. Writes are best-effort: a serialization or I/O failure is logged as a warning and the monitoring action outcome is unchanged.

### 4. Run the backend

```bash
uvicorn backend.app.main:app --reload --host 127.0.0.1 --port 8001
```

### 5. Verify health endpoint

Once running, visit:
- http://127.0.0.1:8001/health (returns `{"status": "ok"}`)
- http://127.0.0.1:8001/docs (Swagger UI)

## REST API Endpoints (32 Unique Routes)

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/` | API root metadata |
| `GET` | `/health` | Service health check |
| `POST` | `/api/v1/detection/analyze` | Known-threat + anomaly + initial fuzzy risk analysis (raw 41-feature space) |
| `POST` | `/api/v1/risk/evaluate` | Phase 8 adaptive risk refinement & decision |
| `POST` | `/api/v1/behaviour/analyze` | Phase 7 behavioural baseline deviation analysis |
| `POST` | `/api/v1/behaviour/sandbox` | Controlled sandbox scenario simulation + scoring |
| `POST` | `/api/v1/sandbox/verify` | Linked sandbox verification evidence (attaches without auto-verifying) |
| `GET` | `/api/v1/monitoring/status` | State, active source/replay provenance, and runtime recovery summary |
| `POST` | `/api/v1/monitoring/start` | Start controlled/replay window monitoring |
| `POST` | `/api/v1/monitoring/pause` | Pause monitoring |
| `POST` | `/api/v1/monitoring/resume` | Resume monitoring |
| `POST` | `/api/v1/monitoring/stop` | Stop monitoring and persist runtime snapshot |
| `POST` | `/api/v1/monitoring/source` | Select `controlled` or allowlisted `replay` metadata source (persisted immediately) |
| `POST` | `/api/v1/monitoring/process` | Process one monitoring window |
| `GET` | `/api/v1/monitoring/events` | Full monitoring window feed (active + blocked history) |
| `GET` | `/api/v1/monitoring/active` | Active monitoring list (includes in-place `BLOCKED` records) |
| `GET` | `/api/v1/monitoring/history` | `BLOCKED` records retained for audit |
| `GET` | `/api/v1/monitoring/timeline` | Read-only chronological merge of windows and behaviour alerts |
| `GET` | `/api/v1/monitoring/activities` | Tracked activities |
| `GET` | `/api/v1/monitoring/activities/{activity_id}` | Activity detail, observations, alerts, and backtracking |
| `GET` | `/api/v1/monitoring/alerts` | Post-ALLOW behaviour-change alerts |
| `GET` | `/api/v1/monitoring/alerts/{alert_id}` | Single alert detail |
| `POST` | `/api/v1/monitoring/alerts/{alert_id}/acknowledge` | Acknowledge an alert |
| `POST` | `/api/v1/monitoring/alerts/{alert_id}/resolve` | Resolve an alert |
| `POST` | `/api/v1/monitoring/alerts/{alert_id}/reopen` | Reopen an alert |
| `GET` | `/api/v1/monitoring/review/{window_id}` | Window Behaviour Analysis Report |
| `POST` | `/api/v1/monitoring/action` | Record `ALLOW` / `BLOCK` or run single `VERIFY` re-analysis |
| `POST` | `/api/v1/monitoring/verify` | Explicit alias for `action=VERIFY` |
| `GET` | `/api/v1/threats` | Threat Knowledge Base candidates and verified threats |
| `GET` | `/api/v1/threats/learning` | Controlled-learning versions and approval history |
| `POST` | `/api/v1/threats/{candidate_id}/review` | Explicit human TKB review (`UNDER_REVIEW`, `VERIFIED_THREAT`, `REJECTED`, `BENIGN`) |
| `POST` | `/api/v1/threats/{candidate_id}/approve-for-learning` | Approve a `VERIFIED_THREAT` candidate for controlled learning |

## Frontend

React security dashboard in `frontend/` (Vite 5 + React 18). All backend calls go through `frontend/src/services/api.js`.

### Prerequisites

- Node.js 18+ and npm (verified on Node 24 / npm 11 in earlier phases)

### Install dependencies

```bash
cd frontend
npm install
```

### Configure the API base URL (optional)

`frontend/.env.example` documents the setting; copy it to `frontend/.env` to override the default (`http://127.0.0.1:8001`):

```bash
VITE_API_BASE_URL=http://127.0.0.1:8001
```

### Run both apps

Terminal 1 — backend (port 8001, matching the dashboard default):

```bash
uvicorn backend.app.main:app --reload --host 127.0.0.1 --port 8001
```

Terminal 2 — frontend dev server:

```bash
cd frontend
npm run dev
```

Then open http://127.0.0.1:5173. Verify the API at http://127.0.0.1:8001/health.

### GitHub Pages

The frontend is published at [the GitHub Pages application](https://vishnusreevidya.github.io/AI-Based-Adaptive-Threat-Detection-and-Behavioural-Analysis-for-Network-Security/). Its routes use URL fragments so navigation and refreshes work on GitHub Pages.

GitHub Pages hosts only the static React frontend; it cannot run FastAPI or ML inference. API-backed detection, risk evaluation, monitoring, sandbox verification, threat review, and live status features require a separately hosted backend. Set `VITE_API_BASE_URL` when building the frontend and configure the backend to allow the Pages origin. Without that, the frontend uses its existing local development default (`http://127.0.0.1:8001`), which is not publicly reachable by site visitors.

### Frontend commands

```bash
npm test         # Vitest + Testing Library (13 test files)
npm run build    # production build to frontend/dist
npm run preview  # serve the production build locally
```

## Persistence & Safety Notes

- No real PostgreSQL connection is established; `data/processed/runtime_state.json`, `data/processed/threat_knowledge_base.json`, and `data/processed/user_decisions.jsonl` provide local atomic/append-only JSON persistence.
- Raw telemetry event queues (`MON.events`) are intentionally **non-persistent** and cleared on snapshot restore; restored snapshots always enter the `STOPPED` monitoring state.
- No network packet capture, packet injection, or OS firewall changes are implemented.
- No malware execution or handling of untrusted files.
- Windows Defender/Firewall remain unchanged and no administrator privileges are requested.

## Development

### Run tests

Shared fixtures in `tests/conftest.py` redirect production JSON/JSONL paths (`threat_knowledge_base.json`, `runtime_state.json`, `user_decisions.jsonl`, `behaviour_baseline.json`, `verified_threat_candidates/`) to per-test temporary paths.

```bash
# Focused backend suites covering recent hardening fixes
pytest -q tests/test_threat_service.py tests/test_monitoring_tkb_integration.py tests/test_runtime_persistence.py

# Full backend test suite
pytest
```

## Documentation

See the [final project report](docs/final_project_report.md) for the consolidated report covering architecture, methodology, verified experimental results, recent hardening fixes, limitations, and conclusion.

## License

[Add license information as appropriate for your use case.]
