# AI-Based Adaptive Threat Detection and Behavioural Analysis for Network Security

## Overview

This is a research-grade project in its foundation phase. It provides a clean, modular structure for building an AI-based adaptive threat detection system for network security.

## Project Structure

- \ackend/\ - FastAPI backend application
- \ml/\ - Machine learning models and pipelines
- \monitoring/\ - Monitoring and logging utilities
- \sandbox/\ - Safe analysis environment
- \rontend/\ - Frontend application
- \	ests/\ - Test suite
- \docs/\ - Documentation
- \data/\ - Data storage (\aw/\, \processed/\, \eatures/\, \models/\)

## Setup Instructions

### 1. Create and activate Python virtual environment

**Windows (PowerShell):**
`powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
`

**Windows (Command Prompt):**
`cmd
python -m venv venv
venv\Scripts\activate.bat
`

**Linux/macOS:**
`ash
python -m venv venv
source venv/bin/activate
`

### 2. Install dependencies

`ash
pip install -r requirements.txt
`

### 3. Configure environment variables

Copy the example environment file and update values as needed:
`ash
cp .env.example .env
`

The full set of supported keys is in `.env.example`. Keys are case-sensitive: use the exact UPPERCASE spelling shown there. The following values are repaired to a safe default when they are blank or malformed, so a bad `.env` entry can never abort startup:

| Variable | Default | Blank / invalid value falls back to |
| --- | --- | --- |
| `DEBUG` | `True` | `True` |
| `LOG_LEVEL` | `INFO` | `INFO` |
| `MONITORING_WINDOW_INTERVAL` | `3.0` | `3.0` |

`MONITORING_WINDOW_INTERVAL` must be a positive number of seconds; blank, non-numeric, non-positive, `nan` or `inf` values fall back to `3.0`.

### 4. Run the backend

`ash
uvicorn backend.app.main:app --reload --host 127.0.0.1 --port 8001
`

### 5. Verify health endpoint

Once running, visit:
- http://127.0.0.1:8001/health (returns \{"status": "ok"}\)
- http://127.0.0.1:8001/docs (Swagger UI)

## Frontend (Phase 12)

React security dashboard in `frontend/` (Vite + React 18). It consumes the Phase 11 API only; no backend logic was changed beyond a CORS policy restricted to the Vite dev origins.

### Prerequisites

- Node.js 18+ and npm (verified on Node 24 / npm 11)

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

### Frontend commands

```bash
npm test         # Vitest + Testing Library (44 tests)
npm run build    # production build to frontend/dist
npm run preview  # serve the production build locally
```

## Notes

- No real database connection is established at this stage; configuration is provided for future use.
- No network packet capture is implemented yet.
- No malware execution or handling of untrusted files.
- Windows Defender/Firewall remain unchanged.
- No unnecessary administrator privileges are requested.

## Development

### Run tests
`ash
pytest
`

## License

[Add license information as appropriate for your use case.]
