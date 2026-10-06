# Phase 12 Report — React Security Dashboard

**Project:** AI-Based Adaptive Threat Detection and Behavioural Analysis for Network Security
**Phase:** 12 — React Security Dashboard (frontend)
**Status:** Complete. Read-only SPA over the Phase 11 FastAPI service. No new backend logic (CORS only).

---

## 1. Objective

Provide a security-operations dashboard for the Phases 1–11 pipeline: detection, risk, behaviour,
monitoring, sandbox, threat knowledge base and system status — consuming only the existing
Phase 11 REST API, without modifying ML or backend business logic.

---

## 2. Technology Stack

| Layer | Choice |
| --- | --- |
| Build tool | Vite 5.4 (dev server on `127.0.0.1:5173`, `dist/` output, no sourcemaps) |
| UI | React 18.3 + React Router DOM 6.26 (SPA, client-side routes) |
| Styling | Plain CSS design system in `src/styles/global.css` (dark SOC theme, CSS variables) — no UI framework |
| Data layer | Native `fetch` behind a single service module (`src/services/api.js`) |
| State | Local component state + `useApiRequest` hook — no Redux/Zustand/React Query |
| Testing | Vitest 2 + Testing Library (React/Jest-DOM/User Event) + jsdom |
| Environment | Node 24 / npm 11 (Windows), `VITE_API_BASE_URL` |

Runtime dependencies are deliberately minimal: `react`, `react-dom`, `react-router-dom`.

---

## 3. Architecture

```
frontend/
├── index.html, vite.config.js, package.json, .env.example
└── src/
    ├── main.jsx, App.jsx            # bootstrap + router
    ├── services/api.js              # single API service layer (fetch, timeout, ApiError)
    ├── hooks/useApiRequest.js       # generic data hook (lazy / polling / retry)
    ├── constants/index.js           # risk zones, scenarios, nav, poll intervals
    ├── utils/format.js              # shared formatting helpers
    ├── components/
    │   ├── layout/                  # AppLayout, Header, Sidebar (off-canvas on small screens)
    │   ├── common/                  # Card, Badge, RiskBadge, RiskGauge, RiskFlow, DeviationBars, States, PageHead
    │   └── risk/                    # RiskEvaluation (adaptive risk decision form)
    ├── pages/                       # 7 routed pages
    ├── styles/global.css            # tokens, layout, responsive rules, reduced-motion
    └── test/                        # vitest setup + fetch mock server
```

Data flow: page → `useApiRequest(fn)` → `src/services/api.js` → `VITE_API_BASE_URL` (Phase 11 API).
Every backend call goes through the service module; raw `fetch` never appears in components.

**Backend change (only one):** `backend/app/main.py` registers `CORSMiddleware` restricted to
`http://127.0.0.1:5173` and `http://localhost:5173` (GET/POST, no credentials, no wildcard).
`.gitignore` was extended for `node_modules/`, `frontend/dist/`, `.vite/`, `*.local`.

---

## 4. Pages and Components

| Route | Page | Purpose |
| --- | --- | --- |
| `/` | `Dashboard` | Latest monitoring status, last-window risk/decision, recent events |
| `/threat-detection` | `ThreatDetection` | Submit feature payload → detection + adaptive risk evaluation |
| `/behaviour-analysis` | `BehaviourAnalysis` | Behaviour sandbox scenario analysis + per-feature deviation |
| `/monitoring` | `Monitoring` | Start/pause/stop, poll interval, risk trend, event list |
| `/sandbox` | `Sandbox` | Controlled Phase 6 scenario runner (7 scenarios) |
| `/threat-knowledge-base` | `ThreatKnowledgeBase` | Threat candidates and verified threats (Phase 10) |
| `/system-status` | `SystemStatus` | Live GET probes + reference list of all Phase 11 endpoints |
| `*` | falls back to `Dashboard` | |

Shared components: `Card`, `Badge`/`RiskBadge`, `RiskGauge` (SVG arc), `RiskFlow` (decision trace),
`DeviationBars`, `PageHead`, `RiskEvaluation`, plus `LoadingState`/`EmptyState`/`ErrorState`.
Layout: `AppLayout` (sidebar + header shell), `Sidebar` (`NAV_ITEMS`), `Header` (API + monitoring chips).

---

## 5. Consumed Endpoints

| Method | Endpoint | Consumers |
| --- | --- | --- |
| GET | `/health` | Header, SystemStatus |
| GET | `/` | SystemStatus |
| POST | `/api/v1/detection/analyze` | ThreatDetection |
| POST | `/api/v1/risk/evaluate` | ThreatDetection, RiskEvaluation |
| POST | `/api/v1/behaviour/sandbox` | BehaviourAnalysis, Sandbox |
| GET | `/api/v1/monitoring/status` | Dashboard, Monitoring, Header, SystemStatus |
| POST | `/api/v1/monitoring/start` \| `/pause` \| `/stop` | Monitoring |
| GET | `/api/v1/monitoring/events` | Dashboard, Monitoring |
| GET | `/api/v1/threats` | ThreatKnowledgeBase, SystemStatus |

`SystemStatus` deliberately probes only safe GET endpoints; POST endpoints are listed for reference
and never invoked from that page.

---

## 6. State Management

- `useApiRequest(fn, { lazy, interval })` → `{ data, error, loading, trigger, retry }`.
- At most one request in flight (ref-guarded); polling via `setInterval` (no WebSockets/SSE in Phase 12).
- Default poll intervals: dashboard 8 s, header 10 s, TKB 10 s; Monitoring exposes 5/8/15/30 s/Off.
- Lazy mode (`lazy: true`) for on-submit calls (detection, sandbox).
- No global store — each page owns its state; config comes from `VITE_API_BASE_URL`
  (default `http://127.0.0.1:8001`).

---

## 7. Error / Loading / Empty States

- **Loading:** `LoadingState` spinner (`role="status"`, `aria-live="polite"`).
- **Error:** `ErrorState` with `role="alert"`; distinguishes `status 0` ("API unavailable" /
  timeout) from HTTP errors ("HTTP 4xx/5xx"), plus a Retry action.
- **Empty:** `EmptyState` — the dashboard never fabricates values. With no completed monitoring
  window it renders **"No analysis available"** (Dashboard, ThreatDetection, Sandbox,
  BehaviourAnalysis, RiskEvaluation); Monitoring renders "No monitoring events"; the TKB renders
  "No threat candidates" / "No verified threats".
- JSON feature input in ThreatDetection validates client-side and reports `role="alert"` inline.

---

## 8. Responsive Design

- Breakpoints: `1200px`, `1024px`, `720px` (grid collapses 3→2→1 columns).
- ≤720 px: sidebar becomes an off-canvas drawer toggled by the header button, with a backdrop layer.
- Fluid chart/gauge SVGs (`width="100%"`), `prefers-reduced-motion: reduce` disables animation.

---

## 9. Accessibility

- Landmarks: `<nav aria-label="Main navigation">`, labelled controls.
- Status regions: `role="status"` + `aria-live="polite"` for loading; `role="alert"` for errors.
- All form inputs have `<label htmlFor>`; SVG visualizations expose `role="img"` with descriptive
  `aria-label` (e.g. `Risk score 42 out of 100, category MEDIUM`).
- Decorative glyphs/dots/arrows are `aria-hidden="true"`; visible keyboard focus rings on links,
  buttons and fields.

---

## 10. Security

- CORS on the backend restricted to the two Vite dev origins — no wildcard, `allow_methods`
  limited to GET/POST, `allow_headers` to `Content-Type`, credentials disabled.
- Frontend holds no secrets: only the public base URL (`VITE_API_BASE_URL`), `.env` is git-ignored
  and only `.env.example` is committed.
- No `dangerouslySetInnerHTML`, no `innerHTML`, no `eval`, no `localStorage`/`sessionStorage` usage.
- Read-only consumption of GET data; mutations limited to the documented monitoring control and
  synthetic analysis endpoints (no file/network/admin operations, no malware handling).
- Production build ships without sourcemaps (`build.sourcemap: false`).

---

## 11. Test Results

| Suite | Command | Result |
| --- | --- | --- |
| Backend regression | `python -m pytest -q` | **227 passed**, 0 failed (65.30 s) |
| Frontend | `npm test` (vitest run) | **43 passed / 43**, 0 failed across 8 files (25.05 s) |

Frontend files: `api.test.js` (10), `visualizations.test.jsx` (5), `useApiRequest.test.jsx` (4),
`ThreatKnowledgeBase.test.jsx` (6), `Monitoring.test.jsx` (6), `Dashboard.test.jsx` (4),
`App.test.jsx` (5), `Sandbox.test.jsx` (3).

Coverage of behaviour: API service (URL, method, timeout, `ApiError` mapping, network failure),
hook semantics (lazy, polling, single-flight, retry), page rendering for populated/empty/error
states, and the "no fabricated data" assertion. Backend total is unchanged from Phase 11 — the CORS
change introduced no regressions.

---

## 12. Build Results

`npm run build` (Vite 5.4.21): **PASS** in 11.17 s, 57 modules transformed.

| Asset | Size | gzip |
| --- | --- | --- |
| `dist/index.html` | 0.48 kB | 0.31 kB |
| `dist/assets/index-*.css` | 11.76 kB | 3.18 kB |
| `dist/assets/index-*.js` | 209.53 kB | 65.35 kB |

`dist/` is git-ignored; only sources are kept in the repository.

---

## 13. Known Limitations

1. **Read-mostly API:** the Phase 11 threat endpoint is read-only `GET /api/v1/threats` — no
   candidate promote/verify/reject actions exist, so the TKB is display-only.
2. **Empty monitoring events by default:** `GET /api/v1/monitoring/events` returns no items until
   the orchestrator completes analysis windows; there is no window-processing endpoint yet, so the
   Dashboard honestly shows "No analysis available".
3. **No verification write endpoints:** nothing in the API writes to the Phase 10 verified-threat
   store from the UI.
4. **Polling only:** no WebSocket/SSE push; risk trend needs ≥2 completed windows to render.
5. **No authentication/authorisation** and no persistence (no DB, no local cache) — consistent with
   the research scope of Phases 1–11.
6. **Dev-server delivery:** the verified flow is Vite dev server; no production hosting/reverse-proxy
   configuration is provided.

---

## 14. Phase 13 Handoff

Recommended next phase: turn the dashboard from read-mostly into an operator console.

- Add API endpoints for window processing/analysis history (so Dashboard/Trend have real data) and
  for candidate verification (promote/reject) with an audit trail.
- Replace polling with SSE/WebSocket push once the backend supports it; add auth (API token) before
  any non-local deployment, and wire `allow_origins` to the deployed origin.
- Then: code-splitting/RBAC hardening, E2E tests (Playwright) against a seeded backend, and
  packaging (`preview`/container) for a stable demo environment.

---

## Verification Summary

- Backend: `227 passed` — Frontend: `43 passed` — Build: `PASS`.
- `git status`: only `.gitignore`, `backend/app/main.py` modified and `frontend/` sources added;
  no junk tracked (`venv/`, `node_modules/`, `dist/`, `.env`, `IoT_Intrusion.csv`,
  `sandbox/runtime/` all ignored), **no commit made** per instruction.
