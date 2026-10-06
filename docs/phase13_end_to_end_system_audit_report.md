# Phase 13 Report — End-to-End System Audit, Integration Validation & Research Readiness

**Project:** AI-Based Adaptive Threat Detection and Behavioural Analysis for Network Security
**Phase:** 13 — End-to-End System Audit, Integration Validation & Research Readiness
**Audit window:** Phases 1–12 as present in the working tree at audit start (git: 176 tracked files, clean tree)
**Status:** Complete. Audit performed, integration defects fixed, regressions green, limitations documented honestly.

---

## 1. Objective

Audit the assembled system (Phases 1–12) end to end: verify regressions, trace every API route to the
module behind it, prove (or disprove) that the ML pipeline is real at each stage, verify controlled
scenario behaviour, fix only genuine Phase 13 integration defects, document every stub/simulation
honestly, and produce this report plus a labelled final architecture diagram and audit verdict.

**Hard constraints honoured:** no commits, no pushes, no `git reset/clean/checkout`, no redesign, no ML
algorithm changes, no Phase 14 work, no dangerous cybersecurity functionality, no over-engineering
(no auth, no WebSockets, no Redis, no new services). Where a limitation was found, it is documented
rather than papered over with architecture changes.

---

## 2. Audit Method & Evidence Sources

- Full read-through of backend routes/schemas/services, `ml/*`, `monitoring/*`, `sandbox/*`, frontend pages/services.
- Regression suites before changes: backend `227 passed`, frontend `43 passed`, `npm run build` OK (baselines).
- Dedicated audit scripts (kept outside the repo so the tree stays clean):
  - `phase13_audit.py` → endpoint sweep, lifecycle probes, stub proof (tiny vs extreme input) → `phase13_audit_results.json`
  - `phase13_ml_audit.py` → direct RF/AE/fuzzy predictions on real dataset rows → `phase13_ml_results.json`
  - `phase13_final_evidence.py` → post-fix full evidence sweep → reproduced in Section 5/10/11/15 below
- Post-fix: `tests/test_phase13_integration.py` (9 new deterministic tests) plus full re-runs of all three gates.

---

## 3. Repository & Artifact Inventory

**Tracked (176 files):** all application code, tests, docs, `requirements.txt`, `README.md`, `.env.example`,
`frontend/.env.example`. **Not tracked (verified via `git ls-files`):** `IoT_Intrusion.csv`, `venv/`,
`node_modules/`, `frontend/dist/`, `.env`, `*.pkl`, `*.pt`, `data/models/*`, `data/processed/*`.

| Artifact | Size / state | Status |
|---|---|---|
| `data/models/known_threat_binary_rf.pkl` | 14.9 MB, 41 features, threshold 0.05, random_state 42 | present, untracked (regenerable) |
| `data/models/gcae_unknown_anomaly.pt` | 8.8 MB, threshold 0.09075428098440172 | present, untracked |
| `data/models/autoencoder_baseline.pt`, `scaler.pkl`, `*_metadata.json` | present | untracked |
| `data/processed/{X,y}_{train,val,test}.parquet` | present | untracked |
| `data/models/behaviour_baseline.json` | **created at runtime** by the wired behaviour service (gitignored) | resolved audit finding |
| `data/processed/threat_knowledge_base.json` | absent (no verified threats yet) | honest empty state |

Reproducibility gap found and fixed: `requirements.txt` omitted every ML dependency actually imported by
the code (`numpy`, `pandas`, `scikit-learn`, `torch`, `torch_geometric`) and the parquet engine (`pyarrow`).
All six were added (unpinned, matching the file's existing style). Observed installed versions:
numpy 2.5.3, pandas 3.0.6, scikit-learn 1.9.1, torch 2.14.1+cpu, torch-geometric 2.8.0.post1, pyarrow 25.0.1.

---

## 4. Regression Test Results (final)

| Gate | Baseline | After Phase 13 | Result |
|---|---|---|---|
| `pytest -q` (backend) | 227 passed, 55.8s | **236 passed**, 73.8s (model-loading tests add ~12s) | ✅ no regressions, +9 integration tests |
| `npm test -- --run` (frontend) | 43 passed, 8 files | **44 passed**, 8 files, 5.3s | ✅ no regressions, +1 resume test |
| `npm run build` (vite 5.4.21) | OK, 57 modules | ✅ OK, 57 modules, `index-plndbuwa.js` 210.25 kB (gzip 65.57 kB) | ✅ |

No existing test was modified to make anything pass; the only edit to an existing test file added a new
`it(...)` case for the new resume endpoint. README test count updated 43 → 44 (doc mismatch fix).

---

## 5. API Endpoint Inventory & Status Verification

13 endpoints, all verified **HTTP 200** post-fix via TestClient sweep:

```
GET  /health                              -> 200        GET  /                                -> 200
POST /api/v1/detection/analyze            -> 200        POST /api/v1/risk/evaluate            -> 200
POST /api/v1/behaviour/analyze            -> 200        POST /api/v1/behaviour/sandbox        -> 200
GET  /api/v1/threats                      -> 200        GET  /api/v1/monitoring/status        -> 200
POST /api/v1/monitoring/start             -> 200        POST /api/v1/monitoring/pause         -> 200
POST /api/v1/monitoring/resume            -> 200        POST /api/v1/monitoring/stop          -> 200
GET  /api/v1/monitoring/events            -> 200
```

New/changed semantics: invalid monitoring transitions now return **400 `{"detail": "invalid transition"}`**
(previously an uncaught `MonitoringError` → **500** — verified before and after); missing model artifacts
return **503** with a regeneration hint; invalid behaviour feature values (negative/NaN) return **422**
(previously would surface as 500).

CORS: restricted to `http://127.0.0.1:5173` / `http://localhost:5173`, methods GET/POST only, no wildcard. ✅

---

## 6. Phase-by-Phase Audit Status (Phases 1–12)

| Phase | Module | Audit verdict |
|---|---|---|
| 1 | Project scaffolding, safety docs | IMPLEMENTED |
| 2 | Preprocessing (41 features, splits, scaler) | IMPLEMENTED — artifacts verified, original CSV untouched |
| 3 | RF known-threat classification | IMPLEMENTED — real `predict_proba`, threshold 0.05 |
| 4 | GCAE anomaly detection | IMPLEMENTED — real forward pass, threshold 0.09075428 |
| 5 | Fuzzy risk engine | IMPLEMENTED — real centroid defuzzification |
| 6 | Sandbox + controlled fixtures | IMPLEMENTED — deterministic, safety-bounded |
| 7 | Behaviour baseline/deviation/scoring | IMPLEMENTED — **was not wired to the API (fixed)** |
| 8 | Adaptive risk decision | IMPLEMENTED — real formula, explainability produced |
| 9 | Monitoring orchestrator | PARTIAL — state machine real; **window ML inputs hardcoded (not fixed, see §22)**; network source STUB; resume was missing from API (fixed) |
| 10 | Threat knowledge base | PARTIAL — full lifecycle in modules/tests; **no write/verify endpoints (documented)**; `_load` restores only `verified`, not `candidates` (documented) |
| 11 | FastAPI integration | Was PARTIAL (3 stub services) → **IMPLEMENTED after §9 fixes** |
| 12 | React dashboard | IMPLEMENTED — honest empty states, no fabricated data; example features fixed to real 41-feature names |

---

## 7. Defects Found in the Phase 13 Audit

Critical (integration — API claimed functionality it did not have):

1. **`detection_service.py` was a stub** — returned `mp=0.1, BENIGN, an=0.1, risk=10.0, LOW` *identically*
   for a tiny vector and an extreme one (proof: `identical: true` in `phase13_ml_results`). The Phase 3/4
   models existed and worked but were never called by the API.
2. **`behaviour_service.py` hardcoded** `behaviour_deviation_score=5.0, category=LOW` for **every** scenario
   after running the sandbox — `BehaviourScorer` (Phase 7) was never called.
3. **`threat_service.py` used `Path(tempfile.mktemp(suffix=".json"))`** — a fresh empty path on every call,
   so `GET /threats` could never reflect the shared knowledge base.
4. **`RiskResponse` schema dropped `reasons` and `decision_trace`** — Phase 8 explainability existed
   (`DecisionResult.to_dict()`) but the API discarded it.
5. **Monitoring invalid transition → HTTP 500** (uncaught `MonitoringError`), and **no `/monitoring/resume`
   endpoint** although `orchestrator.resume()` and the PAUSED state existed (Phase 9's own design).
6. **`requirements.txt` omitted all ML dependencies** (reproducibility gap).

Documented-only findings (deliberately **not** fixed — see §22): monitoring `process_window` hardcodes
detection inputs; `LocalNetworkMonitoringSource` yields nothing; TKB write lifecycle not exposed;
`knowledge_base._load` does not restore candidates; behaviour baseline zero-variance category ceiling.

---

## 8. Justified Fixes Applied in Phase 13

Only integration defects; no algorithm, schema-of-record, or architecture changes.

| # | File | Change |
|---|---|---|
| 1 | `backend/app/services/detection_service.py` | Wired to real `ml.classification.predict` (RF) + `ml.anomaly.predict` (GCAE) + `ml.risk.fuzzy_engine.RiskEngine`, thread-safe one-time load, per-model feature alignment; absent/non-numeric features default to 0.0 and are **counted** (`missing_feature_count`) instead of silently ignored |
| 2 | `backend/app/services/behaviour_service.py` | Wired to `BehaviourScorer` with a baseline loaded from `data/models/behaviour_baseline.json` or built once from controlled normal fixtures via Phase 7's own `create_baseline_from_normal` (persisted); also honours the request's `features` field (custom vectors are scored) |
| 3 | `backend/app/services/threat_service.py` | Reads the shared `ThreatKnowledgeBase()` at `DEFAULT_TKB_PATH`; returns real `candidates` + `verified` |
| 4 | `backend/app/api/schemas/risk.py` | `RiskResponse` now carries `reasons: List[str]` and `decision_trace: Dict` |
| 5 | `backend/app/api/schemas/detection.py` | Added `missing_feature_count: int = 0` (honest partial-vector reporting) |
| 6 | `backend/app/api/routes/detection.py` | `FileNotFoundError` → HTTP 503 with regeneration hint (honest failure if artifacts absent) |
| 7 | `backend/app/api/routes/behaviour.py` | `ValueError` (invalid feature values) → HTTP 422 |
| 8 | `backend/app/api/routes/monitoring.py` + `monitoring_service.py` | `MonitoringError` → HTTP 400; added `POST /api/v1/monitoring/resume` |
| 9 | `frontend/src/services/api.js`, `Monitoring.jsx` | `monitoring.resume()` + RESUME button (enabled only in PAUSED) |
| 10 | `frontend/src/pages/ThreatDetection.jsx` | Example input now uses **real dataset feature names** (`flow_duration`, `Header_Length`, `Protocol Type`, `Rate`, `Tot size`, `rst_count` — previously invented names like `packet_count` that no model recognises); result panel shows defaulted-feature count; copy states honestly that omitted features score as 0.0 |
| 11 | `requirements.txt` | Added numpy, pandas, pyarrow, scikit-learn, torch, torch-geometric |
| 12 | `tests/test_phase13_integration.py` (new, 9 tests), `Monitoring.test.jsx` (+1), `README.md` (count fix) | Deterministic integration coverage of every fix |

---

## 9. Detection Pipeline Trace (Phase 3 + 4 + 5) — post-fix, via HTTP

Live evidence (`POST /api/v1/detection/analyze` with real `X_test.parquet` rows):

| Input (true label) | RF `malicious_probability` | Label (thr 0.05) | AE `anomaly_score` (thr 0.0908) | Fuzzy initial risk |
|---|---|---|---|---|
| `BenignTraffic` row | 0.0006196469 | BENIGN | 0.0012680750 (not anomalous) | 15.53 LOW |
| `DDoS-SYN_Flood` row | **1.0** | **MALICIOUS** | 0.1188834142 (anomalous) | **84.47 HIGH** |

- RF: 41 features, `predict_proba` at threshold 0.05 (validation-selected). AE: real reconstruction forward
  pass; its own interpretation string is passed through untouched: *"Deviation from learned benign
  behaviour. Not a confirmation of malicious or zero-day activity."*
- Anomaly ≠ malicious, verified live via `/risk/evaluate`: `an=0.95` → override → **70.0 HIGH BLOCK**,
  but `an=0.65` → **11.5 LOW ALLOW**. Only `mp>0.9`, `an>0.9`, or refined ≥ 70 force the HIGH/BLOCK override.
- Partial vectors work: `{"rst_count": 4, "Rate": 12.0}` → 200, `missing_feature_count=39` — a real
  prediction on an incomplete vector, reported as incomplete.

---

## 10. Adaptive Risk Refinement Trace (Phase 8) — post-fix, via HTTP

Formula verified exactly as designed: `badj = clamp(bd/100 × 30.0, 0, 30.0)`; `refined = clamp(ir + badj, 0, 100)`;
thresholds LOW < 30 ≤ MEDIUM < 70 ≤ HIGH.

| Case (`/risk/evaluate`) | adjustment | refined | category | decision | reasons |
|---|---|---|---|---|---|
| ir=62, mp=0.85, an=0.4, bd=40 | +12.0 | **74.0** | HIGH | BLOCK | `high malicious probability`… |
| ir=10, an=0.95 (override) | +1.5 | 70.0 | HIGH | BLOCK | `high anomaly score` |
| ir=10, an=0.65 | +1.5 | 11.5 | LOW | ALLOW | `low combined evidence` |
| ir=10, mp=0.95 (override) | +1.5 | 70.0 | HIGH | BLOCK | `high malicious probability` |
| ir=50, bd=100 (cap) | **+30.0** | 80.0 | HIGH | BLOCK | `high behavioural deviation` |

`reasons` and `decision_trace` now reach the client (fix #4); `decision_trace` mirrors the final numbers
plus reasons. (The dashboard's `RiskFlow` renders the numeric flow only — reasons are API-available but
not yet visualised; documented, not a defect.)

---

## 11. Behaviour Pipeline Trace (Phase 6 + 7) — post-fix, via HTTP

Sandbox runs the controlled fixture, aggregates 12 numeric fields, then **`BehaviourScorer.compare`
(Phase 7) scores them against the normal baseline** (pre-fix: score always 5.0/LOW):

| Scenario | score | category |
|---|---|---|
| NORMAL_BEHAVIOUR | 0.0 | LOW |
| HIGH_FILE_ACTIVITY | 10.42 | LOW |
| HIGH_DATA_VOLUME | 10.42 | LOW |
| FAILED_LOGIN_ACTIVITY | 10.42 | LOW |
| HIGH_CONNECTION_ACTIVITY | 12.50 | LOW |
| NEW_DESTINATION | 12.50 | LOW |
| MULTI_FACTOR_SUSPICIOUS_BEHAVIOUR | **16.67** | LOW |

Ordering is correct (suspicious strictly highest, normal zero) and scores are scenario-sensitive for the
first time. The category ceiling is a **documented limitation**, not a defect: controlled normal fixtures are
deterministic → zero-variance baseline → `normalized_deviation` caps at 1.0 per field →
`mean(nd) × 25 ≤ 25` → LOW is unavoidable for these fixtures. MEDIUM/HIGH become reachable only with a
baseline built from diverse real normal traces (`create_baseline_from_normal` is the provided entry point).
Custom feature vectors are also accepted and scored (`scenario_id: "custom:…"`); invalid values → 422.

---

## 12. Threat Knowledge Base Trace (Phase 10)

- `GET /api/v1/threats` now reads the **shared** `DEFAULT_TKB_PATH` (`data/processed/threat_knowledge_base.json`)
  → `{"candidates": [], "verified": []}` — honest: no threat has ever been verified in this deployment.
- The full Phase 10 lifecycle (ANOMALY → THREAT_CANDIDATE → VERIFIED_THREAT / REJECTED / BENIGN, stable IDs,
  duplicate handling, audit log, `DatasetUpdate` queue, `ModelRegistry`) is implemented in modules and covered
  by 30 dedicated tests (`test_tkb.py`, `test_tkb_clean.py`) — but **exposed read-only via the API**; there are
  no candidate/verify HTTP endpoints (documented limitation, see §22).
- `knowledge_base._load` restores only `verified`, not `candidates` — candidates therefore do not survive a
  process restart even though `save()` writes them. Documented, not changed (Phase 10 behaviour, outside the
  integration-fix mandate).

---

## 13. Monitoring Pipeline Trace (Phase 9) — post-fix, via HTTP

- Lifecycle via API now complete and client-safe:
  `start → 200 RUNNING`, `pause → 200 PAUSED`, `resume → 200 RUNNING`, `stop → 200 STOPPED`, `start → 200 RUNNING`,
  `start (from RUNNING) → 400 "invalid transition"` (was **500**), `resume (not paused) → 400`.
- `GET /monitoring/events` returns completed windows; resource limits and bounded retention enforced
  (24 Phase 9 tests unchanged and green).
- **Remaining core limitation (documented, deliberately not fixed):** `process_window` aggregates real
  telemetry into `features` but feeds the risk engine **hardcoded** inputs `mp=0.1, an=0.1, ir=10.0, bd=5.0`,
  so every window refines to `11.5 LOW/ALLOW` regardless of events (verified live:
  `window_id=evidence_w1 → refined 11.5, LOW, ALLOW`). Connecting the aggregate features to the 41-feature
  ML models requires a monitoring-aggregate → model-feature mapping that **does not exist anywhere in the
  codebase**; inventing it would be a redesign/algorithm decision, which Phase 13 forbids.
- `LocalNetworkMonitoringSource` is a **STUB** (iterates nothing); the default `SyntheticMonitoringSource`
  yields 2 fixed metadata-only events. This is also the safety-preserving default (no live capture).

---

## 14. End-to-End Scenario Traces

**Trace A — known attack, live HTTP chain:**
`DDoS-SYN_Flood` row → `POST /detection/analyze` → mp=1.0 MALICIOUS, an=0.1189, initial risk 84.47 HIGH
→ `POST /risk/evaluate` (bd=5) → adjusted +1.5 → **refined 85.97 HIGH → BLOCK**, reasons
`["high malicious probability"]`. With a behavioural signal (bd=45): adjusted +13.5 → **97.97 HIGH → BLOCK**.

**Trace B — benign, live HTTP chain:**
`BenignTraffic` row → detection → mp=0.00062 BENIGN, an=0.00127, initial risk 15.53 LOW
→ risk → +1.5 → **refined 17.03 LOW → ALLOW**, reasons `["low combined evidence"]`.

**Trace C — behaviour-driven escalation (module-level, Phase 7→8):**
zero baseline deviation (0.0, LOW) vs multi-factor scenario (16.67) — the adjustment channel works
end to end; the ceiling of that channel under deterministic fixtures is documented in §11.

**Trace D — monitoring window (partial):** telemetry → validated events → aggregated features → risk
**with placeholder inputs** → 11.5 LOW ALLOW (see §13 — the honest gap).

---

## 15. ML Artifact & Data Integrity

- Model files loadable and self-describing: RF metadata (41 feature names, threshold, mappings) verified;
  AE threshold 0.09075428098440172 from saved training statistics. `random_state=42`, split parquets present.
- Predictions reproduce exactly across runs (deterministic inputs → identical outputs; Phase 3/4/5/7/8
  suites re-verified green).
- `IoT_Intrusion.csv` untracked and untouched (`test_original_csv_unchanged` green).
- No model is retrained, replaced or auto-deployed anywhere in the system (Phase 10 registry states only).

---

## 16. Sandbox & Safety Audit

- Path containment: all fixture writes go through `SandboxSafety.ensure_inside`; executables rejected
  (`reject_executable`); no arbitrary command/file execution anywhere; API accepts only numeric JSON features.
- Monitoring: metadata-only events, payload fields rejected, no capture/injection/MITM; network source stubs
  to nothing by default.
- No malware handling, no privilege escalation, no firewall/Defender changes, no outbound network calls in
  tests or runtime paths. CORS restricted to the Vite dev origin, GET/POST only.
- Phase 13 added **no** new capability that could be misused — only wiring of existing safe modules.

---

## 17. Frontend Integration Audit (Phase 12)

- 6 pages consume only `/api/v1/*`; empty/error/loading states are honest ("No threat candidates", "No
  monitoring events") — no fabricated data anywhere.
- Fixed: ThreatDetection example used **invented feature names** (`packet_count`, `duration`,
  `bytes_transferred`, `connection_count`) that the model cannot consume → replaced with real 41-feature
  names, plus explicit copy about 0.0-defaulting and a `Features defaulted to 0.0` row in results.
- Added: RESUME control mirroring the new endpoint; API layer exposes `monitoring.resume`.
- Frontend never claims live capture, auto-retraining, or automatic verification (checked page copy).

---

## 18. Reproducibility & Configuration

- `requirements.txt` now lists every import the code actually uses (§3). `frontend/.env.example` documents
  `VITE_API_BASE_URL` (default `http://127.0.0.1:8001`, matching README run instructions for both 8000/8001).
- Untracked data/model artifacts are regenerable by the documented Phase 2–4 pipelines; tests that need them
  **skip with an explicit reason** if absent rather than failing or fabricating results.
- No secrets in the repo; `.env` untracked.

---

## 19. Test Inventory & What the Audit Runs Cover

- Backend 236 = pre-existing 227 (anomaly 55, api 2, behaviour 19, classification 36, monitoring 24,
  preprocessing 8, risk 17, risk8 17, sandbox 19, tkb 8, tkb_clean 22) **+ 9 Phase 13 integration tests**
  covering: real-model detection (attack vs benign), partial-vector defaulting + reporting, scenario-sensitive
  behaviour scoring, custom-vector scoring, 422 on invalid features, risk explainability fields, shared TKB
  reads, invalid-transition → 400 (not 500), full monitoring lifecycle incl. resume.
- Frontend 44 = 43 + resume-control test. Build gate green.
- Nothing was skipped to obtain a green run; the only conditional skips are artifact-absent guards with
  explicit reasons.

---

## 20. Known Limitations (documented, deliberately NOT fixed)

1. **Monitoring windows use placeholder ML inputs** (`mp/an/ir/bd` hardcoded) → every window refines to
   11.5 LOW/ALLOW. No monitoring-aggregate → 41-feature mapping exists; creating one is a redesign/algorithm
   decision forbidden in Phase 13. *(Highest-impact remaining gap.)*
2. **`LocalNetworkMonitoringSource` is a stub**; default telemetry is the fixed synthetic source
   (also the safety-preserving choice).
3. **Behaviour categories capped at LOW under deterministic fixtures** (zero-variance baseline ⇒ score ≤ 25);
   MEDIUM/HIGH require a baseline built from diverse normal traces.
4. **TKB is read-only over HTTP** (no candidate/verify endpoints) and `_load` does not restore candidates
   across restarts — the lifecycle exists in modules/tests only.
5. **Risk `reasons`/`decision_trace` are API-available but not visualised** by the dashboard.
6. **Partial detection vectors** are scored with 0.0-filled features (reported via `missing_feature_count`);
   only a full 41-feature vector is a faithful model input.
7. **First detection request pays one-time model load** (~seconds, then cached per process).
8. **No auth/rate limiting** — intentional non-goal for a localhost research dashboard.
9. **No live capture, no active response** — intentional safety non-goals.

---

## 21. Constraint Compliance

- Git: **no commits, no pushes**; working tree only. No `git reset/clean/checkout/stage`.
- ML algorithms, thresholds, formulas, models, training code: **unchanged** (verified by test parity).
- No redesign; no Phase 14 deliverables; no new services/infra; no dangerous functionality added.
- Only new files: `tests/test_phase13_integration.py`, this report (plus gitignored runtime baseline JSON).

---

## 22. Final Architecture (as audited)

```
┌────────────────────────────────────────────────────────────────────────────────┐
│ React dashboard (Phase 12)                        IMPLEMENTED                 │
│  Dashboard · ThreatDetection · Behaviour · Monitoring · ThreatKB · Sandbox     │
│  honest empty states; real 41-feature example; RESUME control                  │
└───────────────┬────────────────────────────────────────────────────────────────┘
                │ HTTP, CORS = Vite dev origin only (GET/POST)        IMPLEMENTED
┌───────────────▼────────────────────────────────────────────────────────────────┐
│ FastAPI (Phase 11) — 13 endpoints, all 200; 400/422/503 error mapping  IMPLEMENTED │
│  detection/analyze  risk/evaluate  behaviour/analyze|sandbox  threats  monitoring│
├────────────────────────────────────────────────────────────────────────────────┤
│ detection_service → RF + GCAE + fuzzy (cached, aligned, counted defaults)      │
│                                              IMPLEMENTED (was STUB → fixed)    │
│ behaviour_service → BehaviourScorer + persisted normal baseline                │
│                                              IMPLEMENTED (was STUB → fixed)    │
│ threat_service → shared ThreatKnowledgeBase @ DEFAULT_TKB_PATH                 │
│                                              IMPLEMENTED (was STUB → fixed)    │
│ risk_service → AdaptiveRiskDecision + reasons/decision_trace exposed  IMPLEMENTED│
│ monitoring_service → start/pause/resume/stop (400 on invalid)       IMPLEMENTED  │
├────────────────────────────────────────────────────────────────────────────────┤
│ Phase 3 RF (41 feats, thr 0.05)              IMPLEMENTED (real predict_proba)  │
│ Phase 4 GCAE (thr 0.09075428)                IMPLEMENTED (real forward pass)   │
│ Phase 5 fuzzy risk engine                    IMPLEMENTED (centroid defuzz)     │
│ Phase 6 sandbox fixtures/collector           IMPLEMENTED (safety-bounded)      │
│ Phase 7 baseline + deviation + scorer        IMPLEMENTED (zero-var ceiling §20)│
│ Phase 8 refinement + override + explain      IMPLEMENTED (formula verified)    │
│ Phase 9 orchestrator state machine           PARTIAL (window ML inputs =       │
│     hardcoded placeholders §20); LocalNetworkMonitoringSource = STUB;          │
│     synthetic source = SIMULATED (safe-by-design fixed events)                 │
│ Phase 10 TKB lifecycle                       PARTIAL (modules/tests only,      │
│     API read-only; candidates not reloaded on restart)                         │
│ Phase 2 preprocessing artifacts              IMPLEMENTED (untracked, regen)    │
└────────────────────────────────────────────────────────────────────────────────┘
  Labels: IMPLEMENTED = real code path exercised by tests/API
          PARTIAL = real module with a documented gap      STUB = placeholder
          SIMULATED = deterministic synthetic data by design
```

---

## 23. Evidence Index

- `phase13_audit_results.json` — pre-fix endpoint/lifecycle/stub evidence
- `phase13_ml_results.json` — direct RF/AE/fuzzy predictions (pre-fix)
- `phase13_final_evidence.py` output — post-fix endpoint sweep, chains, behaviour table, risk probes,
  monitoring lifecycle, window placeholder proof (all quoted in §5, §9–§14)
- `pytest`: 236 passed · `vitest`: 44 passed · `vite build`: OK — Section 4

---

## 24. Summary of Phase 13 Changes

Modified: 9 backend files (4 services, 3 routes, 2 schemas), 4 frontend files (`api.js`, `Monitoring.jsx`,
`Monitoring.test.jsx`, `ThreatDetection.jsx`), `requirements.txt`, `README.md`. New:
`tests/test_phase13_integration.py` (9 tests), this report. Nothing staged, nothing committed.

---

## 25. PHASE 13 AUDIT RESULT

```
VERDICT: PASS WITH LIMITATIONS

  ✔ Regressions green:  backend 236/236 (baseline 227 preserved), frontend 44/44 (baseline 43 preserved),
                         production build succeeds.
  ✔ All 13 endpoints verified HTTP 200; invalid monitoring transitions now 400 (was 500);
                         invalid behaviour input 422; missing model artifacts 503.
  ✔ Critical integration defects fixed: detection stub → real RF+GCAE+fuzzy; behaviour stub → Phase 7
                         scorer; threat temp-path → shared KB; risk explainability exposed; resume endpoint added.
  ✔ End-to-end chains proven with real models: attack row → mp 1.0 → risk 84.47 → 85.97 HIGH BLOCK;
                         benign row → mp 0.00062 → 17.03 LOW ALLOW. Anomaly ≠ malicious verified live.
  ✔ Safety boundaries intact: no capture, no execution, no payload handling, CORS restricted, original
                         dataset untouched, no dangerous functionality added.

  LIMITATIONS (documented, not fixed — §20):
  L1 monitoring windows feed placeholder ML inputs (no feature mapping exists; redesign forbidden)
  L2 LocalNetworkMonitoringSource is a stub; synthetic telemetry is the safe default
  L3 behaviour categories capped at LOW under deterministic zero-variance fixtures
  L4 TKB write/verify lifecycle not exposed over HTTP; candidates not reloaded on restart
  L5 risk reasons/trace not yet visualised in the dashboard
  L6 partial detection vectors are 0.0-defaulted (explicitly reported, not silent)

  The system is research-ready for demonstration and evaluation with honest scope statements;
  it is NOT claimed as a production IDS, and no gap above is presented as working functionality.
```
