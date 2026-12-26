# Final Project Report

**Title:** AI-Based Adaptive Threat Detection and Behavioural Analysis for Network Security  
**Report Date:** 2026-12-26  
**Repository:** `AI-Adaptive-Threat-Detection`

---

## 1. Abstract & Project Scope

This project implements an end-to-end, research-oriented prototype for adaptive network threat detection and behavioural analysis. It integrates supervised known-threat classification, graph-based anomaly detection, fuzzy initial risk inference, synthetic behavioural baseline deviation scoring, adaptive risk refinement with explainability, controlled continuous monitoring with allowlisted local metadata replay, post-ALLOW behavioural-drift alerting, human-reviewed Threat Knowledge Base (TKB) management, atomic local JSON snapshot recovery, a FastAPI REST API, and a React 18 / Vite 5 SOC dashboard.

All operational components are **local, controlled, and metadata-only**. The system does not perform live packet capture, packet injection, malware execution, OS firewall modifications, or automatic model retraining.

---

## 2. System Architecture

```text
IoT_Intrusion.csv (offline dataset, unmodified)
  └─► Phase 2 Preprocessing (46 -> 41 features, dedup, train-only scaler)
        ├─► Phase 3 Binary Random Forest (known-threat probability)
        └─► Phase 4 GCAE Anomaly Detector (kNN k=5, benign-only training)
              └─► Phase 5 Mamdani Fuzzy Risk Engine (initial risk 0–100)

Controlled Telemetry Source / Allowlisted Local Replay (≤5 events/window)
  └─► MonitoringOrchestrator -> monitoring/feature_adapter.py (41-feature contract)
        └─► window_analysis_service.analyze_window()
              ├─► detection_service (RF + GCAE + Fuzzy Risk)
              ├─► behaviour_service (Phase 7 synthetic baseline deviation)
              ├─► AdaptiveRiskDecision (Phase 8 refined risk + overrides + trace)
              └─► derive_detection_status() (NORMAL / SUSPICIOUS / KNOWN ATTACK / ANOMALOUS)
                    ├─► threat_service -> ThreatKnowledgeBase (atomic JSON + review_audit)
                    ├─► activity_tracking_service -> post-ALLOW behaviour-change alerts
                    └─► runtime_state_store -> runtime_state.json (atomic snapshot, rollback)

FastAPI REST API (32 unique routes, CORS restricted to local Vite dev origins)
  └─► React 18 / Vite 5 Dashboard (7 routed pages via src/services/api.js)
```

### Persistence Layers (Local JSON/JSONL — No PostgreSQL Connection)
- **Threat Knowledge Base:** `data/processed/threat_knowledge_base.json` (candidates, `verified`, `review_audit`; atomic temp-file + `fsync` + `os.replace` writes).
- **Runtime Monitoring Snapshot:** `data/processed/runtime_state.json` (windows, sanitized scalar payloads, tracked activities, alerts, active source selection; raw `MON.events` queues remain intentionally **non-persistent** and restore always forces `STOPPED`).
- **User Decision Journal:** `data/processed/user_decisions.jsonl` (append-only best-effort audit trail for `ALLOW` / `VERIFY` / `BLOCK`).
- **Behaviour Baseline:** `data/models/behaviour_baseline.json` (`diverse_normal_v1`, 48 synthetic normal samples, seed `20260101`).

---

## 3. Methodology

### 3.1 Dataset & Preprocessing (`docs/dataset_analysis.md`, `docs/phase2_summary.md`)
- Source dataset: `IoT_Intrusion.csv` (1,048,575 rows × 47 columns, preserved read-only, 197,510,167 bytes).
- Deduplication: 65,556 exact duplicate rows removed → **983,019 rows** (34 original classes collapsed for binary stage into `BenignTraffic`: 24,476 / `2.49%` vs `MALICIOUS`: 958,543 / `97.51%`).
- Feature selection: 5 zero-variance columns dropped (`ece_flag_number`, `cwr_flag_number`, `Telnet`, `SMTP`, `IRC`) → **41 numeric features** (no categorical input features, 0 missing cells, 0 infinite values).
- Stratified 70/15/15 split (`random_seed=42`): Train **688,113**, Validation **147,453**, Test **147,453**.
- Leakage prevention: median imputer and `StandardScaler` fitted on training split only.

### 3.2 Detection, Anomaly & Risk Pipeline
- **Phase 3 — Known-Threat Classifier:** `RandomForestClassifier` (`n_estimators=120`, `max_depth=20`, `min_samples_leaf=5`, `min_samples_split=10`, `max_features="sqrt"`, `class_weight="balanced"`, `random_state=42`). Validation-selected decision threshold: **`0.05`** (maximising malicious recall subject to recall ≥ 0.99 and benign precision ≥ 0.90).
- **Phase 4 — Anomaly Detection:** Graph Convolutional Autoencoder (`19,017` trainable parameters, kNN graph `k=5`, trained only on `17,133` benign training rows) with validation p90 threshold **`0.09075428098440172`**. A standard autoencoder baseline (`0.02080733980983496`) is retained for comparison.
- **Phase 5 — Initial Risk Engine:** Mamdani fuzzy inference over `[0, 1]` known-threat probability and normalized anomaly score, centroid defuzzification into `[0, 100]` (`LOW < 40`, `MEDIUM 40–<70`, `HIGH ≥ 70`).
- **Phases 6–7 — Sandbox & Behavioural Baseline:** Deterministic synthetic scenarios in `sandbox/fixtures.py` and z-like per-feature normalized deviation scoring against `diverse_normal_v1` (48 synthetic samples, seed `20260101`).
- **Phase 8 — Adaptive Risk Refinement & Decision:**
  - `behaviour_factor = behaviour_deviation_score / 100`
  - `behavioural_adjustment = behaviour_factor * 30.0`
  - `refined_risk = clamp(initial_risk_score + behavioural_adjustment, 0, 100)`
  - Thresholds: `LOW < 30` (`ALLOW`), `MEDIUM 30–<70` (`ALERT/VERIFY/RESTRICT`), `HIGH ≥ 70` (`BLOCK`), with safety override when `malicious_probability > 0.9` or `anomaly_score > 0.9`.

### 3.3 Detection Status vs Risk Level vs Verification
- Automatic window `detection_status` (`NORMAL`, `SUSPICIOUS`, `KNOWN ATTACK`, `ANOMALOUS`) is distinct from `risk_category` (`LOW` / `MEDIUM` / `HIGH`) and from human TKB verification (`ANOMALY` ≠ `VERIFIED_THREAT`).
- `MEDIUM` behaviour alone does **not** mark a `BENIGN` + `LOW` risk + `ALLOW` window as `SUSPICIOUS` or eligible as a TKB candidate.
- Human review gates are required both for TKB status promotion (`UNDER_REVIEW`, `VERIFIED_THREAT`, `REJECTED`, `BENIGN`) and for **record-only** controlled-learning approval (`POST /api/v1/threats/{candidate_id}/approve-for-learning`), which records approval and provenance only and performs **no** automatic or live model retraining.

### 3.4 Operational Hardening & Recent Corrections
1. **Detection-status rule correction** (`window_analysis_service.py`): prevents benign/low-risk/allowed windows with `MEDIUM` behaviour alone from escalating to `SUSPICIOUS`.
2. **Replay source persistence** (`monitoring_service.py`, `runtime_state_store.py`): persists active `controlled`/`replay` selection (including immediately inside `set_source()`) and safely falls back to `controlled` when a persisted replay file is invalid or unavailable.
3. **TKB review audit persistence** (`ml/threat_intelligence/audit.py`, `knowledge_base.py`, `threat_service.py`): persists `review_audit` inside the TKB JSON, reloads it into `AuditLog` on startup/reset, and rolls back both memory and audit state on failed saves.
4. **Atomic TKB saves** (`knowledge_base.py`): writes via same-directory temp file + `flush` + `os.fsync` + `os.replace`, cleaning up temp files on error.
5. **Runtime snapshot restore hardening** (`runtime_state_store.py`, `monitoring_service.py`, `activity_tracking_service.py`): two-phase prepare → capture restore points → apply → rollback on failure; forces `STOPPED` state; rejects boolean `schema_version` (`True == 1`); validates required keys/types on restored activity and alert records; appends fallback reason to `detail` when `source_fallback=True`.
6. **System / API Status accuracy** (`frontend/src/pages/SystemStatus.jsx`, `frontend/src/services/api.js`): added `api.root()` (`GET /`); probes 5 safe GET endpoints individually (`/health`, `/`, `/monitoring/status`, `/monitoring/events`, `/threats`), validates `health.status === 'ok'` and `root.status === 'running'`, removes false `Available` defaults, surfaces TKB summary and runtime recovery status, and lists all 32 unique routes with unprobed GET/POST routes marked `Not checked`. Not every endpoint was individually integration-tested.
7. **Continuous Monitoring chart readability** (`frontend/src/pages/Monitoring.jsx`, `frontend/src/styles/global.css`):
   - **Risk Trend:** when more than `140` points are present (e.g., 1,000 records), groups data for rendering only into `120` chronological bins displaying a thin mean risk line, a subtle bottom area fill, and a min–max envelope band while preserving `LOW (0–29)`, `MEDIUM (30–69)`, and `HIGH (70–100)` zones, existing time-range filters, and exact latest-window highlighting at the final unmodified record.
   - **Activity Monitoring:** when more than `60` points are present (e.g., 1,000 records), groups data for rendering only into `48` chronological stacked category-count bins (`Normal`, `Suspicious / Anomalous`, `Known Attack`) on a `Windows per bin` integer axis so detection categories remain distinct from risk levels. Fixed the render guard so a single filtered record still displays.
   - **Data preservation & inspection note:** all original records remain unmodified in application state and tables. Bin-level chart tooltips and summary notes summarize each visual bin (including its latest real window) and do **not** replace individual record inspection in the Active monitoring table.
   - **Responsive layout & themes:** fluid SVG scaling without horizontal overflow, collision-free axis ticks, clamped floating tooltip (hidden on narrow mobile screens in favor of tap-to-update details below the chart), and existing dark/light CSS variables preserved.
8. **Documentation cleanup:** repaired corrupted escape sequences in `README.md`, `docs/phase5_risk_scoring_report.md`, `docs/phase6_sandbox_behavioural_report.md`, `docs/phase8_adaptive_risk_decision_report.md`, and `docs/phase11_fastapi_integration_report.md`, and aligned route docstrings in `backend/app/api/routes/monitoring.py`.

---

## 4. Verified Experimental Results

### 4.1 Model Performance on Test Split (`data/processed/phase3_results.json`, `phase4_results.json`)
Evaluated on **147,453** held-out test rows (`3,671` `BENIGN` / `143,782` `MALICIOUS`).

| Model | Threshold | Accuracy | Malicious Precision | Malicious Recall | Malicious F1 | Macro F1 | Benign Recall | FPR (Benign) | AUC | Confusion Matrix `[TN, FP; FN, TP]` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| Binary Random Forest (Phase 3) | `0.05` | 99.60% | 99.77% | 99.82% | 99.79% | 95.84% | 90.87% | 9.13% | — | `[3,336, 335; 255, 143,527]` |
| GCAE Anomaly Detector (Phase 4) | `0.090754` | 91.43% | 99.74% | 91.45% | 95.42% | 64.95% | 90.57% | 9.43% | 0.9520 | `[3,325, 346; 12,291, 131,491]` |
| Autoencoder Baseline (Phase 4) | `0.020807` | 99.00% | 99.73% | 99.24% | 99.49% | 90.58% | 89.49% | 10.51% | 0.9909 | `[3,285, 386; 1,089, 142,693]` |

**Validation-split reference:**
- Random Forest (`0.05`): Accuracy 99.63%, Malicious Recall 99.83%, Benign Recall 91.69%, Macro F1 96.12%. (At threshold `0.50`: Accuracy 99.47%, Malicious Recall 99.46%, Benign Recall 99.89%.)
- GCAE (`0.090754`): Accuracy 91.37%, Malicious Recall 91.40%, Benign Recall 89.98%, AUC 0.9491.
- Autoencoder baseline (`0.020807`): Accuracy 98.99%, Malicious Recall 99.22%, Benign Recall 89.98%, AUC 0.9913.

**GCAE per-attack notes (test split):** Strong anomaly rates on volumetric flood classes (`DDoS-PSHACK_Flood` 99.98%, `DDoS-RSTFINFlood` 99.97%, `DDoS-ICMP_Flood` 99.95%, `Mirai-greeth_flood` 99.66%), but weak anomaly rates on stealthy/non-volumetric classes (`XSS` 9.09%, `BrowserHijacking` 9.52%, `Recon-PingSweep` 16.67%, `SqlInjection` 31.58%).

**Interpretation disclaimer:** Anomaly metrics collapse the 34 known attack labels into benign vs malicious. High true-positive rates therefore reflect deviation of *known* attacks from benign behaviour, **not** proven zero-day or novel-attack detection.

### 4.2 Focused Verification Test Results (Executed 2026-12-26)
Command executed (with `tests/conftest.py` redirecting all writable production paths to `tmp_path`):
```powershell
venv\Scripts\python.exe -m pytest -q tests/test_threat_service.py tests/test_monitoring_tkb_integration.py tests/test_runtime_persistence.py
```
- **Result:** **`50 passed, 3 warnings in 32.02s`** (exit code `0`)
  - `tests/test_threat_service.py`: 27 tests (includes tuple-unpack fix + malformed `review_audit` timestamp regression test)
  - `tests/test_monitoring_tkb_integration.py`: 9 tests (includes `MEDIUM` behaviour + `BENIGN`/`LOW`/`ALLOW` rule tests)
  - `tests/test_runtime_persistence.py`: 14 tests (includes immediate `set_source()` persistence, boolean `schema_version` rejection, activity/alert required-key validation, and fallback `detail` message regression tests)
- **Warnings observed (pre-existing dependencies/config, non-failing):** Pydantic v2 class `Config` deprecation (`backend/app/core/config.py:19`), PyTorch `torch.jit.script` deprecation, Starlette `TestClient`/`httpx` deprecation.
- **Production integrity verified pre- and post-run (all SHA-256 hashes unchanged):**
  - `data/processed/threat_knowledge_base.json`: `E53A3DBF8F4A599832735BBC366DA4CD82D34FE82580807C4617EB9D1AD72816`
  - `data/processed/runtime_state.json`: `ED49CDA656BC6BF8B270EE65F6401FD23F97D944B77AB22B5820D45BDDAB8F96`
  - `data/processed/user_decisions.jsonl`: `52DC7197F760279673FC1508CA2BBC12F0A5F55EF069B6400201D6913052725C`
  - `data/models/behaviour_baseline.json`: `4C71CFC7D5EB93CF6A3A527896F86E29FEDD263A5DFCB255F5DC4C377EA92E10`
  - `data/models/behaviour_baseline.zero_variance.bak.json`: `3B2ADFF6BB8682A8D79E3333894EC5D5DF86DB639D70327FB9CC37D78B4A9829`
  - `backups/pre_fix_20261225_205839/threat_knowledge_base.json`: `D8FE49F266D5110AAEF1D6F903EB3069B29721D31313BA6E2F33C921A12E0F70`
  - `backups/pre_fix_20261225_205839/runtime_state.json`: `7C1073C8745BD8933C1CB6D213544BF6F2D18A200DCEA4B4B89544B91ABC171A`

### 4.3 Frontend Automated Verification & Production Build (Executed 2026-12-26)
- **Vitest suite (`npm --prefix frontend test -- --run`):**
  - **Test files:** **`13 passed (13)`**
  - **Tests:** **`128 passed (128)`**, **`0` failed**, **`0` skipped** (`23.93s`)
  - **Exit-code disclosure (not a clean exit-code-0 run):** Vitest returned **exit code `1`** due to a sandboxed upward dependency lookup (`Error: EPERM: operation not permitted, open 'C:\Users\vishnu\package.json'` followed by `MISSING DEPENDENCY Cannot find dependency 'jsdom'`). All 128 tests still executed and passed using the frontend-local `jsdom` installation in `frontend/node_modules`.
  - **Observed stderr warning (pre-existing):** React Router v7 future-flag notices in `src/App.test.jsx` (`v7_startTransition`, `v7_relativeSplatPath`).
- **Production build (`npm --prefix frontend run build`):**
  - **Result:** **PASSED** (`exit code 0`, **0 warnings**, **0 errors**), `vite v5.4.21`, **`61 modules transformed`**, built in **`15.20s`**.
  - **Generated bundles:**
    - `dist/index.html` — `1.38 kB` (`gzip: 0.66 kB`)
    - `dist/assets/index-BYzONScr.css` — `26.16 kB` (`gzip: 5.63 kB`)
    - `dist/assets/index-CqT63V6M.js` — `322.26 kB` (`gzip: 90.40 kB`)
- **System resources & backend state:** Port `8001` remained closed before and after verification. Available RAM: `4,564 MB` free (before) / `4,437 MB` free (after) of `16,027 MB` total.
- **Data integrity verified pre- and post-frontend verification (all SHA-256 hashes unchanged during this run):**
  - `data/processed/threat_knowledge_base.json`: `4927BC0BC0C9494786CAD372C3084F53FF2E205FB78BE573FF16F31335BAF2F7`
  - `data/processed/runtime_state.json`: `FDAF1176E89F70823DE51698098ABA1C26469CC957A836C8C90E05B0C93565E9`
  - `data/processed/user_decisions.jsonl`: `52DC7197F760279673FC1508CA2BBC12F0A5F55EF069B6400201D6913052725C`
  - `data/models/behaviour_baseline.json`: `4C71CFC7D5EB93CF6A3A527896F86E29FEDD263A5DFCB255F5DC4C377EA92E10`
  - `backups/pre_fix_20261225_205839/threat_knowledge_base.json`: `D8FE49F266D5110AAEF1D6F903EB3069B29721D31313BA6E2F33C921A12E0F70`
  - `backups/pre_fix_20261225_205839/runtime_state.json`: `7C1073C8745BD8933C1CB6D213544BF6F2D18A200DCEA4B4B89544B91ABC171A`
  - *Note:* Between the earlier `09:12` backend pytest run (§4.2) and the `09:25` frontend verification, `data/processed/threat_knowledge_base.json` (`7,600,842` bytes) and `data/processed/runtime_state.json` (`10,766,695` bytes) were updated externally at `2026-12-26 09:23:26` / `09:23:31`. Neither file was modified, restored, or replaced by automated verification.

### 4.4 Unexecuted / Pending Verification
- **Full backend pytest suite** (including real-ML inference/dataset-loading tests) — **not executed** in this session.
- **Dedicated `SystemStatus.jsx` unit tests** — none exist (`SystemStatus.test.jsx` absent).
- **Dedicated dense-bucketing regression tests** for the 1,000-record `RiskTrend` (`> 140` points) and `ActivityChart` (`> 60` points) paths — **not yet added/executed**.
- **Live backend Uvicorn & browser visual verification** (desktop/tablet/mobile layouts, dark/light themes, hover/touch interactions) — **not executed**.

---

## 5. Limitations

1. **No live packet capture or OS-level enforcement:** `LocalNetworkMonitoringSource` is a stub; monitoring uses deterministic controlled scenarios or allowlisted local metadata replay files (max 5 events/window). `BLOCK` records an application-level decision only.
2. **Controlled feature adaptation & synthetic baseline:** Telemetry does not observe all 41 dataset features; unobservable features use controlled benign defaults. The Phase 7 baseline (`diverse_normal_v1`) is synthetically generated rather than learned from enterprise traffic.
3. **Record-only learning approval:** Controlled-learning approval (`approve-for-learning`) records human approval metadata/versioning only; it does not trigger automatic or live model retraining.
4. **Local JSON/JSONL persistence:** No PostgreSQL database connection is established. `review_audit` inside the TKB JSON has no cap/rotation policy, and `ThreatKnowledgeBase.save()` currently uses Python's default `allow_nan=True`.
5. **Severe class imbalance & stealthy-attack sensitivity:** Only `2.49%` of deduplicated rows are benign; several minority classes are tiny (smallest = 3 rows). GCAE reconstruction error detects volumetric floods well but under-flags low-rate web/recon attacks (`XSS`, `BrowserHijacking`, `Recon-PingSweep`).
6. **Production snapshot timeline note:** Backups in `backups/pre_fix_20261225_205839/` remain untouched. Production `threat_knowledge_base.json` and `runtime_state.json` reflect subsequent runs on `2026-12-25 21:43` (checked in §4.2) and `2026-12-26 09:23` (checked in §4.3); neither verification run modified those files.
7. **Non-persistent raw event queue:** `MON.events` is intentionally cleared on snapshot restore; historical inspection relies on stored window summaries, sanitized payloads, and tracked activity observations.
8. **Frontend & chart verification gaps:** While all 13 existing Vitest files (128 tests) and the Vite production build passed, there is no dedicated `SystemStatus.jsx` unit test, no dedicated regression test exercising the 1,000-record dense-bucketing paths in `RiskTrend` / `ActivityChart`, and no live browser verification across desktop/tablet/mobile viewports, dark/light themes, or hover/touch interactions. In addition, not every backend endpoint has been individually integration-tested.
9. **Chart bin-level inspection vs table inspection:** When dense bucketing is active, hovering/tapping a chart bin summarizes that bin rather than every individual window inside it; individual record inspection remains in the Active monitoring table.

---

## 6. Conclusion

The project achieves a cohesive, safety-bounded, explainable prototype spanning dataset preprocessing, supervised known-threat classification, graph-based anomaly detection, fuzzy and adaptive risk scoring, controlled continuous monitoring and metadata replay, post-ALLOW behavioural-drift alerting, human-governed Threat Knowledge Base curation, record-only controlled-learning approval, atomic snapshot recovery, a 32-endpoint FastAPI backend, and a React SOC dashboard. All approved hardening corrections, regression tests, System/API Status accuracy fixes, Continuous Monitoring chart improvements, README updates, and documentation repairs are complete. Automated verification passed for the 50 focused backend tests (`exit code 0`), the 13 frontend Vitest files / 128 tests (exit code `1` solely from the documented sandbox `EPERM` upward lookup), and the Vite 5.4.21 production build (`exit code 0`, 0 warnings, 0 errors), with all production JSON/JSONL, model baseline, and backup SHA-256 hashes unchanged during each verification run. Remaining unverified items are limited to dedicated `SystemStatus` and dense-bucketing unit tests, full backend suite execution, and live browser verification across viewports and themes.
