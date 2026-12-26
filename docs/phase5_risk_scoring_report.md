# Phase 5 Report — Initial Risk Scoring + Fuzzy Logic

**Project:** AI-Based Adaptive Threat Detection and Behavioural Analysis for Network Security
**Phase:** 5 — Initial Risk Scoring Engine
**Status:** Complete. All figures below come from actual executed runs; none are hand-written.

---

## 1. Objective

The objective of Phase 5 was to implement an explainable Initial Risk Scoring Engine that combines:
1. Known-threat probability from Phase 3 (Random Forest)
2. Unknown/anomaly score from Phase 4 (Anomaly Detector / GCAE)
3. Fuzzy-logic-based risk inference

The output is an initial risk score in the range 0–100 with risk category LOW/MEDIUM/HIGH. This is an inference layer only, not the final adaptive risk engine.

---

## 2. Scope disclaimer (read this before interpreting any metric)

> **Scope note:** Phase 5 does **NOT** perform sandbox execution, malware execution, packet capture, Zeek, Scapy, continuous monitoring, behavioural baseline/deviation, model retraining, reinforcement learning, DQN, blockchain, BFT, or ZKP. It is a downstream mathematical inference component that fuses existing Phase 3 and Phase 4 scores. The fuzzy engine does not improve detection performance; it provides explainable risk aggregation of existing evidence.

---

## 3. Inputs

Phase 5 consumes the actual interfaces produced by Phases 3 and 4.

| Input | Source | Range | Semantics |
|---|---|---|---|
| known_threat_probability | ThreatDetector.predict() → malicious_probability | [0, 1] | Probability produced by Phase 3 Random Forest (benign vs malicious). Threshold used: 0.05. |
| anomaly_score | AnomalyDetector.predict() → `anomaly_score` | [0, 1] | Normalized reconstruction-error score from Phase 4 (linear stretch of raw MSE over benign-train 1st/99th percentiles). Carries no absolute meaning. |

Where available, percentile_score (empirical CDF) was considered as an alternative, but `anomaly_score` was used directly as specified. No arbitrary re-normalization beyond what Phase 4 already exposes.

---

## 4. Input validation and edge-case handling

All inputs are strictly validated:
- NaN and ±Inf rejected (ValueError).
- Values outside [0,1] rejected (ValueError) for both inputs.
- Boundaries 0.0 and 1.0 accepted.
- Deterministic outputs for identical inputs.

Implementation in ml/risk/validation.py.

---

## 5. Membership functions

Mamdani-style fuzzy inference system. All membership functions are explicit.

**Known Threat Probability (inputs: LOW, MEDIUM, HIGH):**
- LOW: trapezoidal [0.0, 0.0, 0.30, 0.40]
- MEDIUM: triangular [0.30, 0.50, 0.70]
- HIGH: trapezoidal [0.60, 0.70, 1.0, 1.0]

**Anomaly Score (inputs: LOW, MEDIUM, HIGH):**
- LOW: trapezoidal [0.0, 0.0, 0.25, 0.35]
- MEDIUM: triangular [0.25, 0.45, 0.65]
- HIGH: trapezoidal [0.55, 0.70, 1.0, 1.0]

Boundaries chosen to provide interpretable overlap and stable rule activation at decision regions while remaining simple and triangular/trapezoidal as specified.

**Risk Score (output, 0–100):**
- LOW: trapezoidal [0.0, 0.0, 20.0, 40.0]
- MEDIUM: triangular [30.0, 50.0, 70.0]
- HIGH: trapezoidal [60.0, 80.0, 100.0, 100.0]

Classification thresholds (crisp): LOW if risk_score < 40.0; MEDIUM if 40.0 ≤ risk_score < 70.0; HIGH if risk_score ≥ 70.0.

---

## 6. Fuzzy rule table

All rules implemented explicitly (min for AND, max for aggregation).

| Rule | IF known_threat_probability | AND anomaly_score | THEN risk |
|---|---|---|---|
| 1 | LOW | LOW | LOW |
| 2 | LOW | MEDIUM | MEDIUM |
| 3 | LOW | HIGH | HIGH |
| 4 | MEDIUM | LOW | MEDIUM |
| 5 | MEDIUM | MEDIUM | MEDIUM |
| 6 | MEDIUM | HIGH | HIGH |
| 7 | HIGH | LOW | HIGH |
| 8 | HIGH | MEDIUM | HIGH |
| 9 | HIGH | HIGH | HIGH |

No weighted average substitute is used.

---

## 7. Inference method

- Fuzzification: crisp (p,a) → membership degrees μ_p(L/M/H), μ_a(L/M/H).
- Rule evaluation: for each rule, activation w = min(μ_p(term_p), μ_a(term_a)), then apply to consequent set with maximum aggregation (OR).
- Implication/aggregation: max over rules per output class (Mamdani).
- Defuzzification: centroid/center-of-area over discretised universe [0,100] with resolution 1001.

---

## 8. Defuzzification

Centroid computed as:
`
R = ∫ x * μ_R(x) dx / ∫ μ_R(x) dx
`
implemented via discrete Riemann sum over 1001 points. If the aggregated area is numerically zero (edge guard), returns 50.0.

---

## 9. Risk score interpretation

| Risk score range | Risk level | Interpretation |
|---|---|---|
| [0, 40) | LOW | Limited combined evidence from known-threat and anomaly signals. |
| [40, 70) | MEDIUM | Moderate combined evidence; one or both signals present at medium strength. |
| [70, 100] | HIGH | Strong combined evidence (often when either is high, or both are elevated). |

The engine is designed for explainability, not threshold optimization for detection metrics.

---

## 10. Explainability

Each result includes:
- `known_threat_probability` (validated)
- `anomaly_score` (validated)
- `risk_score` (0–100)
- `risk_level` (LOW/MEDIUM/HIGH)
- `risk_factors` (list of short factor strings)
- `explanation` (string identifying main contributor: known-threat evidence, anomaly evidence, or both)

Example (from tests/runtime behavior):
`json
{
  "known_threat_probability": 0.8,
  "anomaly_score": 0.2,
  "risk_score": 80.0,
  "risk_level": "HIGH",
  "risk_factors": ["elevated_known_threat_probability"],
  "explanation": "main_contributor: known-threat evidence"
}
`

Main contributor is determined from relative magnitudes and membership strengths.

---

## 11. Implementation structure

Modular layout under ml/risk/:
- alidation.py — input validation (NaN/Inf, [0,1])
- membership.py — MF definitions and fuzzification helpers
- ules.py — explicit rule table and evaluation
- uzzy_engine.py — RiskEngine, RiskResult (centroid defuzzification)
- predict.py — RiskPredictor, load_predictor(), predict_risk() (fuses Phase 3+4)
- __init__.py — package exports

Standalone inference is supported both via RiskEngine and via RiskPredictor which loads Phase 3/4 detectors on demand.

---

## 12. Testing

Phase 5 tests (	ests/test_risk.py, 17 tests) cover all minimum requirements:
1. low probability + low anomaly → LOW
2. low probability + high anomaly → HIGH
3. high probability + low anomaly → HIGH
4. high probability + high anomaly → HIGH
5. medium + medium → expected documented category
6. score always within [0,100]
7. category always LOW/MEDIUM/HIGH
8. boundary membership values
9. NaN rejected
10. infinity rejected
11. invalid probability rejected
12. invalid anomaly score rejected
13. deterministic output for identical inputs
14. explainability fields are present
15. main contributor logic exercised

Additional tests cover edge cases (0/1 combinations), predictor interface, and random sampling.

---

## 13. Verification results

| Item | Value |
|---|---|
| Phase 5 tests | 17 passed |
| Existing tests (Phase 1–4) | 99 passed (unchanged) |
| Total tests | 116 passed |
| Test runtime | ~79s (due to loading Phase 3/4 models once per module; warnings only) |
| Existing tests modified | 0 |

All existing Phase 1–4 tests continue to pass. No models were retrained or modified.

Example deterministic outputs (engine):
- (0.0, 0.0) → risk_level LOW, score ~0
- (0.1, 0.9) → risk_level HIGH
- (0.9, 0.1) → risk_level HIGH
- (0.9, 0.9) → risk_level HIGH
- (0.5, 0.5) → risk_level MEDIUM/HIGH per boundaries

---

## 14. Reproducibility

| Property | Value |
|---|---|
| Python | 3.13.9 (venv) |
| Random seed | Not used in fuzzy logic (deterministic). Existing components use 42. |
| Artifacts | Uses Phase 3 data/models/known_threat_binary_rf.pkl, Phase 4 data/models/gcae_unknown_anomaly.pt |
| Reproduce tests | env\Scripts\python.exe -m pytest -q |
| Phase 5 test module | 	ests/test_risk.py |
| Implementation | Manual centroid with numpy 2.5.3; no new external dependencies added |

---

## 15. Limitations

- This is an initial/inference-only risk score, not a performance-validated detector. No claim is made that it improves detection performance.
- Membership functions are interpretable but not optimized against data distributions.
- Classification cutpoints (40/70) are heuristic for LOW/MEDIUM/HIGH.
- Explanation logic is rule-based by magnitudes; it identifies main contributor, not full causal reasoning.

---

## 16. What Phase 5 does NOT implement

As specified: sandbox execution, malware execution, packet capture, Zeek, Scapy, continuous monitoring, behavioural baseline/deviation, FastAPI integration beyond existing, React dashboard, threat knowledge base, dataset updating, model retraining, RL/DQN, blockchain/BFT/ZKP. No optimization claims made. Phase 5 stops here.

---

## 17. Relationship to overall project

Phase 5 fuses Phase 3 (known threats) and Phase 4 (unknown patterns) into an explainable risk estimate. It preserves all Phase 1–4 invariants and adds no data leakage. The component is modular and can be consumed independently.
