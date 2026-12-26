# Phase 8 Report — Adaptive Risk Refinement + Final Decision

**Project:** AI-Based Adaptive Threat Detection and Behavioural Analysis for Network Security
**Phase:** 8 — Adaptive Risk Refinement and Final Decision
**Status:** Complete. Transparent, bounded, deterministic. All tests pass.

---

## 1. Objective

Connect Phase 3 (malicious_probability), Phase 4 (anomaly_score), Phase 5 (initial_risk_score from fuzzy engine), Phase 6 (behaviour features), Phase 7 (behaviour_deviation_score) to produce a refined risk score and final decision with explainability. Phase 5 remains unchanged.

---

## 2. Inputs

- initial_risk_score (0–100)
- malicious_probability (0–1)
- anomaly_score (0–1)
- behaviour_deviation_score (0–100)
- deviation_category (optional)
- top_contributors (optional)
- behavioural_evidence (optional)

All validated; NaN/Inf and out-of-range values rejected.

---

## 3. Initial risk source

Phase 5 fuzzy engine (Mamdani) produces initial risk; Phase 8 consumes it, does not replace it.

---

## 4. Behaviour deviation source

Phase 7 produces behaviour_deviation_score (0–100) from baseline comparison.

---

## 5. Refinement formula

```text
behaviour_factor = behaviour_deviation_score / 100
behavioural_adjustment = behaviour_factor * MAX_BEHAVIOURAL_ADJUSTMENT
refined_risk = initial_risk_score + behavioural_adjustment
refined_risk = clamp(refined_risk, 0, 100)
```

---

## 6. Behavioural adjustment

Max behavioural adjustment = 30.0 (configurable). Bounded; deterministic.

---

## 7. Bounds

Initial risk 0–100, behaviour deviation 0–100, refined risk 0–100, probabilities 0–1.

---

## 8. Decision thresholds

Default heuristic thresholds (configurable): LOW < 30, MEDIUM 30–<70, HIGH >= 70.

---

## 9. Decision mapping

LOW → ALLOW, MEDIUM → ALERT/VERIFY/RESTRICT, HIGH → BLOCK.

---

## 10. Override rules

Safety override: if malicious_probability > 0.9 or anomaly_score > 0.9 or refined >= high threshold, outcome is HIGH/BLOCK to prevent high-confidence cases being allowed.

---

## 11. Explainability

Reasons generated from high-confidence signals and top contributors. Full trace includes all intermediate steps.

---

## 12. Decision trace

Includes initial_risk_score, behaviour_deviation_score, behavioural_adjustment, refined_risk_score, risk_category, decision, reasons.

---

## 13. Test results

Phase 8: 17 tests passed. Total 171 passed. All existing 154 passed.

---

## 14. Scenario results

Examples from implementation:
- low initial + low deviation → ALLOW
- low initial + high deviation → increased refined risk
- high initial + high deviation → BLOCK
- high malicious prob with low deviation → override to BLOCK/HIGH

---

## 15. Limitations

Heuristic thresholds/adjustment; require empirical tuning. Not a live system; no Phase 9 functionality.

---

## 16. Phase 9 consumption

Refined risk, decision, reasons, trace are suitable for future monitoring/UI integration.

## Verification

All 171 tests pass. No new dependencies. Phase 5 unchanged.
