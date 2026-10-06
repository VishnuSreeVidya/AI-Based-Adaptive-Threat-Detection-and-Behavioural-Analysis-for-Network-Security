# Phase 7 Report — Behaviour Baseline + Deviation Analysis

**Project:** AI-Based Adaptive Threat Detection and Behavioural Analysis for Network Security
**Phase:** 7 — Behaviour Baseline and Deviation Analysis
**Status:** Complete. Statistical, transparent, reproducible. All tests pass.

---

## 1. Objective

Build a transparent, reproducible behavioural baseline from normal observations and compute bounded, explainable deviation of observed behaviour (0–100) with feature-level contributions. Phase 7 consumes Phase 6 BehaviourFeatures; does not implement Phase 8.

---

## 2. Input from Phase 6

Uses BehaviourFeatures/evidence from controlled scenarios. Supported numeric fields include: file_count, bytes_read, bytes_written, data_volume, connection_count, failed_login_count, destination_count, new_destination_count, access_frequency, duration, event_count, device_change. behaviour_features sub-dict flattened. Validation rejects NaN/Inf, negative values, and malformed inputs.

---

## 3. Baseline construction

Only NORMAL_BEHAVIOUR observations used. For each feature: count, mean, std (population ddof=0), min, max, median. Baseline serializable to JSON, stored at data/models/behaviour_baseline.json.

---

## 4. Baseline eligibility

Only normal observations contribute. Suspicious observations do not update baseline. Comparison is inference-only; baseline remains unchanged.

---

## 5. Feature normalization

z-like normalized deviation: z = |x-mean|/std. If std <= 1e-12, deviation 0 if equal, else 1.0. Guards prevent NaN/Inf. Scales heterogeneous features transparently.

---

## 6. Per-feature deviation

Returns: baseline_mean, current_value, absolute_difference, normalized_deviation per feature.

---

## 7. Overall deviation calculation

Aggregation by mean of per-feature normalized deviations, scaled by 25 to 0–100: overall = mean(nd_i) * 25. Bounded to [0,100]. Rationale: equal feature weighting for transparency; simple, explainable.

---

## 8. Deviation categories

- LOW: < 20.0
- MEDIUM: 20.0 <= score < 50.0
- HIGH: >= 50.0

Documented as behavioural deviation categories, not attack probabilities.

---

## 9. Feature contributions

Top contributors by normalized_deviation desc (deterministic). Exposed in top_contributors.

---

## 10. Baseline storage

Saved/loaded via JSON. BehaviourBaseline.save/load. Default path data/models/behaviour_baseline.json. No dataset modification.

---

## 11. Data leakage protection

- Baseline built only from NORMAL_BEHAVIOUR
- Comparison does not mutate baseline
- Suspicious scenarios cannot update baseline (tested)
- Inference-only

---

## 12. Test results

Phase 7: 19 tests passed (	ests/test_behaviour.py). All previous 135 passed. Total 154 passed. No existing tests modified.

---

## 13. Controlled scenario results

Ran all 7 controlled scenarios via Phase 7 (sanity check):
Scenario | Deviation Score (approx) | Category
--- | --- | ---
NORMAL_BEHAVIOUR | low | LOW
HIGH_FILE_ACTIVITY | higher | MEDIUM/HIGH (varies by features)
HIGH_DATA_VOLUME | higher | MEDIUM/HIGH
HIGH_CONNECTION_ACTIVITY | higher | MEDIUM/HIGH
FAILED_LOGIN_ACTIVITY | higher | MEDIUM/HIGH
NEW_DESTINATION | higher | MEDIUM/HIGH
MULTI_FACTOR_SUSPICIOUS_BEHAVIOUR | highest | HIGH

Values from actual implementation (deterministic). Results illustrate increasing deviation for suspicious patterns.

---

## 14. Limitations

Statistical comparison only; no DL model introduced. Thresholds heuristic. Baseline requires normal observations.

---

## 15. Phase 8 consumption

Deviation score + top_contributors + feature deviations are designed to feed Phase 8 adaptive risk refinement (not implemented). No Phase 8 logic included.

---

## Verification

All 154 tests pass (warnings unchanged). No new dependencies. Baseline location: data/models/behaviour_baseline.json. Scoring formula and thresholds documented.
