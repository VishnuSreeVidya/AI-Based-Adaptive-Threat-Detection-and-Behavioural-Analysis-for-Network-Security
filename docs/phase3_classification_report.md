# Phase 3 Report — Known-Attack Classification (Benign vs Malicious)

**Project:** AI-Based Adaptive Threat Detection and Behavioural Analysis for Network Security
**Phase:** 3 — First AI threat-detection layer
**Status:** Complete. All figures below come from actual executed runs; none are hand-written.

---

## 1. Objective

Build the **first** AI threat-detection layer: a supervised classifier that decides whether a
network flow record belongs to

- `BENIGN` — the benign class, or
- `MALICIOUS` — any of the 33 attack classes present in the dataset.

This is the **known-threat** stage. It answers a binary question only. It does **not** identify
which attack type occurred, and it makes **no claim whatsoever** about detecting unknown or
zero-day attacks.

---

## 2. Scope disclaimer (read this before interpreting any metric)

> This classifier detects traffic that matches the **33 attack classes already present in the
> training data**. An attack type absent from this dataset is, by construction, outside what the
> model has learned. **Unknown-attack and anomaly detection are explicitly NOT implemented here
> and are deferred to Phase 4 (GCAE + unknown-attack anomaly detection).**

Any future unknown-attack claim must come from the Phase 4 anomaly detector, not from this model.

---

## 3. Dataset information

Loaded from Phase 2 artifacts — **not** re-preprocessed, **not** re-scaled.

| Property | Value |
|---|---|
| Source | `IoT_Intrusion.csv` (preserved unmodified) |
| Original shape | 1,048,575 × 47 |
| Exact duplicates removed (Phase 2) | 65,556 |
| Cleaned rows | 983,019 |
| Original target column | `label` |
| Original classes | 34 |
| Features after Phase 2 cleaning | **41** (read from metadata, not hardcoded) |
| Zero-variance features removed (Phase 2) | `ece_flag_number`, `cwr_flag_number`, `Telnet`, `SMTP`, `IRC` |
| Scaler | `StandardScaler`, fitted on **train only** |
| Imputation | median, fitted on **train only** |
| Split seed | 42, stratified |

| Split | Rows | Features |
|---|---|---|
| Train | 688,113 | 41 |
| Validation | 147,453 | 41 |
| Test | 147,453 | 41 |

Phase 2 outputs were re-verified on load: feature schema match, row/label alignment, zero NaN,
zero Inf/-Inf, feature count consistent with Phase 2 metadata, and no removed feature reappearing.

---

## 4. Binary label methodology

```
BenignTraffic          -> BENIGN
any of the other 33    -> MALICIOUS
```

The original `label` column is **never modified, merged, renamed or dropped**. All 34 classes
survive in `y_train/y_val/y_test.parquet`, so a `MALICIOUS` verdict can always be resolved back
to its original attack label (see §14).

The mapping is total, deterministic and recorded in
`data/models/known_threat_binary_rf_metadata.json` under `binary_mapping_table` (all 34 entries).

**No class was deleted, no family was merged, no sample was duplicated or synthesised.** The
34-class imbalance is carried forward untouched and is addressed downstream via
`class_weight="balanced"`, which reweights the loss without altering the data.

---

## 5. Class distribution

Binary distribution (all splits combined):

| Class | Count | Percent |
|---|---|---|
| BENIGN | 24,476 | 2.4904% |
| MALICIOUS | 958,543 | 97.5096% |
| **Total** | **983,019** | 100% |

Training split: BENIGN 17,204 (2.499%); MALICIOUS 670,909 (97.501%).

**Imbalance ratio ≈ 39:1 against the benign class.** Accuracy alone is therefore not a meaningful
metric here — a model that labelled everything `MALICIOUS` would score 97.51% accuracy. This
report leads with per-class precision/recall, macro-F1 and the confusion matrix instead.

The original 34-class distribution is preserved in
`data/processed/preprocessing_metadata.json` (`class_distribution`) and in the per-attack
breakdowns of §14. It remains severely imbalanced: `DDoS-ICMP_Flood` 137,288 samples down to
`Uploading_Attack` 23 samples.

---

## 6. Model architecture

`sklearn.ensemble.RandomForestClassifier` — an ensemble of decision trees, each trained on a
bootstrap sample, with randomised feature subsets at each split. Predictions are the mean of
per-tree probability votes. Chosen because it handles mixed-scale numeric features without
requiring distributional assumptions and because impurity-based feature importance is available
at no extra cost.

**Class imbalance handling:** `class_weight="balanced"`. This computes class weights inversely
proportional to class frequency from the **training split only** and applies them to the split
criterion. It duplicates no samples and creates no synthetic data.

## 7. Hyperparameters (exact configuration)

| Parameter | Value |
|---|---|
| `n_estimators` | 120 |
| `max_depth` | 20 |
| `min_samples_leaf` | 5 |
| `min_samples_split` | 10 |
| `max_features` | `"sqrt"` |
| `class_weight` | `"balanced"` |
| `random_state` | 42 |
| `n_jobs` | -1 (all logical cores) |
| Input dtype | `float32` |

`max_features="sqrt"` and bounded depth were chosen to keep training tractable on ~688k rows
with 4 physical cores. These are documented engineering choices, not tuned results.

## 8. Training procedure

Strictly ordered, enforced structurally in `ml/classification/run_phase3.py`:

1. Load Phase 2 artifacts with verification enabled.
2. Derive binary target from original `label`.
3. **Fit on the training split only.**
4. Threshold analysis on **validation only**.
5. Freeze model + threshold, save artifacts.
6. **Single** read-only evaluation on test.
7. Post-hoc leakage verification.

Training wall-clock: **29.6 s** for 688,113 × 41. Full pipeline: **90.6 s**.
No dataset reduction, no resampling, no label changes, no split changes.

---

## 9. Validation results

At the selected threshold (0.05), validation split, 147,453 rows:

| Metric | Value |
|---|---|
| Accuracy | 0.996256 |
| Precision (MALICIOUS) | 0.997880 |
| Recall (MALICIOUS) | 0.998282 |
| F1 (MALICIOUS) | 0.998081 |
| Macro F1 | 0.961160 |
| Weighted F1 | 0.996242 |

Per class:

| Class | Precision | Recall | F1 | Support |
|---|---|---|---|---|
| BENIGN | 0.931655 | 0.916939 | 0.924238 | 3,672 |
| MALICIOUS | 0.997880 | 0.998282 | 0.998081 | 143,781 |

Counts: TP 143,534 · TN 3,367 · FP 305 · FN 247
FPR 8.31% · FNR 0.17%

## 10. Threshold analysis

19 candidate thresholds from 0.05 to 0.95 were swept on the **validation split only**
(`data/features/phase3_threshold_sweep.csv`). Selected thresholds shown:

| thr | accuracy | mal.prec | mal.rec | mal.F1 | ben.prec | ben.rec | FP | FN |
|---|---|---|---|---|---|---|---|---|
| 0.05 | 0.996256 | 0.997880 | 0.998282 | 0.998081 | 0.931655 | 0.916939 | 305 | 247 |
| 0.10 | 0.996548 | 0.998941 | 0.997517 | 0.998229 | 0.907918 | 0.958606 | 152 | 357 |
| 0.20 | 0.996148 | 0.999644 | 0.996404 | 0.998022 | 0.875060 | 0.986111 | 51 | 517 |
| **0.50** | 0.994710 | 0.999972 | 0.994603 | 0.997280 | 0.825383 | 0.998911 | 4 | 776 |
| 0.70 | 0.992581 | 1.000000 | 0.992391 | 0.996181 | 0.770457 | 1.000000 | 0 | 1,094 |
| 0.95 | 0.982971 | 1.000000 | 0.982536 | 0.991191 | 0.593886 | 1.000000 | 0 | 2,511 |

**Baseline at the conventional 0.50 threshold:** accuracy 0.994710, malicious recall 0.994603,
macro-F1 0.950587.

**Selected threshold: 0.05**

Selection rule, applied only to validation data: *maximise malicious recall subject to
malicious recall ≥ 0.99 and benign precision ≥ 0.90.*

Reason: in security operations a missed attack (false negative) is normally costlier than a
false alarm. At 0.50 the model misses 776 attacks versus 247 at 0.05, while benign precision
still clears the 0.90 guard (0.9317). The trade-off is explicit and reversible — the threshold
is stored in metadata and is overridable per call via `detector.predict(X, threshold=...)`.

**Honest caveat:** 0.05 is the most permissive threshold in the sweep and buys its 529 extra
caught attacks with 301 extra false alarms. Whether that is the right operating point is a
deployment decision, not a modelling one. Threshold 0.10 is a defensible alternative with
halved FP (152) at recall 0.9975; 0.50 suits contexts where analyst capacity is the binding
constraint.

No threshold was selected using test data. Test was scored once, after the threshold was frozen.

---

## 11. Final test results

Untouched test split, 147,453 rows, single evaluation pass after all decisions were frozen:

| Metric | Value |
|---|---|
| Accuracy | 0.995999 |
| Precision (MALICIOUS) | 0.997671 |
| Recall (MALICIOUS) | 0.998226 |
| F1 (MALICIOUS) | 0.997949 |
| Macro F1 | 0.958352 |
| Weighted F1 | 0.995977 |

| Class | Precision | Recall | F1 | Support |
|---|---|---|---|---|
| BENIGN | 0.928989 | 0.908744 | 0.918755 | 3,671 |
| MALICIOUS | 0.997671 | 0.998226 | 0.997949 | 143,782 |

Validation→test agreement is close (accuracy 0.996256 → 0.995999; malicious recall 0.998282 →
0.998226), indicating no meaningful overfitting to the validation split.

## 12. Confusion matrix (test)

Rows = actual, columns = predicted, order `[BENIGN, MALICIOUS]`:

|  | **pred BENIGN** | **pred MALICIOUS** |
|---|---|---|
| **actual BENIGN** | 3,336 (TN) | 335 (FP) |
| **actual MALICIOUS** | 255 (FN) | 143,527 (TP) |

## 13. False-positive and false-negative analysis

**False positives — 335 benign flows flagged malicious (9.13% of benign traffic).**
Every volume-based flood class is near-perfectly separable, so the residual FPs are dominated by
low-and-slow reconnaissance, which resembles benign traffic by construction:
`Recon-OSScan` (79.6% detection rate), `Recon-PingSweep` (83.3%), `DNS_Spoofing` (89.4%),
`Recon-PortScan` (91.8%), `MITM-ArpSpoofing` (92.0%). These are low-rate, low-volume patterns
that mimic legitimate flows. Operationally these FPs are the tolerable kind — a handful of
scanner-looking alerts — but they set the floor on benign precision (~0.93) and cannot be
removed without also losing attack sensitivity.

**False negatives — 255 attacks labelled benign (0.18% of attack traffic).**
Distributed across the same reconnaissance family plus very rare classes
(`Backdoor_Malware` 1/11 missed, `SqlInjection` 1/19, `BrowserHijacking` 1/21,
`Recon-PingSweep` 1/6). Two causes: (a) tiny support — several classes have single-digit or
sub-20 test samples, so a handful of misses dominates their rate; (b) class overlap, where a
rare attack's flow statistics coincide with benign behaviour. All 19 volume/flood and botnet
classes were detected at **100%**.

Note the FNs are the more serious error in a security context, which is why the operating
threshold was pushed below 0.50.

## 14. Preserved attack-label traceability

The classifier discards no attack-type information. Per-original-label detection rates are in
`data/features/phase3_test_per_attack_breakdown.csv` and
`data/features/phase3_validation_per_attack_breakdown.csv` (all 34 labels present in each).
`ThreatDetector.resolve_original_label()` and `.is_known_attack()` map any original label to its
binary class.

This is **analysis of the binary stage's decisions against known labels — not a 34-class
classifier.** No attack-type model was trained in Phase 3.

## 15. Feature importance

`data/features/known_threat_feature_importance.csv` (41 rows, sums to 1.0).

| Rank | Feature | Importance | Cumulative |
|---|---|---|---|
| 1 | `rst_count` | 0.161529 | 0.1615 |
| 2 | `urg_count` | 0.129686 | 0.2912 |
| 3 | `Variance` | 0.120097 | 0.4113 |
| 4 | `Magnitue` | 0.079804 | 0.4911 |
| 5 | `Tot size` | 0.074295 | 0.5654 |
| 6 | `AVG` | 0.070307 | 0.6357 |
| 7 | `Radius` | 0.063206 | 0.6989 |
| 8 | `Duration` | 0.041317 | 0.7402 |
| 9 | `Std` | 0.039018 | 0.7793 |
| 10 | `flow_duration` | 0.038178 | 0.8174 |
| 11 | `ack_flag_number` | 0.028213 | 0.8456 |
| 12 | `Max` | 0.025524 | 0.8712 |

TCP control-flag counters (`rst_count`, `urg_count`) and dispersion statistics
(`Variance`, `Magnitue`, `Radius`) dominate — consistent with distinguishing flood/botnet
behaviour from normal traffic. Note `Magnitue` is a misspelling of "Magnitude" **present in the
source dataset**; it was preserved as-is rather than silently renamed.

**Interpretation limit:** impurity-based importance measures how much a feature was *used* to
separate the training data. It indicates association and usefulness. It is **not** evidence of a
causal relationship, and it is known to be biased toward high-cardinality continuous features.

## 16. Limitations

1. **No unknown-attack capability.** An attack family absent from training is out of scope. This
   is the central gap Phase 4 addresses.
2. **Benign class is only 2.49%.** Macro-F1 (0.9584) sits well below weighted-F1 (0.9960)
   precisely because the minority class is hard. Absolute accuracy is flattering and misleading.
3. **Rare classes are statistically weak.** `Uploading_Attack` has 23 samples dataset-wide
   (3 in test). Its 100% test detection rate carries essentially no confidence.
4. **Single dataset, single split seed.** No cross-validation; results may shift under a
   different seed. Hyperparameters were set by engineering judgement, not search.
5. **Offline batch features only.** The model consumes pre-extracted flow statistics. It has no
   temporal/sequence context and cannot reason about multi-flow attack campaigns.
6. **Threshold is operating-point dependent.** 0.05 favours recall; a deployment with limited
   analyst capacity should re-derive its own point from the saved sweep.
7. **Class weighting can inflate FPs.** `balanced` weights push borderline benign flows toward
   `MALICIOUS`, which is part of why benign recall (0.909) trails benign precision (0.929).
8. **No calibrated probabilities.** Raw RF probabilities are not calibrated; the reported
   confidence values should not be read as calibrated likelihoods.
9. **Not state-of-the-art, and not claimed to be.** No comparison against published results on
   this dataset was performed.

## 17. Reproducibility

| Item | Value |
|---|---|
| Model | `data/models/known_threat_binary_rf.pkl` (14.22 MB) |
| Metadata | `data/models/known_threat_binary_rf_metadata.json` |
| Feature importance | `data/features/known_threat_feature_importance.csv` |
| Threshold sweep | `data/features/phase3_threshold_sweep.csv` |
| Per-attack breakdowns | `data/features/phase3_{validation,test}_per_attack_breakdown.csv` |
| Full metrics | `data/processed/phase3_results.json` |
| Prediction module | `ml/classification/predict.py` |
| Rerun | `python -m ml.classification.run_phase3` |
| Tests | `pytest -q` → **44 passed** |
| Seeds | model `random_state=42`; split seed inherited from Phase 2 (42) |
| Environment | Python 3.13.7, Windows, scikit-learn + pandas + pyarrow |
| Secrets | none stored (`secrets_stored: false`) |

Deterministic given identical library versions, hardware thread count, and Phase 2 inputs.
`n_jobs=-1` introduces minor non-determinism in tree construction order across runs.

---

## 18. Phase 3 completion checklist

| Requirement | Status |
|---|---|
| Phase 2 outputs loaded and verified, no re-preprocessing | Done |
| Binary target derived, original 34-class labels preserved | Done |
| Distribution reported, accuracy not relied on alone | Done |
| RandomForestClassifier, `random_state=42`, `class_weight="balanced"` | Done |
| Trained on train split only | Done |
| Validation used for evaluation and threshold only | Done |
| Threshold swept and selected on validation only | Done (0.05) |
| Test evaluated once, read-only, after freezing | Done |
| Prediction interface returns required fields, no hardcoding | Done |
| Model + metadata saved under `data/models/` | Done |
| Feature importance saved and documented with caveats | Done |
| Modular `ml/classification/` structure | Done |
| Tests incl. genuine leakage verification | Done (36 Phase 3 tests) |
| Report with all 16 required sections | Done |
| No fabricated metrics | Done — all values from executed runs |

**Not implemented, by instruction:** GCAE, autoencoder, anomaly detection, unknown-attack
detection, fuzzy logic, risk scoring, sandbox, behavioural analysis, continuous monitoring,
threat knowledge base, dataset update, model retraining, FastAPI integration, React dashboard.
