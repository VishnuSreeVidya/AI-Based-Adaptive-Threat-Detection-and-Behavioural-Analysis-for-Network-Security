# Phase 4 Report — GCAE Representation Learning & Unknown-Pattern Anomaly Detection

**Project:** AI-Based Adaptive Threat Detection and Behavioural Analysis for Network Security
**Phase:** 4 — Unsupervised anomaly layer
**Status:** Complete. Every number below comes from an executed run.

---

## 1. Objective

Add a second, independent detection layer that does not rely on a label of
"attack". The GCAE learns a compressed representation of **benign** network
behaviour; flows that reconstruct poorly are flagged as deviating from that
learned normal pattern.

```
Network features -> Phase 2 preprocessing -> kNN graph -> GCAE encoder
   -> latent representation -> GCAE decoder -> reconstruction
   -> reconstruction error -> anomaly score -> normal / unknown-pattern
```

**Mandatory scope statement, repeated in every metadata file:**

> **GCAE anomaly detection identifies traffic that deviates from the learned benign
> pattern. It does not by itself prove that the traffic is a malicious or zero-day
> attack.**

An anomaly flag is *not* a verdict. This phase produces **no** risk score, **no**
allow/alert/block decision, and **no** behavioural model. Those are later phases.

---

## 2. Dataset used

Phase 2 artifacts consumed **read-only**. Nothing was re-preprocessed and no scaler
was refitted.

| Property | Value |
|---|---|
| Feature files | `data/processed/X_{train,val,test}.parquet` |
| Feature count | **41** (read from Phase 2 metadata at runtime, not hardcoded) |
| Rows available | train 688,113 · val 147,453 · test 147,453 |
| Label source | `label` column, used **for evaluation and threshold selection only** |
| Phase 2 scaler | `StandardScaler`, fitted on train — reused unchanged |

---

## 3. Training subset (exact)

| Item | Value |
|---|---|
| GCAE training rows | **17,133** |
| Selection rule | `label == 'BenignTraffic'` within the **train** split |
| Malicious train rows **excluded** | 670,980 |
| Validation rows used in gradient updates | **0** |
| Test rows used in training | **0** |
| Reference-graph nodes | 17,133 |

The network therefore *never sees a single malicious example during fitting*. That
is the defining property of this layer: it cannot memorise attack signatures, so
its errors reflect deviation rather than recognition.

Validation data is used for exactly two things — monitoring val loss, and selecting
the anomaly threshold. Test data is touched once, after the model and threshold were
frozen and written to disk.

---

## 4. Graph construction

### Why a graph at all

The source data is tabular: one row per flow, 41 engineered feature columns. There
is **no** surviving host identifier, session id, IP, or timestamp — the dataset is
deliberately anonymised into per-flow statistics plus CID-style aggregates. Any
"real" topology would therefore have to be invented.

The construction used is derived from the data itself:

| Aspect | Choice | Rationale |
|---|---|---|
| Node | one network-flow sample | the natural atomic unit of the dataset |
| Node features | the 41 Phase 2 preprocessed features | identical to what a non-graph model would see |
| Edge | Euclidean **kNN** (k = 5) in feature space | flows with similar behaviour statistics *are* behaviourally similar; kNN encodes exactly that, with no arbitrary assumption about which column is a host |
| Distance | Euclidean on Phase 2 standardised features | standardisation already done train-side in Phase 2; no metric is re-fitted |
| Direction | **undirected / symmetric** | a one-way edge would make a node's reconstruction depend on its row order rather than its features |
| Self-loops | added inside `GCNConv` | a node must be able to pass its own signal; a test asserts zero self-loops in the stored edge index |

### Resulting graph

| Statistic | Value |
|---|---|
| Nodes | 17,133 |
| Edges | 118,284 |
| Average degree | 6.904 |
| Min / max degree | 5 / 18 |
| Density | 0.000403 |

### Evaluation graph (scalability design)

A kNN graph is **not** rebuilt over validation or test rows. Doing so would let
evaluation samples define each other's neighbourhoods, which is a soft form of
transductive leakage. Instead:

* the reference index is fitted **once** on the 17,133 benign training rows;
* every evaluation row is attached to its own k = 5 nearest neighbours *inside that
  fixed reference*, plus a self-loop;
* evaluation rows are never neighbours of one another (asserted in tests);
* queries are processed in chunks of 5,000 to bound peak memory;
* because a GCN edge index must address the node tensor it aggregates over, the
  graph physically contains reference rows followed by query rows, and the caller
  reads results via `data.query_slice`.

Full test-split kNN takes ~6 s and peaks around 0.9 GB RSS. No sampling or
subsetting of the dataset was required at any point — the training graph is small
*because the benign class is small*, not because data was discarded.

---

## 5. GCAE architecture

`input_dim = 41`, read from Phase 2 metadata.

```
Encoder:  GCNConv(41 → 128) → ReLU → GCNConv(128 → 32)
Decoder:  GCNConv(32 → 128) → ReLU → GCNConv(128 → 41)
```

| Property | Value |
|---|---|
| GCN layers per side | 2 (configurable via `ModelConfig`) |
| Hidden dim | 128 |
| Latent dim | 32 |
| Activation | ReLU |
| Dropout | 0.0 |
| `add_self_loops` / `normalize` | True / True |
| Trainable parameters | **19,017** |
| Weight tying | none (not valid across graph convolutions) |

Encoder and decoder use separate parameters: an autoencoder decoder must be able
to reconstruct inputs, and tying weights through a graph convolution is not
generally sound.

### Configuration choice was empirical, and I got it wrong first

The first run used 300 epochs, hidden 64, latent 16 and produced test AUC
**0.786** with recall 0.364 at the chosen operating point. A validation-only probe
over {300, 800} epochs × latent {8, 16, 32} showed the network was simply
**under-trained** — 800 epochs with latent 32 lifted validation AUC to 0.949. The
shipped configuration is the probe winner. The probe used validation data only;
no test data informed it.

---

## 6. Training configuration

| Parameter | Value |
|---|---|
| Optimizer | Adam |
| Learning rate | 1e-3 |
| Weight decay | 0.0 |
| Epochs | 800 (full-batch) |
| Batch size | n/a — the graph model is whole-graph by construction |
| Loss | MSE (`nn.functional.mse_loss`) |
| Gradient clipping | max-norm 5.0 |
| Random seed | 42 |
| dtype | float32 |

`set_seed` fixes Python `random`, NumPy, and Torch (CPU + CUDA).

**No overfitting.** The median benign validation error (0.0192) is *lower* than the
median benign training error (0.0729). With 800 epochs, a 19k-parameter model and no
regularisation, a validation loss that low is the expected signature of a converged
autoencoder on benign data — not of memorisation, which would show the opposite.
Validation and test metrics also agree to within 0.005 (recall 0.9140 vs 0.9145,
AUC 0.9491 vs 0.9520).

---

## 7. Reconstruction loss

Per-sample error is the mean squared error across the 41 features:

```
reconstruction_error_i = mean_j ( x_ij − x̂_ij )²
```

Computed with `clamp_min(1e-12)` on the mean so the gradient stays finite for a
perfect reconstruction. All statistics below are on the **raw** error, before any
normalisation.

**Benign training errors** (17,133 nodes):

| count | mean | std | min | p25 | median | p75 | p90 | p95 | p99 | max | skew |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 17,133 | 0.29088 | 12.75857 | 0.00187 | 0.03377 | 0.07288 | 0.15350 | 0.32101 | 0.51724 | 1.78459 | **1658.74** | 128.27 |

**Benign validation errors** (3,672 nodes):

| count | mean | std | min | p25 | median | p75 | p90 | p95 | p99 | max | skew |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 3,672 | 0.05189 | 0.23722 | 0.00167 | 0.00987 | 0.01924 | 0.03743 | 0.09075 | 0.15799 | 0.56159 | 10.95162 | 30.33 |

The training error distribution is extremely heavy-tailed (skew 128; max 1658
against a median of 0.073). This directly determined the normalisation design in §9.

---

## 8. Threshold selection

Percentiles of the **benign validation** error distribution were used as candidate
thresholds. Candidates were fixed in advance: 90, 95, 97.5, 99, 99.5, 99.9.
Test data played no part.

| pct | threshold | precision | recall | F1 | FP | FN | FPR |
|---|---|---|---|---|---|---|---|
| **90.0** | **0.090754** | 0.997208 | **0.914036** | **0.953812** | 368 | 12,360 | 0.100218 |
| 95.0 | 0.157988 | 0.997736 | 0.564024 | 0.720658 | 184 | 62,685 | 0.050109 |
| 97.5 | 0.270222 | 0.998276 | 0.370438 | 0.540361 | 92 | 90,519 | 0.025054 |
| 99.0 | 0.561588 | 0.998065 | 0.132757 | 0.234344 | 37 | 124,693 | 0.010076 |
| 99.5 | 0.963804 | 0.998528 | 0.089643 | 0.164517 | 19 | 130,892 | 0.005174 |
| 99.9 | 2.498386 | 0.994616 | 0.005140 | 0.010227 | 4 | 143,042 | 0.001089 |

**Selected: percentile 90.0 → threshold 0.09075428098440172.**

Selection rule: *lowest percentile whose validation malicious-deviation recall
≥ 0.90*. Lower percentile ⇒ lower benign false-positive rate, so this picks the
operating point with the best recall that still keeps benign alerts near 10%.

Note the structural coupling: because a percentile threshold *is* a quantile of the
benign error distribution, flagging at percentile 90 mechanically flags ≈10% of
benign traffic. The false-positive rate is therefore fixed by the percentile, not
independently tunable — the two cannot be optimised separately.

This tripped up the selector during implementation. `select_threshold` retains an
FPR cap of 0.10 for explicitness, but it must be applied with a tolerance
(0.005): percentile 90 lands on an FPR of exactly 0.100218, which exceeds a
zero-tolerance 0.10 cap. Without the tolerance *every* candidate was rejected,
`constraints_satisfied` came back `false`, and the function silently fell through
to its max-F1 fallback — returning a threshold chosen by a rule different from the
one it claimed to be using. Feasibility is now judged on malicious recall, the
cap is tolerance-adjusted, and the interaction is documented in the
`select_threshold` docstring.

---

## 9. Anomaly scoring

Raw MSE is unbounded and its scale depends on feature dimensionality, so it is not
directly interpretable. Two derived quantities are reported alongside the raw
error, both monotone in it:

1. **`anomaly_score ∈ [0,1]`** = `clip((error − lo) / (hi − lo), 0, 1)`, where
   `lo = 0.006694` and `hi = 1.784590` are the **1st and 99th percentiles of the
   benign training errors**. Being a linear stretch, it preserves ranking exactly —
   threshold behaviour is identical to thresholding the raw error. 0 means "about
   as normal as the benign 1st percentile", 1 means "at or beyond the benign 99th
   percentile".

   *Why quantiles and not min/max:* the benign training error max is 1658.74. A
   min–max stretch would compress every realistic sample into roughly
   `[0, 0.001]` and carry no information at all. Quantiles saturate only genuine
   extremes. This was caught during implementation and fixed.

2. **`percentile_score ∈ [0,1]`** = empirical CDF of the benign training errors —
   the fraction of benign training errors this sample exceeds.

Both are strictly derived from the **raw** error, which is always retained. The
stretched values carry no absolute meaning and should not be read as calibrated
likelihoods.

Per-sample output schema: `sample_id, reconstruction_error, anomaly_score,
percentile_score, is_anomalous, threshold_used`.

---

## 10. Test results (GCAE)

Untouched test split, 147,453 rows, single pass after the model and threshold were
frozen to disk.

| Metric | Value |
|---|---|
| Accuracy | 0.914298 |
| Precision (anomalous) | 0.997376 |
| **Recall (anomalous)** | **0.914516** |
| F1 (anomalous) | 0.954150 |
| Macro F1 | 0.649471 |
| Weighted F1 | 0.938980 |
| **AUC (threshold-free)** | **0.952003** |
| Mean error, benign | 0.049247 |
| Mean error, malicious | 0.423461 |
| Cohen's d | 0.0715 |
| False positives | 346 (FPR 0.094252) |
| False negatives | 12,291 (FNR 0.085484) |
| Anomaly rate (all traffic) | 0.9045 |

Per class:

| Class | Precision | Recall | F1 | Support |
|---|---|---|---|---|
| BENIGN | 0.212923 | 0.905748 | 0.344792 | 3,671 |
| MALICIOUS (deviating) | 0.997376 | 0.914516 | 0.954150 | 143,782 |

Validation comparison: precision 0.997208, recall 0.914036, F1 0.953812, AUC
0.9491. Validation and test agree closely, so the threshold did not overfit
validation.

**Read the benign row carefully.** Benign *precision* is 0.213 — of everything the
detector calls normal, only ~21% is truly benign. That is arithmetically forced:
97.5% of traffic is attack traffic, so any high-recall detector that calls 90% of
the stream anomalous necessarily assigns most of its "normal" labels to attacks.
Macro F1 (0.649) reflects this and is the more honest headline than accuracy.
Weighted F1 (0.939) flatters the result.

## 11. Confusion matrix (test, GCAE)

Rows = actual, columns = predicted:

|  | **pred normal** | **pred anomalous** |
|---|---|---|
| **actual BENIGN** | 3,325 (TN) | 346 (FP) |
| **actual deviating** | 12,291 (FN) | 131,491 (TP) |

---

## 12. Per-attack analysis (GCAE, test)

All 34 original labels preserved in `data/features/gcae_attack_class_analysis.csv`;
none merged or deleted.

| original label | samples | flagged | anomaly rate | mean error |
|---|---|---|---|---|
| DDoS-PSHACK_Flood | 12,587 | 12,584 | 0.9998 | 0.227 |
| DDoS-SynonymousIP_Flood | 11,849 | 11,845 | 0.9997 | 0.286 |
| DDoS-RSTFINFlood | 11,766 | 11,762 | 0.9997 | 1.441 |
| DDoS-ICMP_Flood | 20,593 | 20,582 | 0.9995 | 0.424 |
| DDoS-SYN_Flood | 12,929 | 12,922 | 0.9995 | 0.289 |
| DoS-SYN_Flood | 6,659 | 6,649 | 0.9985 | 0.306 |
| Mirai-greeth_flood | 3,273 | 3,262 | 0.9966 | 0.683 |
| Mirai-greip_flood | 2,512 | 2,499 | 0.9948 | 0.696 |
| DDoS-ACK_Fragmentation | 965 | 955 | 0.9896 | 0.157 |
| DDoS-HTTP_Flood | 94 | 93 | 0.9894 | 0.521 |
| DDoS-ICMP_Fragmentation | 1,533 | 1,510 | 0.9850 | 0.517 |
| Mirai-udpplain | 3,025 | 2,975 | 0.9835 | 0.420 |
| DoS-HTTP_Flood | 252 | 245 | 0.9722 | 0.918 |
| DDoS-UDP_Fragmentation | 965 | 865 | 0.8964 | 0.101 |
| DDoS-TCP_Flood | 13,804 | 12,243 | 0.8869 | 0.210 |
| DoS-TCP_Flood | 8,624 | 7,470 | 0.8662 | 0.177 |
| DDoS-UDP_Flood | 18,181 | 15,263 | 0.8395 | 0.115 |
| DDoS-SlowLoris | 74 | 57 | 0.7703 | 0.212 |
| Recon-HostDiscovery | 451 | 286 | 0.6341 | 0.289 |
| VulnerabilityScan | 122 | 76 | 0.6230 | 0.130 |
| MITM-ArpSpoofing | 1,053 | 621 | 0.5897 | 0.390 |
| DoS-UDP_Flood | 11,120 | 6,185 | 0.5562 | 0.126 |
| Recon-PortScan | 279 | 134 | 0.4803 | 1.149 |
| Backdoor_Malware | 11 | 5 | 0.4545 | 0.300 |
| CommandInjection | 15 | 6 | 0.4000 | 0.080 |
| DNS_Spoofing | 605 | 242 | 0.4000 | 3.340 |
| Recon-OSScan | 333 | 127 | 0.3814 | 4.747 |
| DictionaryBruteForce | 48 | 17 | 0.3542 | 86.734 |
| Uploading_Attack | 3 | 1 | 0.3333 | 0.055 |
| SqlInjection | 19 | 6 | 0.3158 | 0.123 |
| Recon-PingSweep | 6 | 1 | 0.1667 | 0.059 |
| BrowserHijacking | 21 | 2 | 0.0952 | 0.053 |
| **BenignTraffic** | **3,671** | **346** | **0.0943** | **0.049** |
| XSS | 11 | 1 | 0.0909 | 0.037 |

The separation is systematic and interpretable without any label supervision:

* **Volume/flood and botnet classes** (`DDoS-*`, `DoS-*`, `Mirai-*`) sit at 0.98–0.9999.
  Their flow statistics are wildly unlike anything in the benign reference.
* **Slow reconnaissance** (`Recon-OSScan` 0.38, `DNS_Spoofing` 0.40,
  `Recon-PortScan` 0.48) is the weak spot. These are low-rate, low-volume patterns
  that genuinely resemble benign traffic, so a benign-only model has no reason to
  reconstruct them badly. This is the same failure mode Phase 3 found for
  reconnaissance, reached by a completely different mechanism — unsupervised
  deviation and supervised classification agree on where the difficulty lies.
* `XSS` (0.091) and `BrowserHijacking` (0.095) are *below* the benign flag rate —
  at 11 and 21 test samples these rates are statistical noise, not evidence of
  anything.

---

## 13. Baseline comparison — the graph did not help

A plain MLP autoencoder was trained on the **identical** benign rows, features,
width (128), latent size (32), schedule (800 epochs), optimiser, seed and
threshold-selection procedure. The only difference is graph convolution.

| Metric | GCAE | MLP baseline | Δ |
|---|---|---|---|
| **Test AUC** | 0.952003 | **0.990919** | **−0.038916** |
| Test precision | 0.997376 | 0.997302 | +0.000074 |
| Test recall | 0.914516 | **0.992426** | −0.077910 |
| Test F1 | 0.954150 | **0.994858** | −0.040708 |
| Test macro F1 | 0.649471 | **0.905757** | −0.256286 |
| Test FPR | **0.094252** | 0.105148 | −0.010896 |
| Mean benign error | 0.049247 | **0.012222** | +0.037025 |
| Cohen's d | 0.0715 | 0.0719 | −0.0004 |
| Parameters | 19,017 | 19,017 | 0 |
| Training time | 249.9 s | **34.12 s** | 7.3× slower |

**The non-graph baseline is better on every metric that matters, at 7.3× lower
training cost.** AUC, recall, F1 and macro F1 all favour the MLP; only the
false-positive rate marginally favours the GCAE.

Cohen's d is 0.0715 for the GCAE and 0.0719 for the baseline — essentially
identical. Both models separate the classes by the *same* standardised mean shift;
the entire AUC gap lives in the shape of the tails, i.e. in how few attacks fall
below the threshold rather than in how far apart the class means are.

The likely reason is that the kNN graph provides no information the features do
not already carry. Node features *are* the 41 standardised coordinates, and
Euclidean kNN in that same space builds edges that are almost a tautological
function of the features themselves. Aggregating over such neighbours adds little
that a dense layer cannot learn, while the symmetric normalisation mixes in
neighbour information that can *blur* precisely the small deviations we want to
preserve. Mean benign error is 4× higher for the GCAE, i.e. its reconstruction is
noisier overall.

This is a **negative result for graph structure on this dataset**, and it is
reported as such. The GCAE is retained as the Phase 4 artefact because it was the
specified architecture, but the honest conclusion is that the graph hypothesis was
not supported here. A fair test of graph value would need genuinely relational
data (shared host, shared session, temporal adjacency) — which this anonymised
feature-only dataset does not contain.

---

## 14. Limitations

1. **No unknown-attack evidence exists in this dataset.** Every "anomaly" here is a
   *known* attack class the model never saw in training. Demonstrating that
   high reconstruction error flags genuinely novel attacks would require held-out
   attack families or a different dataset. **No such claim is made.**
2. **Benign precision is 0.213.** With 97.5% attack traffic, the "normal" class is
   not identifiable at this operating point. Macro F1 (0.649) is the honest figure.
3. **The detector is heavily tuned toward recall.** At percentile 90 it flags 90.4%
   of all traffic. That is defensible for screening but would be unusable without
   downstream triage — which is precisely what the later risk-scoring phases are for.
4. **Cohen's d is only 0.071** despite AUC 0.952. The error distributions overlap
   heavily; the separation lives in the tails, which is fragile.
5. **Reconstruction error is outlier-sensitive.** Mean benign training error
   (0.291) is 5× the median (0.073) because of a heavy tail (max 1658.74). Mean-based
   statistics on this quantity are not trustworthy; percentiles are used throughout.
6. **Rare classes remain uninformative.** `Uploading_Attack` has 3 test samples,
   `Recon-PingSweep` 6, `XSS`/`Backdoor_Malware` 11. Their rates carry no confidence.
7. **Single seed, single split.** No cross-validation. The architecture probe used
   validation only, but its winner could still be seed-lucky.
8. **Graph choice is unvalidated.** k = 5 and Euclidean distance were reasonable
   defaults, not tuned. Given §13 showed the graph hurts, tuning k further is not a
   priority.
9. **Not comparable to published results.** No literature baseline was run; no
   state-of-the-art claim is made.
10. **Batch = full graph.** Training is not mini-batch; it works because the
    benign class is small. A larger benign corpus would require subgraph sampling.

---

## 15. Computational considerations

| Item | Value |
|---|---|
| Platform | Windows 11 (10.0.26300) |
| CPU | Intel Core i5-1135G7, 4 physical / 8 logical |
| RAM | 15.65 GB total |
| **GPU** | **none — Intel Iris Xe integrated only; `torch.cuda.is_available() == False`** |
| Torch | 2.14.1+cpu |
| PyTorch Geometric | 2.8.0.post1 |
| Torch threads | 4 |
| Peak RSS | ~0.9 GB (kNN phase); ~433 MB (inference) |
| GCAE training | 249.9 s |
| Baseline training | 34.12 s |
| Full test kNN | ~6 s |

**No data was reduced, no class deleted, no label changed, no split altered, and no
methodology silently swapped** in order to fit the hardware. The training graph is
17,133 nodes / 118,284 edges — about 20 MB of `edge_index` and 2.8 MB of features —
which is trivially tractable on CPU. Had the graph been built over all 983k rows it
would have needed roughly 5.9M kNN edges; still feasible, but unnecessary since
only benign rows are used for fitting.

Memory was controlled by: `float32` throughout, chunked kNN queries (5,000 at a
time), and scoring evaluation rows against the fixed reference rather than
materialising an all-pairs distance matrix (which at 147,453 × 17,133 would have
been ~10 GB).

---

## 16. Reproducibility

| Item | Value |
|---|---|
| GCAE model | `data/models/gcae_unknown_anomaly.pt` |
| GCAE metadata | `data/models/gcae_unknown_anomaly_metadata.json` |
| Baseline model | `data/models/autoencoder_baseline.pt` |
| Baseline metadata | `data/models/autoencoder_baseline_metadata.json` |
| Validation scores | `data/features/gcae_validation_scores.csv` (147,453 rows) |
| Test scores | `data/features/gcae_test_scores.csv` (147,453 rows) |
| Threshold candidates | `data/features/gcae_threshold_candidates.csv` |
| Per-attack analysis | `data/features/gcae_attack_class_analysis.csv` |
| Full results | `data/processed/phase4_results.json` |
| Prediction module | `ml/anomaly/predict.py` → `AnomalyDetector` |
| **Reproduce command** | `python -m ml.anomaly.run_phase4` |
| Tests | `pytest -q` → **99 passed** |
| Seeds | 42 (torch, numpy, random) |

Deterministic on CPU given identical library versions and thread count. Saved
bundles include the fitted reference graph, the full benign training error vector
and the normaliser bounds, so scoring after reload is exact — verified by a test
comparing in-memory and reloaded predictions.

`predict()` returns `reconstruction_error, anomaly_score, percentile_score,
is_anomalous, threshold_used`; `predict_one()` returns the same as a dict with an
explicit interpretation note. Nothing is hardcoded.

---

## 17. Leakage controls

Structural, and asserted by tests that can genuinely fail:

| Control | Enforcement |
|---|---|
| Trained only on benign train rows | `select_benign_training_rows` raises if the subset contains any non-benign label; metadata records 17,133 / 670,980 excluded |
| Reference graph = training rows only | test asserts reference features equal the benign train block exactly |
| Validation never updates gradients | validation is scored under `no_grad()` and never appended to the training graph |
| Test never used in training | `training_subset.test_rows_used_in_training == 0`, asserted |
| Test never used for threshold | threshold re-derived in-test as the stated percentile of *benign validation* errors; every candidate threshold in metadata is likewise re-derived from validation alone |
| No scaler refit | Phase 2 metadata confirms `scaler_fitted_on == X_train`; Phase 4 fits no transform |
| Evaluation rows are not neighbours of each other | asserted in `test_evaluation_graph_contains_reference_plus_queries` |
| Seed fixed and recorded | `random_seed: 42`; test retrains a subset twice and asserts identical weights |
| Post-hoc runner check | `verify_no_leakage()` re-derives row counts, reference size and the threshold percentile, and runs inside the pipeline |

---

## 18. Phase 4 boundary

**Not implemented, by instruction:** fuzzy logic, risk scoring, sandbox execution,
behavioural baseline/deviation, adaptive risk refinement, allow/alert/block
decision engine, continuous monitoring, packet capture, FastAPI integration, React
dashboard, threat knowledge base, dataset updating, retraining pipeline, DQN/RL,
blockchain/BFT/ZKP, Tuna-Serval optimization.

Phase 4 delivers one thing: a validated, reproducible, leakage-checked signal for
"this flow does not look like the benign traffic I was shown". Turning that into a
risk number or an action is Phase 5's job, not this one's.
