Phase 2 report

## Dataset
- Original: IoT_Intrusion.csv (1048575, 47) - preserved unmodified
- After dropping exact duplicates: (983019, 47); duplicates dropped: 65556
- Target: label (34 classes). BenignTraffic present (24476, ~2.49%)
- Numerical input features: 46; Categorical input features: 0
- No NaN, no Inf/-Inf detected
- 5 zero-variance columns detected and removed: ece_flag_number, cwr_flag_number, Telnet, SMTP, IRC

## Splits (stratified, random_seed=42)
- Train: (688113, 41)
- Val: (147453, 41)
- Test: (147453, 41)
- Features before preprocessing: 46
- Features after preprocessing: 41
- Scaler fitted ONLY on train (StandardScaler); imputation fitted on train medians

## Outputs
- data/processed/: X_train.parquet, X_val.parquet, X_test.parquet, y_train.parquet, y_val.parquet, y_test.parquet, preprocessing_metadata.json, scaler.pkl
- data/features/: X_processed.parquet, preprocessing_metadata.json, scaler.pkl
- ml/preprocessing/: __init__.py, inspect_dataset.py, preprocess.py, split.py, run_pipeline.py
- docs/: dataset_analysis.md, dataset_analysis.json, preprocessing_run.json, phase2_summary.md
- tests/: test_preprocessing.py (8 tests)

## Tests
- 8 passed (including a real leakage test that recomputes the split and asserts scaler stats match train, not full data)

## Notes
- Original IoT_Intrusion.csv preserved (unmodified, 197510167 bytes).
- No ML models / GCAE / classification / anomaly detection / fuzzy logic / sandbox / packet capture / continuous monitoring implemented.
- Severe class imbalance (34 classes; smallest = 3 rows) - noted for a later phase.
- Binary benign/malicious target NOT derived (modelling decision deferred).
