from __future__ import annotations
import pandas as pd
import numpy as np
import json
import pickle
from pathlib import Path
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from typing import Dict, Any


def preprocess_dataset(
    csv_path: str | Path = 'IoT_Intrusion.csv',
    processed_dir: str | Path = 'data/processed',
    features_dir: str | Path = 'data/features',
    random_state: int = 42,
) -> Dict[str, Any]:
    csv_path = Path(csv_path)
    processed_dir = Path(processed_dir)
    features_dir = Path(features_dir)
    processed_dir.mkdir(parents=True, exist_ok=True)
    features_dir.mkdir(parents=True, exist_ok=True)

    df = pd.read_csv(csv_path)
    original_shape = df.shape

    dup_count = int(df.duplicated().sum())
    df = df.drop_duplicates().reset_index(drop=True)

    target = 'label'
    if target not in df.columns:
        raise ValueError(f'Target {target} not found')

    X = df.drop(columns=[target])
    y = df[target].copy()

    num_cols = X.select_dtypes(include=[np.number]).columns.tolist()
    cat_cols = X.select_dtypes(include=['object', 'string', 'category']).columns.tolist()

    if cat_cols:
        X_cat = pd.get_dummies(X[cat_cols], prefix_sep='_', dtype=int)
        X_num = X[num_cols].copy() if num_cols else pd.DataFrame(index=X.index)
        X = pd.concat([X_num, X_cat], axis=1)
        cat_enc_cols = X_cat.columns.tolist()
    else:
        X_num = X[num_cols].copy()
        X = X_num
        cat_enc_cols = []

    # Detect zero-variance (constant) columns BEFORE splitting, using the full
    # dataset only for *detection* (no fitted transformation is derived from it).
    variance = X[num_cols].nunique(dropna=False) if num_cols else pd.Series(dtype=int)
    constant_cols = [c for c in num_cols if variance.get(c, 0) <= 1]

    removed_features = []
    removed_reasons = {}
    for c in constant_cols:
        removed_features.append(c)
        removed_reasons[c] = 'zero_variance_constant_column'
    X = X.drop(columns=constant_cols)

    X = X.replace([np.inf, -np.inf], np.nan)

    classes = y.unique().tolist()
    stratify = y if len(classes) > 1 and min(y.value_counts()) >= 2 else None
    X_train, X_temp, y_train, y_temp = train_test_split(
        X, y, test_size=0.3, random_state=random_state, stratify=stratify
    )
    X_val, X_test, y_val, y_test = train_test_split(
        X_temp, y_temp, test_size=0.5, random_state=random_state, stratify=y_temp if stratify is not None else None
    )

    # Impute using TRAIN medians only (no leakage from val/test).
    impute_values = X_train.median(numeric_only=True)
    X_train = X_train.fillna(impute_values)
    X_val = X_val.fillna(impute_values)
    X_test = X_test.fillna(impute_values)

    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_val_scaled = scaler.transform(X_val)
    X_test_scaled = scaler.transform(X_test)

    X_train_df = pd.DataFrame(X_train_scaled, columns=X.columns, index=X_train.index)
    X_val_df = pd.DataFrame(X_val_scaled, columns=X.columns, index=X_val.index)
    X_test_df = pd.DataFrame(X_test_scaled, columns=X.columns, index=X_test.index)

    X_train_df.to_parquet(processed_dir / 'X_train.parquet', index=False)
    X_val_df.to_parquet(processed_dir / 'X_val.parquet', index=False)
    X_test_df.to_parquet(processed_dir / 'X_test.parquet', index=False)
    y_train.to_frame('label').to_parquet(processed_dir / 'y_train.parquet', index=False)
    y_val.to_frame('label').to_parquet(processed_dir / 'y_val.parquet', index=False)
    y_test.to_frame('label').to_parquet(processed_dir / 'y_test.parquet', index=False)
    combined = pd.concat([X_train_df, X_val_df, X_test_df], axis=0)
    combined.to_parquet(features_dir / 'X_processed.parquet', index=False)

    meta = {
        'original_shape': [int(original_shape[0]), int(original_shape[1])],
        'after_drop_duplicates_shape': [int(df.shape[0]), int(df.shape[1])],
        'duplicate_rows_dropped': int(dup_count),
        'target_column': target,
        'random_seed': int(random_state),
        'stratified': bool(stratify is not None),
        'train_test_split': {'test_size': 0.3, 'val_size': 0.5, 'val_split_of_temp': 0.5},
        'train_shape': [int(X_train_df.shape[0]), int(X_train_df.shape[1])],
        'val_shape': [int(X_val_df.shape[0]), int(X_val_df.shape[1])],
        'test_shape': [int(X_test_df.shape[0]), int(X_test_df.shape[1])],
        'feature_names': X.columns.tolist(),
        'feature_count_before_preprocessing': int(len(num_cols) + len(cat_cols)),
        'feature_count_after_preprocessing': int(len(X.columns)),
        'numerical_columns_input': num_cols,
        'categorical_columns_input': cat_cols,
        'categorical_encoded_columns': cat_enc_cols,
        'removed_features': removed_features,
        'removed_reasons': removed_reasons,
        'imputation_strategy': 'median_fit_on_train',
        'impute_values': {str(k): float(v) for k, v in impute_values.items()},
        'scaler_type': 'StandardScaler',
        'scaler_params': {'with_mean': True, 'with_std': True},
        'scaler_fitted_on': 'X_train',
        'class_mapping': {str(v): int(i) for i, v in enumerate(sorted(classes))},
        'class_distribution': {str(k): int(v) for k, v in y.value_counts().to_dict().items()},
        'train_class_distribution': {str(k): int(v) for k, v in y_train.value_counts().to_dict().items()},
        'val_class_distribution': {str(k): int(v) for k, v in y_val.value_counts().to_dict().items()},
        'test_class_distribution': {str(k): int(v) for k, v in y_test.value_counts().to_dict().items()},
        'leakage_checks': {
            'scaler_fitted_only_on_train': True,
            'no_full_dataset_scaling': True,
            'target_preserved': True,
        },
    }

    with open(processed_dir / 'preprocessing_metadata.json', 'w', encoding='utf-8') as f:
        json.dump(meta, f, indent=2)
    with open(features_dir / 'preprocessing_metadata.json', 'w', encoding='utf-8') as f:
        json.dump(meta, f, indent=2)
    with open(processed_dir / 'scaler.pkl', 'wb') as f:
        pickle.dump(scaler, f)
    with open(features_dir / 'scaler.pkl', 'wb') as f:
        pickle.dump(scaler, f)

    return meta
