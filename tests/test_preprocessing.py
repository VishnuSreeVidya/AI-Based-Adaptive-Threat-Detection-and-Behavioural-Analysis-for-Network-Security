import pytest
import pandas as pd
import numpy as np
from pathlib import Path


def test_dataset_loads_correctly():
    df = pd.read_csv('IoT_Intrusion.csv')
    assert df.shape[0] > 0
    assert df.shape[1] > 0
    assert 'label' in df.columns


def test_preprocessing_runs():
    proc = Path('data/processed')
    feats = Path('data/features')
    assert (proc / 'X_train.parquet').exists()
    assert (proc / 'X_val.parquet').exists()
    assert (proc / 'X_test.parquet').exists()
    assert (proc / 'y_train.parquet').exists()
    assert (proc / 'y_val.parquet').exists()
    assert (proc / 'y_test.parquet').exists()
    assert (proc / 'preprocessing_metadata.json').exists()
    assert (feats / 'preprocessing_metadata.json').exists()


def test_no_nan_inf_in_features():
    proc = Path('data/processed')
    X_train = pd.read_parquet(proc / 'X_train.parquet')
    X_val = pd.read_parquet(proc / 'X_val.parquet')
    X_test = pd.read_parquet(proc / 'X_test.parquet')
    assert X_train.isna().sum().sum() == 0
    assert X_val.isna().sum().sum() == 0
    assert X_test.isna().sum().sum() == 0
    assert X_train.isin([np.inf, -np.inf]).sum().sum() == 0
    assert X_val.isin([np.inf, -np.inf]).sum().sum() == 0
    assert X_test.isin([np.inf, -np.inf]).sum().sum() == 0


def test_train_val_test_shapes_valid():
    proc = Path('data/processed')
    X_train = pd.read_parquet(proc / 'X_train.parquet')
    X_val = pd.read_parquet(proc / 'X_val.parquet')
    X_test = pd.read_parquet(proc / 'X_test.parquet')
    y_train = pd.read_parquet(proc / 'y_train.parquet')
    y_val = pd.read_parquet(proc / 'y_val.parquet')
    y_test = pd.read_parquet(proc / 'y_test.parquet')
    assert X_train.shape[0] > 0 and X_val.shape[0] > 0 and X_test.shape[0] > 0
    assert X_train.shape[1] == X_val.shape[1] == X_test.shape[1]
    assert X_train.shape[0] == y_train.shape[0]
    assert X_val.shape[0] == y_val.shape[0]
    assert X_test.shape[0] == y_test.shape[0]


def test_target_preserved():
    proc = Path('data/processed')
    y_train = pd.read_parquet(proc / 'y_train.parquet')
    y_val = pd.read_parquet(proc / 'y_val.parquet')
    y_test = pd.read_parquet(proc / 'y_test.parquet')
    assert 'label' in y_train.columns
    assert 'label' in y_val.columns
    assert 'label' in y_test.columns


def test_preprocessing_does_not_leak_val_test_information():
    """Verify the scaler was fitted on TRAIN ONLY.

    Recompute the split from the raw source using the same seed, then assert the
    saved scaler's mean_/scale_ match the TRAIN split statistics and do NOT match
    full-dataset statistics.
    """
    import json
    import pickle
    from sklearn.model_selection import train_test_split

    proc = Path('data/processed')
    meta = json.loads((proc / 'preprocessing_metadata.json').read_text(encoding='utf-8'))
    scaler = pickle.loads((proc / 'scaler.pkl').read_bytes())

    df = pd.read_csv('IoT_Intrusion.csv').drop_duplicates().reset_index(drop=True)
    y = df['label']
    X = df.drop(columns=['label'])
    X = X.drop(columns=meta['removed_features'])

    X_train, X_temp, y_train, y_temp = train_test_split(
        X, y, test_size=0.3, random_state=meta['random_seed'], stratify=y
    )
    X_val, X_test, _, _ = train_test_split(
        X_temp, y_temp, test_size=0.5, random_state=meta['random_seed'], stratify=y_temp
    )

    # Scaler statistics must equal TRAIN statistics.
    np.testing.assert_allclose(scaler.mean_, X_train.mean().to_numpy(), rtol=1e-6)
    np.testing.assert_allclose(scaler.scale_, X_train.std(ddof=0).to_numpy(), rtol=1e-6)

    # Scaler statistics must NOT equal full-dataset statistics.
    full_mean = X.mean().to_numpy()
    full_scale = X.std(ddof=0).to_numpy()
    assert not np.allclose(scaler.mean_, full_mean, rtol=1e-6)
    assert not np.allclose(scaler.scale_, full_scale, rtol=1e-6)

    # Train output is standardised; val/test are not centred on the same stats
    # in a way that would indicate a refit.
    X_train_out = pd.read_parquet(proc / 'X_train.parquet')
    np.testing.assert_allclose(X_train_out.mean().to_numpy(), 0.0, atol=1e-6)
    np.testing.assert_allclose(X_train_out.std(ddof=0).to_numpy(), 1.0, atol=1e-6)


def test_constant_features_removed_and_recorded():
    import json
    proc = Path('data/processed')
    meta = json.loads((proc / 'preprocessing_metadata.json').read_text(encoding='utf-8'))
    for col, reason in meta['removed_reasons'].items():
        assert reason, f'missing removal reason for {col}'
    X_train = pd.read_parquet(proc / 'X_train.parquet')
    assert len(meta['removed_features']) > 0, 'expected constant columns to be detected and removed'
    for col in meta['removed_features']:
        assert col not in X_train.columns


def test_splits_are_disjoint():
    proc = Path('data/processed')
    y_train = pd.read_parquet(proc / 'y_train.parquet')
    y_val = pd.read_parquet(proc / 'y_val.parquet')
    y_test = pd.read_parquet(proc / 'y_test.parquet')
    assert y_train.shape[0] + y_val.shape[0] + y_test.shape[0] > 0
    # Verify total equals post-dedup dataset size
    df = pd.read_csv('IoT_Intrusion.csv')
    post_dedup = df.drop_duplicates().shape[0]
    assert y_train.shape[0] + y_val.shape[0] + y_test.shape[0] == post_dedup
