from __future__ import annotations
from ml.preprocessing.preprocess import preprocess_dataset
from ml.preprocessing.split import check_preprocessing
import json
from pathlib import Path


def default(obj):
    import numpy as np
    if isinstance(obj, (np.integer,)):
        return int(obj)
    if isinstance(obj, (np.floating,)):
        return float(obj)
    if isinstance(obj, (np.ndarray,)):
        return obj.tolist()
    raise TypeError(f'Object of type {type(obj).__name__} is not JSON serializable')


def main():
    meta = preprocess_dataset()
    checks = check_preprocessing()
    with open('docs/preprocessing_run.json', 'w', encoding='utf-8') as f:
        json.dump({'meta': meta, 'checks': checks}, f, indent=2, default=default)


if __name__ == '__main__':
    main()
