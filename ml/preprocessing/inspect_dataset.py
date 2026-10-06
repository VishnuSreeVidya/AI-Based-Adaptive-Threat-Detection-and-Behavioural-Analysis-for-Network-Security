from __future__ import annotations
import pandas as pd
import numpy as np
import json
import os
from pathlib import Path
from typing import Dict, List, Tuple, Any


def analyze_dataset(csv_path: str | Path, report_path: str | Path) -> Dict[str, Any]:
    df = pd.read_csv(csv_path)
    report_path = Path(report_path)
    report_path.parent.mkdir(parents=True, exist_ok=True)

    num_cols = df.select_dtypes(include=[np.number]).columns.tolist()
    cat_cols = df.select_dtypes(include=['object', 'string', 'category']).columns.tolist()
    if 'label' in cat_cols:
        target_candidates = ['label']
    else:
        target_candidates = [c for c in df.columns if 'label' in str(c).lower() or 'attack' in str(c).lower() or 'class' in str(c).lower()]

    missing = df.isna().sum()
    missing_pct = (missing / len(df) * 100).round(4)
    inf_cols = []
    num_df = df.select_dtypes(include=[np.number])
    if not num_df.empty:
        inf_mask = num_df.isin([np.inf, -np.inf])
        inf_cols = num_df.columns[inf_mask.any(axis=0)].tolist()

    const_cols = [c for c in df.columns if df[c].nunique(dropna=False) <= 1]

    stats = df.describe(include='all').to_dict() if len(df) > 0 else {}

    info = {
        'shape': [int(df.shape[0]), int(df.shape[1])],
        'columns': df.columns.tolist(),
        'dtypes': {k: str(v) for k, v in df.dtypes.to_dict().items()},
        'missing_counts': missing.to_dict(),
        'missing_percent': missing_pct.to_dict(),
        'duplicate_rows': int(df.duplicated().sum()),
        'unique_counts': df.nunique().to_dict(),
        'numerical_columns': num_cols,
        'categorical_columns': cat_cols,
        'target_candidates': target_candidates,
        'target_column': 'label' if 'label' in df.columns else (target_candidates[0] if target_candidates else None),
        'label_distribution': df['label'].value_counts().to_dict() if 'label' in df.columns else {},
        'highly_constant_columns': const_cols,
        'columns_with_inf': inf_cols,
        'basic_stats': stats,
    }

    with open(report_path, 'w', encoding='utf-8') as f:
        json.dump(info, f, indent=2, default=str)

    return info
