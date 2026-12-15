"""Count rows, labels and GET requests in the CSIC-2010 parquet files (read-only).

Usage: python count_csic2010.py [DIR]   (DIR defaults to research/csic2010 relative to the repo root)

The GET filter is the same as experiments/run_csic_detection.py (default GET-only scope):
    df[df.requests.str.startswith('GET ')]
Expected for test.parquet: 18,538 rows (10,800 normal / 7,738 anomalous); GET-only 12,971 rows.
"""
import hashlib
import sys
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[2]
d = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / 'research' / 'csic2010'
for name in ('test', 'train'):
    p = d / f'{name}.parquet'
    if not p.exists():
        print(f'{name}: {p} not found')
        continue
    data = p.read_bytes()
    df = pd.read_parquet(p)
    get = df[df.requests.str.startswith('GET ')]
    print(f'{name}.parquet  bytes={len(data)}  sha256={hashlib.sha256(data).hexdigest()}')
    print(f'  rows={len(df)}  columns={list(df.columns)}')
    print(f'  label counts (0=normal, 1=anomalous): {df.label.value_counts().sort_index().to_dict()}')
    print(f'  GET-only rows={len(get)}  label counts: {get.label.value_counts().sort_index().to_dict()}')
