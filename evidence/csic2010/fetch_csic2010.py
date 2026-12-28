"""Download the CSIC-2010 parquet files used in the paper from a pinned Hugging Face revision
and verify their SHA-256. Exits non-zero (and keeps nothing) if a hash does not match.

Usage: python fetch_csic2010.py [DEST_DIR]   (default: research/csic2010 relative to the repo root)
Standard library only.
"""
import hashlib
import os
import sys
import tempfile
import urllib.request
from pathlib import Path

REPO = 'bridge4/CSIC2010_dataset_classification'
REVISION = '562d5c1342f6e7b7d52af3a60dd56ca01cd1d062'  # refs/heads/main on 2026-12-15 (git ls-remote)
FILES = {
    # local name: (path in the dataset repo, size in bytes, sha256)
    'test.parquet': ('data/test-00000-of-00001.parquet', 2158123,
                     '7ec0ffb4067f39ac5752939a54febefe103f1ab4ab54d6fb7c269db5034ee1ac'),
    'train.parquet': ('data/train-00000-of-00001.parquet', 5041917,
                      '05773c6c8108dba9c0ec551cb2e9f9abdacec34049224a27a345136ee73c3fee'),
}

ROOT = Path(__file__).resolve().parents[2]
dest = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / 'research' / 'csic2010'
dest.mkdir(parents=True, exist_ok=True)
for name, (path, size, sha) in FILES.items():
    url = f'https://huggingface.co/datasets/{REPO}/resolve/{REVISION}/{path}'
    with urllib.request.urlopen(url, timeout=120) as r:
        data = r.read()
    got = hashlib.sha256(data).hexdigest()
    if got != sha or len(data) != size:
        sys.exit(f'MISMATCH {name}: got sha256={got} bytes={len(data)}; expected sha256={sha} bytes={size}. Nothing written.')
    fd, tmp = tempfile.mkstemp(dir=dest, suffix='.part')
    with os.fdopen(fd, 'wb') as f:
        f.write(data)
    os.replace(tmp, dest / name)
    print(f'OK {name}  {size} bytes  sha256 {got}  -> {dest / name}')
