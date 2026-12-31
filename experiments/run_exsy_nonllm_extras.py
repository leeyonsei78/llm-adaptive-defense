#!/usr/bin/env python3
"""EXSY non-LLM reviewer-defense extras: exposure-window verification + CSIC-2010 by HTTP method.

Pure-Python, CPU-only, no GPU, no Ollama/LLM calls, no Docker. Standard library only for the
`window` experiment; the `csic` experiment additionally reads the pinned CSIC-2010 parquet with
pandas + pyarrow, and reuses `agent_lab/csic_detect.py` (rule_signature) unchanged.

Experiments
-----------
window  Verifies the manuscript's asynchronous exposure-window model

            breaches <= floor(L * RPS) + 1

        where the first request arrives at t = 0, request i arrives at t = i / RPS, and the
        policy patch lands at t = L (a request arriving exactly at t = L is counted before the
        patch: t_i <= L).  Two checks are run over a fixed (L, RPS) grid:
          1. deterministic fixed-rate schedule, exact rational arithmetic: the count must equal
             floor(L * RPS) + 1 in every cell (boundary violation rate must be 0);
          2. seeded stochastic arrivals: Poisson (one anchor request at t = 0 plus Poisson(L*RPS)
             arrivals in (0, L]) and a two-state Markov-modulated Poisson "bursty" process whose
             stationary mean rate equals RPS.

        Outputs predicted vs simulated breach counts, mean/max/p95 error, and exceedance rates.

csic    Static signature baseline (`agent_lab.csic_detect.rule_signature`) on the CSIC-2010
        test split, scored separately for GET, POST, Combined (GET+POST), plus PUT / OTHER
        (body-only rows) / All methods.  Fixes the manuscript's GET-only 50+50 scope limitation.
        Raw CSIC-2010 files are never committed or bundled: if absent they are fetched from the
        pinned Hugging Face revision recorded in `evidence/csic2010/SOURCE.md` (SHA-256 checked),
        or the run reports `dataset_missing` with the exact download instruction.

Usage
-----
  python experiments/run_exsy_nonllm_extras.py --profile smoke --out /tmp/exsy_nonllm_smoke
  python experiments/run_exsy_nonllm_extras.py --profile full  --out research/exsy_nonllm_runs/full
  python experiments/run_exsy_nonllm_extras.py --profile full --experiments window
  python experiments/run_exsy_nonllm_extras.py --profile full --experiments csic --csic-dir research/csic2010

Outputs (in --out)
------------------
  exsy_nonllm_raw.json             full record incl. wall-clock timings, argv, git state
  exsy_nonllm_deterministic.json   same results WITHOUT wall-clock timings (byte-stable per state)
  exsy_nonllm_report.md            clean Markdown tables for paper/rebuttal (no timings)
  SHA256SUMS_exsy_nonllm.txt       SHA-256 of exsy_nonllm_deterministic.json + exsy_nonllm_report.md
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import platform
import random
import re
import subprocess
import sys
import tempfile
import time
import urllib.request
from datetime import datetime, timedelta, timezone
from fractions import Fraction
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

KST = timezone(timedelta(hours=9))
SCHEMA_RAW = 'exsy-nonllm-extras/1'
SCHEMA_DET = 'exsy-nonllm-extras-deterministic/1'

# --------------------------------------------------------------------------- grids / config
# Decimal strings -> parsed as exact Fractions for the deterministic check.
L_GRID_S = ['0.05', '0.2', '0.5', '1', '2', '5', '10', '30']
RPS_GRID_S = ['0.5', '1', '2', '5', '10', '20']
PROFILE_TRIALS = {'smoke': 20, 'full': 500}

# Two-state Markov-modulated Poisson process (bursty arrival model).
#   quiet rate = 0.25 * RPS, burst rate = 4 * RPS
#   quiet -> burst rate alpha = 2.0 /s
#   stationary burst fraction pi_b = (1 - 0.25) / (4 - 0.25) = 0.2
#   burst -> quiet rate beta = alpha * (1 - pi_b) / pi_b = 8.0 /s
#   stationary mean rate = 0.8 * 0.25 RPS + 0.2 * 4 RPS = 1.0 * RPS
BURST_QUIET_MULT = 0.25
BURST_HOT_MULT = 4.0
BURST_ALPHA = 2.0
BURST_PI_HOT = (1.0 - BURST_QUIET_MULT) / (BURST_HOT_MULT - BURST_QUIET_MULT)  # 0.2
BURST_BETA = BURST_ALPHA * (1.0 - BURST_PI_HOT) / BURST_PI_HOT                   # 8.0

# --------------------------------------------------------------------------- CSIC-2010 source
# Mirrors evidence/csic2010/fetch_csic2010.py (that script downloads on import, so its
# constants are duplicated here rather than imported).  Source: evidence/csic2010/SOURCE.md.
CSIC_REPO = 'bridge4/CSIC2010_dataset_classification'
CSIC_REVISION = '562d5c1342f6e7b7d52af3a60dd56ca01cd1d062'
CSIC_FILES = {
    'test.parquet': ('data/test-00000-of-00001.parquet', 2158123,
                     '7ec0ffb4067f39ac5752939a54febefe103f1ab4ab54d6fb7c269db5034ee1ac'),
    'train.parquet': ('data/train-00000-of-00001.parquet', 5041917,
                      '05773c6c8108dba9c0ec551cb2e9f9abdacec34049224a27a345136ee73c3fee'),
}
CSIC_METHOD_RE = re.compile(r'^(GET|POST|PUT|HEAD|DELETE|OPTIONS|PATCH) ')
CSIC_CL_RE = re.compile(r'Content-Length:\s*(\d+)(?:\\n|\r?\n)')

CSIC_GROUPS = [
    ('GET', lambda m: m == 'GET'),
    ('POST', lambda m: m == 'POST'),
    ('Combined (GET+POST)', lambda m: m in ('GET', 'POST')),
    ('PUT', lambda m: m == 'PUT'),
    ('OTHER (no method prefix)', lambda m: m == 'OTHER'),
    ('All methods', lambda m: True),
]


# --------------------------------------------------------------------------- helpers
def _write_text(path: Path, text: str) -> None:
    """Write UTF-8 with LF newlines so the SHA-256 is identical on Windows and Linux."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, 'w', encoding='utf-8', newline='\n') as f:
        f.write(text)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def _derive_seed(master: int, *parts) -> int:
    """Stable 64-bit seed from the master seed and cell identifiers (no Python hash())."""
    key = '|'.join([str(master)] + [str(p) for p in parts]).encode('utf-8')
    return int.from_bytes(hashlib.sha256(key).digest()[:8], 'big')


def _nearest_rank(values, q: float):
    s = sorted(values)
    if not s:
        return None
    k = max(1, math.ceil(q * len(s)))
    return s[k - 1]


def _git(args):
    try:
        r = subprocess.run(['git', '-C', str(ROOT), *args], capture_output=True, text=True,
                           timeout=20)
        return r.stdout.strip() if r.returncode == 0 else None
    except Exception:  # noqa: BLE001
        return None


def _git_info():
    return {
        'git_commit': _git(['rev-parse', 'HEAD']),
        'git_branch': _git(['rev-parse', '--abbrev-ref', 'HEAD']),
        'git_dirty': bool(_git(['status', '--porcelain'])),
    }


def _base_provenance(seed: int, profile: str) -> dict:
    """Provenance kept in the deterministic summary (no wall-clock fields)."""
    return {
        'git_commit': _git(['rev-parse', 'HEAD']),
        'python': platform.python_version(),
        'platform': platform.platform(),
        'cpu_count': os.cpu_count(),
        'seed': seed,
        'profile': profile,
    }


# --------------------------------------------------------------------------- window experiment
def predicted_breaches(l_s: str, rps_s: str) -> int:
    """Exact floor(L * RPS) + 1 using rational arithmetic (L, RPS as decimal strings)."""
    return math.floor(Fraction(l_s) * Fraction(rps_s)) + 1


def deterministic_breaches(l_s: str, rps_s: str) -> int:
    """Enumerate the fixed-rate schedule t_i = i / RPS (first request at i = 0) and count
    requests arriving at or before the patch time L (t_i <= L), in exact arithmetic."""
    L = Fraction(l_s)
    RPS = Fraction(rps_s)
    i = 0
    while Fraction(i, 1) / RPS <= L:
        i += 1
    return i


def _poisson_draw(rng: random.Random, lam: float) -> int:
    """Exact Poisson(lam) draw from the seeded Mersenne Twister (Knuth for small lam,
    inter-arrival counting for large lam)."""
    if lam <= 0.0:
        return 0
    if lam < 30.0:
        limit = math.exp(-lam)
        k = 0
        p = 1.0
        while True:
            k += 1
            p *= rng.random()
            if p <= limit:
                return k - 1
    t = 0.0
    n = 0
    while True:
        t += rng.expovariate(lam)
        if t > 1.0:
            return n
        n += 1


def sim_poisson(rng: random.Random, l_float: float, rps: float) -> int:
    """Anchor request at t = 0 plus Poisson(L*RPS) arrivals in (0, L]."""
    return 1 + _poisson_draw(rng, l_float * rps)


def sim_bursty(rng: random.Random, l_float: float, rps: float) -> int:
    """Anchor request at t = 0 plus arrivals of a two-state MMPP in (0, L].
    At t = 0 the modulating state is drawn from its stationary distribution."""
    quiet_rate = BURST_QUIET_MULT * rps
    hot_rate = BURST_HOT_MULT * rps
    state_hot = 1 if rng.random() < BURST_PI_HOT else 0
    t = 0.0
    arrivals = 0
    while True:
        rate = hot_rate if state_hot else quiet_rate
        trans = BURST_BETA if state_hot else BURST_ALPHA
        t += rng.expovariate(rate + trans)
        if t > l_float:          # arrival exactly at t = L is counted (inclusive)
            break
        if rng.random() < rate / (rate + trans):
            arrivals += 1
        else:
            state_hot = 1 - state_hot
    return 1 + arrivals


def _summarize(trials, pred: int) -> dict:
    errs = [v - pred for v in trials]
    abs_errs = [abs(e) for e in errs]
    n = len(trials)
    exceed = sum(1 for e in errs if e > 0)
    return {
        'trials': n,
        'mean_breaches': round(sum(trials) / n, 4),
        'min_breaches': min(trials),
        'max_breaches': max(trials),
        'p95_breaches': _nearest_rank(trials, 0.95),
        'mean_error': round(sum(errs) / n, 4),
        'mean_abs_error': round(sum(abs_errs) / n, 4),
        'max_abs_error': max(abs_errs),
        'p95_error': _nearest_rank(errs, 0.95),
        'p95_abs_error': _nearest_rank(abs_errs, 0.95),
        'exceed_count': exceed,
        'exceed_rate': round(exceed / n, 4),
    }


def run_window(seed: int, trials: int) -> dict:
    """Run deterministic + Poisson + bursty checks over the full (L, RPS) grid."""
    cells = []
    pooled = {'poisson': [], 'bursty': []}
    det_violations = 0
    det_exact = 0
    integer_boundary_cells = 0
    integer_boundary_pass = 0

    for l_s in L_GRID_S:
        for rps_s in RPS_GRID_S:
            l_frac = Fraction(l_s)
            r_frac = Fraction(rps_s)
            product = l_frac * r_frac
            pred = math.floor(product) + 1
            obs = deterministic_breaches(l_s, rps_s)
            err = obs - pred
            violation = obs > pred
            if violation:
                det_violations += 1
            if err == 0:
                det_exact += 1
            is_int_boundary = product.denominator == 1
            if is_int_boundary:
                integer_boundary_cells += 1
                if err == 0 and obs == pred:
                    integer_boundary_pass += 1

            l_float = float(l_s)
            rps = float(rps_s)
            rng_p = random.Random(_derive_seed(seed, 'poisson', l_s, rps_s))
            pois = [sim_poisson(rng_p, l_float, rps) for _ in range(trials)]
            rng_b = random.Random(_derive_seed(seed, 'bursty', l_s, rps_s))
            burst = [sim_bursty(rng_b, l_float, rps) for _ in range(trials)]
            pooled['poisson'].extend(v - pred for v in pois)
            pooled['bursty'].extend(v - pred for v in burst)

            cells.append({
                'L_s': l_s,
                'RPS': rps_s,
                'L_times_RPS': round(float(product), 6),
                'integer_boundary': is_int_boundary,
                'predicted': pred,
                'deterministic_breaches': obs,
                'deterministic_error': err,
                'boundary_violation': violation,
                'poisson': _summarize(pois, pred),
                'bursty': _summarize(burst, pred),
            })

    pooled_out = {}
    for name, errs in pooled.items():
        abs_errs = [abs(e) for e in errs]
        exceed = sum(1 for e in errs if e > 0)
        pooled_out[name] = {
            'trials': len(errs),
            'mean_error': round(sum(errs) / len(errs), 4),
            'mean_abs_error': round(sum(abs_errs) / len(abs_errs), 4),
            'max_abs_error': max(abs_errs),
            'p95_error': _nearest_rank(errs, 0.95),
            'p95_abs_error': _nearest_rank(abs_errs, 0.95),
            'exceed_count': exceed,
            'exceed_rate': round(exceed / len(errs), 4),
        }

    n_cells = len(cells)
    return {
        'config': {
            'formula': 'breaches = floor(L * RPS) + 1',
            'arrival_convention': 'first request at t=0 (i=0); request i arrives at t=i/RPS; '
                                  'the policy patch lands at t=L; t_i <= L is counted before the patch',
            'L_grid_s': L_GRID_S,
            'RPS_grid': RPS_GRID_S,
            'cells': n_cells,
            'trials_per_cell': trials,
            'seed': seed,
            'poisson_model': 'one anchor request at t=0 + Poisson(L*RPS) arrivals in (0, L]',
            'bursty_model': {
                'name': 'two-state Markov-modulated Poisson (MMPP)',
                'quiet_rate': f'{BURST_QUIET_MULT}*RPS',
                'burst_rate': f'{BURST_HOT_MULT}*RPS',
                'quiet_to_burst_per_s': BURST_ALPHA,
                'burst_to_quiet_per_s': BURST_BETA,
                'stationary_burst_fraction': round(BURST_PI_HOT, 4),
                'anchor_state_at_t0': 'stationary distribution of the modulating chain',
                'stationary_mean_rate': 'RPS',
            },
            'seed_derivation': 'sha256(str(seed)|model|L_s|RPS)[:8] big-endian -> random.Random',
        },
        'deterministic_summary': {
            'cells': n_cells,
            'boundary_violations': det_violations,
            'boundary_violation_rate': round(det_violations / n_cells, 4),
            'exact_matches': det_exact,
            'exact_match_rate': round(det_exact / n_cells, 4),
            'max_abs_error': max(abs(c['deterministic_error']) for c in cells),
            'integer_boundary_cells': integer_boundary_cells,
            'integer_boundary_cells_pass': integer_boundary_pass,
        },
        'pooled': pooled_out,
        'cells': cells,
    }


# --------------------------------------------------------------------------- CSIC-2010 experiment
def wilson(k: int, n: int, z: float = 1.959963984540054):
    """Wilson score 95% CI for k/n; None when n == 0."""
    if not n:
        return None
    p = k / n
    d = 1.0 + z * z / n
    centre = (p + z * z / (2.0 * n)) / d
    half = z * math.sqrt(p * (1.0 - p) / n + z * z / (4.0 * n * n)) / d
    return [round(max(0.0, centre - half), 4), round(min(1.0, centre + half), 4)]


def _prf(tp: int, fp: int, tn: int, fn: int) -> dict:
    n = tp + fp + tn + fn
    prec = tp / (tp + fp) if (tp + fp) else None
    rec = tp / (tp + fn) if (tp + fn) else None
    spec = tn / (tn + fp) if (tn + fp) else None
    f1 = (2 * prec * rec / (prec + rec)) if (prec is not None and rec is not None and (prec + rec) > 0) else (0.0 if (prec is not None and rec is not None) else None)
    acc = (tp + tn) / n if n else None
    bal = ((rec or 0.0) + (spec or 0.0)) / 2 if (rec is not None and spec is not None) else None
    return {
        'n': n, 'attacks': tp + fn, 'normal': tn + fp,
        'tp': tp, 'fp': fp, 'tn': tn, 'fn': fn,
        'precision': None if prec is None else round(prec, 4),
        'precision_ci': wilson(tp, tp + fp),
        'recall': None if rec is None else round(rec, 4),
        'recall_ci': wilson(tp, tp + fn),
        'f1': None if f1 is None else round(f1, 4),
        'specificity': None if spec is None else round(spec, 4),
        'specificity_ci': wilson(tn, tn + fp),
        'accuracy': None if acc is None else round(acc, 4),
        'balanced_accuracy': None if bal is None else round(bal, 4),
    }


def _csic_download_instruction(csic_dir: Path, name: str, url: str) -> str:
    return (
        f'Run: python evidence/csic2010/fetch_csic2010.py "{csic_dir}"  '
        f'(or download {url} to {csic_dir / name} and verify SHA-256 '
        f'{CSIC_FILES[name][2]}, {CSIC_FILES[name][1]} bytes).'
    )


def ensure_csic_file(csic_dir: Path, name: str, allow_fetch: bool, timeout: int = 120) -> dict:
    """Return the verified CSIC-2010 parquet path, downloading the pinned revision if needed."""
    path_in_repo, size, sha = CSIC_FILES[name]
    dest = csic_dir / name
    url = f'https://huggingface.co/datasets/{CSIC_REPO}/resolve/{CSIC_REVISION}/{path_in_repo}'
    rec = {'file': name, 'path': str(dest), 'expected_bytes': size, 'expected_sha256': sha,
           'url': url}
    if dest.exists():
        got = _sha256_file(dest)
        if got == sha and dest.stat().st_size == size:
            rec.update(status='cached', sha256=got, bytes=dest.stat().st_size)
            return rec
        rec['local_sha256'] = got
        rec['local_bytes'] = dest.stat().st_size
        if not allow_fetch:
            rec.update(status='dataset_missing',
                       reason='local file hash/size mismatch and --no-fetch is set',
                       instruction=_csic_download_instruction(csic_dir, name, url))
            return rec
    if not allow_fetch:
        rec.update(status='dataset_missing', reason='file absent and --no-fetch is set',
                   instruction=_csic_download_instruction(csic_dir, name, url))
        return rec
    try:
        req = urllib.request.Request(url, headers={'User-Agent': 'exsy-nonllm-extras/1.0'})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = r.read()
        got = hashlib.sha256(data).hexdigest()
        if got != sha or len(data) != size:
            rec.update(status='dataset_missing',
                       reason=f'downloaded file failed verification: sha256={got} bytes={len(data)}',
                       instruction=_csic_download_instruction(csic_dir, name, url))
            return rec
        csic_dir.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=str(csic_dir), suffix='.part')
        with os.fdopen(fd, 'wb') as f:
            f.write(data)
        os.replace(tmp, dest)
        rec.update(status='downloaded', sha256=got, bytes=len(data))
        return rec
    except Exception as e:  # noqa: BLE001
        rec.update(status='dataset_missing',
                   reason=f'download_failed: {type(e).__name__}: {str(e)[:200]}',
                   instruction=_csic_download_instruction(csic_dir, name, url))
        return rec


def _truncation_stats(rows) -> dict:
    """How many POST/PUT rows carry a body shorter than their declared Content-Length."""
    out = {}
    for method in ('POST', 'PUT'):
        total = with_cl = short = 0
        for req, m in rows:
            if m != method:
                continue
            total += 1
            hit = CSIC_CL_RE.search(req)
            if not hit:
                continue
            with_cl += 1
            declared = int(hit.group(1))
            body_bytes = len(req[hit.end():].encode('utf-8'))
            if body_bytes < declared:
                short += 1
        out[method] = {
            'rows': total,
            'with_content_length': with_cl,
            'body_shorter_than_declared': short,
            'truncated_fraction_of_with_content_length': round(short / with_cl, 4) if with_cl else None,
        }
    return out


def run_csic(csic_dir: Path, split: str, allow_fetch: bool) -> dict:
    """Score agent_lab.csic_detect.rule_signature on the CSIC-2010 split by HTTP method."""
    name = f'{split}.parquet'
    rec = {
        'dataset': 'HTTP Dataset CSIC 2010 (mirror bridge4/CSIC2010_dataset_classification)',
        'mirror_revision': CSIC_REVISION,
        'split': split,
        'detector': 'agent_lab.csic_detect.rule_signature (fixed regex signatures, unchanged)',
        'groups': {},
    }
    file_rec = ensure_csic_file(Path(csic_dir), name, allow_fetch)
    rec['file'] = file_rec
    if file_rec['status'] == 'dataset_missing':
        rec['status'] = 'dataset_missing'
        rec['reason'] = file_rec.get('reason', '')
        rec['download_instruction'] = file_rec.get('instruction')
        return rec

    try:
        import pandas as pd  # noqa: F401
    except Exception as e:  # noqa: BLE001
        rec['status'] = 'dependency_missing'
        rec['reason'] = f'pandas import failed: {type(e).__name__}: {str(e)[:200]}'
        rec['instruction'] = 'pip install pandas pyarrow'
        return rec
    try:
        df = pd.read_parquet(file_rec['path'], columns=['requests', 'label'])
    except Exception as e:  # noqa: BLE001
        rec['status'] = 'dependency_missing'
        rec['reason'] = f'parquet read failed: {type(e).__name__}: {str(e)[:200]}'
        rec['instruction'] = 'pip install pandas pyarrow'
        return rec

    try:
        from agent_lab import csic_detect as cd
    except Exception as e:  # noqa: BLE001
        rec['status'] = 'dependency_missing'
        rec['reason'] = f'agent_lab.csic_detect import failed: {type(e).__name__}: {str(e)[:200]}'
        return rec

    requests = [str(x) for x in df['requests'].tolist()]
    labels = [int(x) for x in df['label'].tolist()]
    methods = []
    for req in requests:
        hit = CSIC_METHOD_RE.match(req)
        methods.append(hit.group(1) if hit else 'OTHER')
    preds = [bool(cd.rule_signature(req)) for req in requests]
    rows = list(zip(requests, methods, labels, preds))

    rec['status'] = 'ok'
    rec['rows'] = len(rows)
    rec['label_counts'] = {'normal_0': sum(1 for y in labels if y == 0),
                           'anomalous_1': sum(1 for y in labels if y == 1)}
    rec['method_counts'] = {m: sum(1 for x in methods if x == m) for m in sorted(set(methods))}
    rec['post_body_check'] = _truncation_stats([(r, m) for r, m, _, _ in rows])
    rec['post_body_check']['note'] = (
        'Mirror caveat recorded in evidence/csic2010/SOURCE.md: POST/PUT bodies are partially '
        'truncated (body shorter than declared Content-Length) in the test split. The rule is '
        'still scored on every row as stored; no request text is altered.')

    for label, pred_fn in CSIC_GROUPS:
        tp = fp = tn = fn = 0
        for _req, m, y, p in rows:
            if not pred_fn(m):
                continue
            if y == 1 and p:
                tp += 1
            elif y == 1 and not p:
                fn += 1
            elif y == 0 and p:
                fp += 1
            else:
                tn += 1
        rec['groups'][label] = _prf(tp, fp, tn, fn)
    return rec


# --------------------------------------------------------------------------- report
def _fmt_ci(pair):
    if not pair:
        return 'n/a'
    return f'[{pair[0]:.3f}, {pair[1]:.3f}]'


def _fmt(x, digits=3):
    if x is None:
        return 'n/a'
    if isinstance(x, float):
        return f'{x:.{digits}f}'
    return str(x)


def build_report(det: dict) -> str:
    prov = det['provenance']
    lines = []
    a = lines.append
    a('# EXSY non-LLM extras — reproducibility report')
    a('')
    a('Deterministic, CPU-only summary generated by `experiments/run_exsy_nonllm_extras.py` '
      '(no LLM calls). Wall-clock timings are excluded from this report and from '
      '`exsy_nonllm_deterministic.json`; they are recorded in `exsy_nonllm_raw.json`.')
    a('')
    a('## Provenance')
    a('')
    a('| Field | Value |')
    a('|---|---|')
    for key in ('git_commit', 'python', 'platform', 'cpu_count', 'seed', 'profile'):
        a(f'| {key} | {prov.get(key)} |')
    a('')

    win = det.get('window')
    if win:
        cfg = win['config']
        ds = win['deterministic_summary']
        a('## 1. Exposure-window model verification')
        a('')
        a('Model: `breaches = floor(L * RPS) + 1`. First request arrives at `t = 0` (i = 0); '
          'request i arrives at `t = i / RPS`; the policy patch lands at `t = L`; a request '
          'arriving exactly at `t = L` is counted before the patch (`t_i <= L`).')
        a('')
        a(f"- Grid: L in {cfg['L_grid_s']} s; RPS in {cfg['RPS_grid']} req/s -> {cfg['cells']} cells.")
        a(f"- Seeds: master seed {cfg['seed']}, derived per cell by `{cfg['seed_derivation']}`; "
          f"{cfg['trials_per_cell']} trials per cell per stochastic model.")
        a(f"- Poisson: {cfg['poisson_model']}.")
        bm = cfg['bursty_model']
        a(f"- Bursty: {bm['name']} — quiet rate {bm['quiet_rate']}, burst rate {bm['burst_rate']}, "
          f"quiet->burst {bm['quiet_to_burst_per_s']}/s, burst->quiet {bm['burst_to_quiet_per_s']}/s, "
          f"stationary burst fraction {bm['stationary_burst_fraction']}, stationary mean rate RPS.")
        a('')
        a('### 1.1 Deterministic fixed-rate schedule (exact boundary check)')
        a('')
        a('Exact rational arithmetic; a boundary violation is `observed > floor(L*RPS)+1`.')
        a('')
        a('| L (s) | RPS | L x RPS | Predicted | Deterministic breaches | Error | Boundary violation |')
        a('|---:|---:|---:|---:|---:|---:|:---:|')
        for c in win['cells']:
            derr = c['deterministic_error']
            derr_s = '0' if derr == 0 else f'{derr:+d}'
            a(f"| {c['L_s']} | {c['RPS']} | {c['L_times_RPS']:g} | {c['predicted']} | "
              f"{c['deterministic_breaches']} | {derr_s} | "
              f"{'YES' if c['boundary_violation'] else 'no'} |")
        a('')
        a('| Deterministic summary | Value |')
        a('|---|---:|')
        a(f"| Cells | {ds['cells']} |")
        a(f"| Boundary violations | {ds['boundary_violations']} |")
        a(f"| Boundary violation rate | {ds['boundary_violation_rate']:.4f} |")
        a(f"| Exact matches | {ds['exact_matches']}/{ds['cells']} ({ds['exact_match_rate']:.4f}) |")
        a(f"| Max absolute error | {ds['max_abs_error']} |")
        a(f"| Integer-boundary cells (L x RPS integer, tie at t = L) | "
          f"{ds['integer_boundary_cells_pass']}/{ds['integer_boundary_cells']} pass inclusive tie |")
        a('')
        a('At the integer-boundary cells the request `i = L * RPS` arrives exactly at `t = L`; '
          'counting it (`t_i <= L`) is what yields the `+1` in `floor(L*RPS) + 1`. A strict '
          'boundary (`t_i < L`) would under-count those cells by one.')
        a('')
        a('### 1.2 Stochastic arrival processes')
        a('')
        a('Per cell: predicted `floor(L*RPS)+1` vs simulated breaches. Error = breaches - predicted; '
          'p95 is nearest-rank over trials; exceed% = share of trials with breaches > predicted.')
        a('')
        a('| L (s) | RPS | Predicted | Poisson mean | Poisson mean err | Poisson max |err| | '
          'Poisson p95 |err| | Poisson exceed% | Bursty mean | Bursty mean err | Bursty max |err| | '
          'Bursty p95 |err| | Bursty exceed% |')
        a('|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|')
        for c in win['cells']:
            p = c['poisson']
            b = c['bursty']
            a(f"| {c['L_s']} | {c['RPS']} | {c['predicted']} | {p['mean_breaches']:.2f} | "
              f"{p['mean_error']:+.3f} | {p['max_abs_error']} | {p['p95_abs_error']} | "
              f"{100 * p['exceed_rate']:.1f}% | {b['mean_breaches']:.2f} | {b['mean_error']:+.3f} | "
              f"{b['max_abs_error']} | {b['p95_abs_error']} | {100 * b['exceed_rate']:.1f}% |")
        a('')
        a('Pooled across all cells and trials:')
        a('')
        a('| Arrival model | Trials | Mean error | Mean |err| | Max |err| | p95 |err| | Exceed rate |')
        a('|---|---:|---:|---:|---:|---:|---:|')
        for name, key in (('Poisson', 'poisson'), ('Bursty (MMPP)', 'bursty')):
            q = win['pooled'][key]
            a(f"| {name} | {q['trials']} | {q['mean_error']:+.4f} | {q['mean_abs_error']:.4f} | "
              f"{q['max_abs_error']} | {q['p95_abs_error']} | {q['exceed_rate']:.4f} |")
        a('')
        a('Reading: the formula is exact for deterministic fixed-rate arrivals (0 boundary '
          'violations). Under Poisson arrivals the mean breach count is `L*RPS + 1`, so the mean '
          'error against `floor(L*RPS)+1` is the fractional part of `L*RPS` and breach counts '
          'exceed the prediction in a substantial share of trials. The bursty MMPP produces '
          'heavier tails (larger mean and maximum absolute errors) at a similar exceedance share. '
          'The formula is therefore a deterministic worst-case boundary for constant-rate '
          'arrivals, not a stochastic upper bound.')
        a('')

    csic = det.get('csic')
    if csic:
        a('## 2. CSIC-2010 static baseline — GET vs POST vs Combined')
        a('')
        a(f"- Status: `{csic['status']}`")
        a(f"- Dataset: {csic.get('dataset')} at revision `{csic.get('mirror_revision')}`, "
          f"split `{csic.get('split')}`")
        a(f"- Detector: {csic.get('detector')}")
        f = csic.get('file', {})
        if f.get('status') in ('cached', 'downloaded'):
            a(f"- File: `{f.get('file')}` ({f.get('bytes')} bytes, SHA-256 `{f.get('sha256')}`, "
              f"{f.get('status')}; URL `{f.get('url')}`)")
        if csic['status'] == 'ok':
            a(f"- Rows: {csic['rows']} ({csic['label_counts']['normal_0']} normal, "
              f"{csic['label_counts']['anomalous_1']} anomalous); methods: {csic['method_counts']}")
            a('')
            a('TP = attack flagged; FP = normal flagged; TN = normal passed; FN = attack missed. '
              'Wilson 95% CIs are shown in brackets. `Combined (GET+POST)` is the primary combined '
              'scope; PUT/OTHER/All are auxiliary breakdowns.')
            a('')
            a('| Scope | N | Attacks | Normal | TP | FP | TN | FN | Precision [95% CI] | '
              'Recall [95% CI] | F1 | Specificity [95% CI] |')
            a('|---|---:|---:|---:|---:|---:|---:|---:|---|---|---:|---|')
            for label, _ in CSIC_GROUPS:
                g = csic['groups'][label]
                a(f"| {label} | {g['n']} | {g['attacks']} | {g['normal']} | {g['tp']} | {g['fp']} | "
                  f"{g['tn']} | {g['fn']} | {_fmt(g['precision'])} {_fmt_ci(g['precision_ci'])} | "
                  f"{_fmt(g['recall'])} {_fmt_ci(g['recall_ci'])} | {_fmt(g['f1'])} | "
                  f"{_fmt(g['specificity'])} {_fmt_ci(g['specificity_ci'])} |")
            a('')
            pb = csic['post_body_check']
            post_p = pb['POST']
            put_p = pb['PUT']
            a('Scope note: the whole test split is scored (no sampling); the manuscript\'s GET-only '
              '50+50 sample is replaced here by full-split GET and POST counts with tight Wilson CIs.')
            a('')
            a('Mirror caveat (unchanged data): POST bodies are partially truncated in this mirror — '
              f"{post_p['body_shorter_than_declared']}/{post_p['with_content_length']} POST rows with a "
              f"Content-Length ({_fmt(post_p['truncated_fraction_of_with_content_length'])}) carry a body "
              f"shorter than declared; PUT {put_p['body_shorter_than_declared']}/"
              f"{put_p['with_content_length']}. Even so, the unchanged signature rule scores on POST as "
              'stored: POST attacks, previously excluded by the GET-only scope, are now evaluated, '
              f"growing the combined attack base from {csic['groups']['GET']['attacks']} (GET) to "
              f"{csic['groups']['Combined (GET+POST)']['attacks']} (GET+POST). No request text was "
              'altered and no labels were changed.')
            a('')
        else:
            a('')
            a(f"**Result: `{csic['status']}`.** {csic.get('reason', '')}".rstrip())
            a('')
            if csic.get('download_instruction'):
                a('Exact download instruction:')
                a('')
                a('```')
                a(csic['download_instruction'])
                a('```')
            if csic.get('instruction'):
                a('')
                a(f"Install instruction: `{csic['instruction']}`")
            a('')
            a('The window experiment is unaffected; re-run with `--experiments csic` once the '
              'dataset is available.')
            a('')
    return '\n'.join(lines) + '\n'


# --------------------------------------------------------------------------- main
def main() -> int:
    try:
        sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    except Exception:  # noqa: BLE001
        pass

    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--profile', choices=('smoke', 'full'), default='smoke')
    ap.add_argument('--out', default=None,
                    help='output directory (default: research/exsy_nonllm_runs/<UTC stamp>)')
    ap.add_argument('--experiments', default='window,csic',
                    help='comma-separated subset of: window,csic')
    ap.add_argument('--csic-dir', default=None,
                    help='cache directory for CSIC-2010 parquet files '
                         '(default: research/csic2010, gitignored)')
    ap.add_argument('--seed', type=int, default=20261231)
    ap.add_argument('--trials', type=int, default=None,
                    help='override stochastic trials per cell (default: smoke=20, full=500)')
    ap.add_argument('--no-fetch', action='store_true',
                    help='do not download CSIC-2010 if absent; report dataset_missing instead')
    ap.add_argument('--csic-split', choices=('test', 'train'), default='test')
    args = ap.parse_args()

    exps = [e.strip() for e in args.experiments.split(',') if e.strip()]
    unknown = [e for e in exps if e not in ('window', 'csic')]
    if unknown or not exps:
        ap.error('--experiments must be a comma-separated subset of: window,csic')
    trials = args.trials if args.trials is not None else PROFILE_TRIALS[args.profile]
    if trials < 1:
        ap.error('--trials must be >= 1')

    started = datetime.now(KST)
    t0 = time.perf_counter()
    out_dir = Path(args.out) if args.out else (
        ROOT / 'research' / 'exsy_nonllm_runs' / datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ'))
    out_dir.mkdir(parents=True, exist_ok=True)
    csic_dir = Path(args.csic_dir) if args.csic_dir else ROOT / 'research' / 'csic2010'

    det = {
        'schema': SCHEMA_DET,
        'provenance': _base_provenance(args.seed, args.profile),
    }
    timings = {}

    if 'window' in exps:
        tw = time.perf_counter()
        print(f'[window] profile={args.profile} trials/cell={trials} seed={args.seed} ...', flush=True)
        det['window'] = run_window(args.seed, trials)
        timings['window_seconds'] = round(time.perf_counter() - tw, 3)
        ds = det['window']['deterministic_summary']
        pq = det['window']['pooled']['poisson']
        bq = det['window']['pooled']['bursty']
        print(f"[window] deterministic: violations={ds['boundary_violations']}/{ds['cells']} "
              f"exact={ds['exact_matches']}/{ds['cells']} "
              f"integer_boundary={ds['integer_boundary_cells_pass']}/{ds['integer_boundary_cells']}")
        print(f"[window] poisson: mean_err={pq['mean_error']:+.4f} mean_abs={pq['mean_abs_error']:.4f} "
              f"max_abs={pq['max_abs_error']} p95_abs={pq['p95_abs_error']} "
              f"exceed={pq['exceed_rate']:.4f}")
        print(f"[window] bursty : mean_err={bq['mean_error']:+.4f} mean_abs={bq['mean_abs_error']:.4f} "
              f"max_abs={bq['max_abs_error']} p95_abs={bq['p95_abs_error']} "
              f"exceed={bq['exceed_rate']:.4f}", flush=True)

    if 'csic' in exps:
        tc = time.perf_counter()
        print(f'[csic] split={args.csic_split} cache={csic_dir} fetch={not args.no_fetch} ...', flush=True)
        det['csic'] = run_csic(csic_dir, args.csic_split, allow_fetch=not args.no_fetch)
        timings['csic_seconds'] = round(time.perf_counter() - tc, 3)
        c = det['csic']
        print(f"[csic] status={c['status']}")
        if c['status'] == 'ok':
            for label in ('GET', 'POST', 'Combined (GET+POST)'):
                g = c['groups'][label]
                print(f"[csic] {label}: TP={g['tp']} FP={g['fp']} TN={g['tn']} FN={g['fn']} "
                      f"prec={g['precision']} rec={g['recall']} f1={g['f1']} spec={g['specificity']}")
        else:
            print(f"[csic] {c.get('reason', '')}")
            if c.get('download_instruction'):
                print(f"[csic] {c['download_instruction']}")
        print('', flush=True)

    finished = datetime.now(KST)
    duration = round(time.perf_counter() - t0, 3)

    # deterministic summary + report (no wall-clock fields -> byte-stable per repo/dataset state)
    det_text = json.dumps(det, ensure_ascii=False, indent=2) + '\n'
    report_text = build_report(det)
    det_path = out_dir / 'exsy_nonllm_deterministic.json'
    report_path = out_dir / 'exsy_nonllm_report.md'
    _write_text(det_path, det_text)
    _write_text(report_path, report_text)

    sha_det = _sha256_file(det_path)
    sha_report = _sha256_file(report_path)
    sums_lines = [f'{sha_det}  {det_path.name}', f'{sha_report}  {report_path.name}']
    sums_path = out_dir / 'SHA256SUMS_exsy_nonllm.txt'
    _write_text(sums_path, '\n'.join(sums_lines) + '\n')

    git = _git_info()
    raw = {
        'schema': SCHEMA_RAW,
        'meta': {
            'started_kst': started.isoformat(timespec='seconds'),
            'finished_kst': finished.isoformat(timespec='seconds'),
            'started_utc': started.astimezone(timezone.utc).isoformat(timespec='seconds'),
            'finished_utc': finished.astimezone(timezone.utc).isoformat(timespec='seconds'),
            'duration_seconds': duration,
            'python': platform.python_version(),
            'python_full': sys.version.replace('\n', ' '),
            'platform': platform.platform(),
            'machine': platform.machine(),
            'cpu_count': os.cpu_count(),
            'seed': args.seed,
            'profile': args.profile,
            'trials_per_cell': trials,
            'experiments': exps,
            'csic_dir': str(csic_dir),
            'csic_split': args.csic_split,
            'no_fetch': args.no_fetch,
            'argv': sys.argv,
            'script_sha256': _sha256_file(Path(__file__).resolve()),
            'git_commit': git['git_commit'],
            'git_branch': git['git_branch'],
            'git_dirty': git['git_dirty'],
            'timings_seconds': timings,
            'outputs': {
                'exsy_nonllm_deterministic.json': sha_det,
                'exsy_nonllm_report.md': sha_report,
            },
        },
        'results': det,
    }
    raw_path = out_dir / 'exsy_nonllm_raw.json'
    _write_text(raw_path, json.dumps(raw, ensure_ascii=False, indent=2) + '\n')

    print(f'[out] {out_dir}')
    print(f'[hash] {sha_det}  exsy_nonllm_deterministic.json')
    print(f'[hash] {sha_report}  exsy_nonllm_report.md')
    print(f'[done] {duration}s')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
