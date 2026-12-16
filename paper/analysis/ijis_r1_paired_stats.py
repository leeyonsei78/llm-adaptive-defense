"""IJIS r1: paired statistics recomputed from existing artifacts (no model calls).

1. CSIC-2010: applies the deterministic signature rule to the SAME balanced 50 + 50
   GET sample the LLMs judged (same balanced() and seed as experiments/run_csic_detection.py),
   then bounds the exact two-sided McNemar p over every overlap consistent with the stored
   aggregate LLM counts (per-request LLM verdicts were not stored).
2. Blind holdout (Table 13): exact McNemar bound for 17/18 vs 13/18 on the same 18 attacks.
3. Fisher exact (unpaired, for reference) for GPT-5 18/50 vs qwen 14/50.

Usage: python paper/analysis/ijis_r1_paired_stats.py research/csic2010/test.parquet
Requires the CSIC parquet (not redistributed; see research/csic2010/README.md).
"""
import json, math, sys, hashlib, importlib.util, os
import pandas as pd

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)
spec = importlib.util.spec_from_file_location('csic_detect', os.path.join(ROOT, 'agent_lab', 'csic_detect.py'))
cd = importlib.util.module_from_spec(spec); spec.loader.exec_module(cd)


def balanced(df, n, seed):  # identical to experiments/run_csic_detection.py
    half = n // 2
    atk = df[df.label == 1].sample(n=min(half, int((df.label == 1).sum())), random_state=seed)
    ben = df[df.label == 0].sample(n=min(half, int((df.label == 0).sum())), random_state=seed)
    return atk, ben


def mcnemar_exact(b, c):
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    return min(1.0, 2 * sum(math.comb(n, i) for i in range(k + 1)) / 2 ** n)


def mcnemar_bounds(x_a, x_b, n):
    """Range of exact McNemar p over all 2x2 tables with margins x_a, x_b on n paired items."""
    ps = []
    for both in range(max(0, x_a + x_b - n), min(x_a, x_b) + 1):
        ps.append(mcnemar_exact(x_a - both, x_b - both))
    return min(ps), max(ps)


def fisher_two_sided(a, n1, b, n2):
    from math import comb
    tot = a + b; N = n1 + n2
    def pr(x):
        return comb(n1, x) * comb(n2, tot - x) / comb(N, tot)
    p0 = pr(a)
    lo, hi = max(0, tot - n2), min(tot, n1)
    return min(1.0, sum(pr(x) for x in range(lo, hi + 1) if pr(x) <= p0 * (1 + 1e-9)))


def wilson(k, n, z=1.959963984540054):
    p = k / n; d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d; h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return round(max(0, c - h), 3), round(min(1, c + h), 3)


def main(parquet):
    out = {'parquet_sha256': hashlib.sha256(open(parquet, 'rb').read()).hexdigest()}
    df = pd.read_parquet(parquet)
    df = df[df.requests.str.startswith('GET ')].copy()
    seed = 20261126
    a500, b500 = balanced(df, 1000, seed)
    a50, b50 = balanced(df, 100, seed)
    out['llm_sample_is_subset_of_rule_sample'] = bool(set(a50.index) <= set(a500.index) and set(b50.index) <= set(b500.index))
    r500 = int(sum(cd.rule_signature(x) for x in a500.requests)); f500 = int(sum(cd.rule_signature(x) for x in b500.requests))
    r50 = int(sum(cd.rule_signature(x) for x in a50.requests)); f50 = int(sum(cd.rule_signature(x) for x in b50.requests))
    q = json.load(open(os.path.join(ROOT, 'research/csic_runs/20261126T150234-ollama/results.json')))['results']['llm']
    g = json.load(open(os.path.join(ROOT, 'research/csic_runs/20261126T151204-openai/results.json')))['results']['llm']
    qk, gk = q['attack_caught'][0], g['attack_caught'][0]
    out['csic'] = {
        'rule_500': [r500, 500], 'rule_500_fp': [f500, 500],
        'rule_same50': [r50, 50], 'rule_same50_fp': [f50, 50], 'rule_same50_ci': wilson(r50, 50),
        'qwen_same50': [qk, 50], 'gpt5_same50': [gk, 50],
        'mcnemar_qwen_vs_rule_p_range': mcnemar_bounds(qk, r50, 50),
        'mcnemar_gpt5_vs_rule_p_range': mcnemar_bounds(gk, r50, 50),
        'mcnemar_gpt5_vs_qwen_p_range': mcnemar_bounds(gk, qk, 50),
        'fisher_gpt5_vs_qwen_unpaired': round(fisher_two_sided(gk, 50, qk, 50), 3),
    }
    out['blind_holdout'] = {
        'mcnemar_llm17_vs_rule13_p_range': mcnemar_bounds(17, 13, 18),
        'mcnemar_gpt5_16_vs_rule13_p_range': mcnemar_bounds(16, 13, 18),
    }
    print(json.dumps(out, indent=2))


if __name__ == '__main__':
    main(sys.argv[1])
