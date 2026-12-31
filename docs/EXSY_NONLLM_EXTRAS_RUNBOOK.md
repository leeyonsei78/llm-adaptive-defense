# EXSY non-LLM extras — Windows PowerShell runbook

Branch: `exp/exsy-nonllm-extras` (branched from `paper/exsy-submission`; never modify
`paper/exsy-submission` or `main`). Repo on the laptop: `C:\work\llm-adaptive-defense`.

CPU-only, pure Python: no GPU, no Ollama/LLM calls, no Docker. The `window` experiment needs
only the standard library; the `csic` experiment needs `pandas` + `pyarrow` once, and downloads
the pinned CSIC-2010 `test.parquet` (2.1 MB, SHA-256 checked) into the gitignored
`research\csic2010\` cache. The raw dataset is never committed.

## 0. Open PowerShell

Press `Win + X`, choose **Terminal** (or **Windows PowerShell**).

## 1. Fetch and check out the branch

```powershell
cd C:\work\llm-adaptive-defense
git fetch origin
git checkout exp/exsy-nonllm-extras
git pull --ff-only origin exp/exsy-nonllm-extras
git status
```

Expected: `On branch exp/exsy-nonllm-extras`, up to date with `origin/exp/exsy-nonllm-extras`.

## 2. Virtual environment (existing `.venv` is fine)

```powershell
cd C:\work\llm-adaptive-defense
if (-not (Test-Path .\.venv\Scripts\python.exe)) { py -3 -m venv .venv }
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install pandas pyarrow
.\.venv\Scripts\python.exe -c "import pandas, pyarrow; print(pandas.__version__, pyarrow.__version__)"
```

If the existing `.venv` already prints a pandas and pyarrow version, continue to step 3.

## 3. Smoke run

```powershell
cd C:\work\llm-adaptive-defense
.\.venv\Scripts\python.exe experiments\run_exsy_nonllm_extras.py --profile smoke --out research\exsy_nonllm_runs\smoke
Get-Content research\exsy_nonllm_runs\smoke\SHA256SUMS_exsy_nonllm.txt
Get-Content research\exsy_nonllm_runs\smoke\exsy_nonllm_report.md -TotalCount 30
```

Expected on screen:

- `[window] deterministic: violations=0/48 exact=48/48 integer_boundary=35/35`
- `[csic] status=ok` and GET / POST / Combined TP/FP/TN/FN lines
- four files in `research\exsy_nonllm_runs\smoke\`: `exsy_nonllm_raw.json`,
  `exsy_nonllm_deterministic.json`, `exsy_nonllm_report.md`, `SHA256SUMS_exsy_nonllm.txt`

If the CSIC download is blocked, the run still completes: it prints `[csic] status=dataset_missing`
with the exact download instruction and the window results are still written.

## 4. Determinism check (smoke run repeated)

```powershell
cd C:\work\llm-adaptive-defense
.\.venv\Scripts\python.exe experiments\run_exsy_nonllm_extras.py --profile smoke --out research\exsy_nonllm_runs\smoke_rerun
$a = Get-FileHash research\exsy_nonllm_runs\smoke\exsy_nonllm_deterministic.json -Algorithm SHA256
$b = Get-FileHash research\exsy_nonllm_runs\smoke_rerun\exsy_nonllm_deterministic.json -Algorithm SHA256
if ($a.Hash -eq $b.Hash) { "DETERMINISTIC HASH MATCH: " + $a.Hash } else { "HASH MISMATCH: " + $a.Hash + " vs " + $b.Hash }
```

Expected: `DETERMINISTIC HASH MATCH: ...` (the report hash matches too; only `exsy_nonllm_raw.json`
differs, because it carries wall-clock timings).

## 5. Full run (500 trials per cell)

```powershell
cd C:\work\llm-adaptive-defense
.\.venv\Scripts\python.exe experiments\run_exsy_nonllm_extras.py --profile full --out research\exsy_nonllm_runs\full
Get-Content research\exsy_nonllm_runs\full\SHA256SUMS_exsy_nonllm.txt
Get-Content research\exsy_nonllm_runs\full\exsy_nonllm_report.md
```

Full run is a few seconds to a minute on a laptop CPU. It writes the same four files in
`research\exsy_nonllm_runs\full\`.

## 6. Commit and push the full results

```powershell
cd C:\work\llm-adaptive-defense
git status
git add research\exsy_nonllm_runs\full
git commit -m "results(exsy): full non-LLM extras run (window verification + CSIC GET/POST)"
git push origin exp/exsy-nonllm-extras
git log -1 --stat
```

Do **not** add `research\csic2010\` (raw parquet is gitignored and must stay uncommitted), the
`smoke` / `smoke_rerun` folders, or anything on `paper/exsy-submission`. Check `git status`
before committing: only `research/exsy_nonllm_runs/full/*` should be staged.

## Options (all optional)

| Flag | Meaning |
|---|---|
| `--profile smoke\|full` | smoke = 20 trials/cell, full = 500 trials/cell (default smoke) |
| `--out DIR` | output directory (default `research\exsy_nonllm_runs\<UTC stamp>`) |
| `--experiments window,csic` | run only one: `--experiments window` or `--experiments csic` |
| `--csic-dir DIR` | CSIC-2010 cache path (default `research\csic2010`, gitignored) |
| `--seed N` | master seed (default `20261231`) |
| `--trials N` | override trials per cell |
| `--no-fetch` | never download; report `dataset_missing` with the download instruction |
| `--csic-split test\|train` | CSIC split (default `test`, the split used in the manuscript) |

Manual CSIC download (if needed):

```powershell
cd C:\work\llm-adaptive-defense
.\.venv\Scripts\python.exe evidence\csic2010\fetch_csic2010.py
.\.venv\Scripts\python.exe experiments\run_exsy_nonllm_extras.py --profile full --out research\exsy_nonllm_runs\full
```

Source pin: `evidence/csic2010/SOURCE.md` — Hugging Face
`bridge4/CSIC2010_dataset_classification` at revision
`562d5c1342f6e7b7d52af3a60dd56ca01cd1d062`, `data/test-00000-of-00001.parquet`,
SHA-256 `7ec0ffb4067f39ac5752939a54febefe103f1ab4ab54d6fb7c269db5034ee1ac`.
