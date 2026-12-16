# CSIC-2010 data used in §5.5 / Table 15 (not redistributed)

The parquet files are **not** included in this repository. They are a third-party mirror of the
HTTP Dataset CSIC 2010 (Torrano-Giménez, Pérez-Villegas, Álvarez, 2010), and the mirror's dataset
card states no licence. Use `fetch_csic2010.py` to download the exact files from a pinned revision
and verify them, then `count_csic2010.py` to check the counts below.

| Item | Value |
|---|---|
| Mirror | https://huggingface.co/datasets/bridge4/CSIC2010_dataset_classification |
| Revision (commit) | `562d5c1342f6e7b7d52af3a60dd56ca01cd1d062` (`refs/heads/main`, from `git ls-remote` on 2026-12-15) |
| Original dataset | https://www.tic.itefi.csic.es/dataset/ (as given in `research/csic2010/README.md`) |
| Files used in the experiment | `research/csic2010/test.parquet`, `research/csic2010/train.parquet` (downloaded 2026-11-26 23:51 KST, file mtime) |
| Licence on the mirror's dataset card | none stated (card at the revision above has only `dataset_info`/`configs` metadata) |

## Files

| Local name | Path in mirror | Bytes | SHA-256 (local file used in the experiment) | SHA-256 of mirror file at the revision |
|---|---|---|---|---|
| test.parquet | data/test-00000-of-00001.parquet | 2158123 | `7ec0ffb4067f39ac5752939a54febefe103f1ab4ab54d6fb7c269db5034ee1ac` | same (Hugging Face LFS oid, and re-downloaded with `fetch_csic2010.py` on 2026-12-15) |
| train.parquet | data/train-00000-of-00001.parquet | 5041917 | `05773c6c8108dba9c0ec551cb2e9f9abdacec34049224a27a345136ee73c3fee` | same |

The files used in the experiment are byte-identical to the mirror at the pinned revision.

## Counts (`count_csic2010.py`, run 2026-12-15 on the local files)

| File | Rows | Normal (label 0) | Anomalous (label 1) | GET-only rows | GET normal | GET anomalous |
|---|---|---|---|---|---|---|
| test.parquet | 18,538 | 10,800 | 7,738 | **12,971** | 8,411 | 4,560 |
| train.parquet | 43,254 | 25,200 | 18,054 | 30,117 | 19,589 | 10,528 |

Columns: `requests` (raw HTTP request text), `label`, `__index_level_0__`.
GET-only uses the same filter as `experiments/run_csic_detection.py`: `requests.str.startswith('GET ')`.
The experiment uses the test split, GET-only (the mirror truncates POST/PUT bodies).

## Reproduce

```
python evidence/csic2010/fetch_csic2010.py            # writes research/csic2010/{test,train}.parquet after hash check
python evidence/csic2010/count_csic2010.py            # needs pandas + pyarrow
```
