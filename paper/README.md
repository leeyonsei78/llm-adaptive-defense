# Manuscript and artifact files (release tag artifact-v1)

| File | Content |
|---|---|
| `manuscript_r2.docx` | Manuscript (English) |
| `supplementary_r2.docx` | Supplementary material S1–S5 (English) |
| `manuscript_ko_r2.docx`, `supplementary_ko_r2.docx` | Korean versions of the same two documents |
| `figures/` | Figures 1–3 as placed in the manuscript; `make_fig3.py` redraws Fig. 3, `fig2_patch.py` documents the one label change in Fig. 2 |
| `analysis/paired_stats.py` | Recomputes the paired CSIC-2010 comparison (rule on the same 50 + 50 requests as the LLMs) and the exact McNemar bounds from stored results; output in `paired_stats.json` |

Raw run outputs are under `research/`, the provenance chain under `evidence/` (see `evidence/PROVENANCE.md`).
`sha256sum -c SHA256SUMS_artifact_v1` (run inside `paper/`) checks every file listed above.

Reproduce the paired statistics (needs the CSIC-2010 parquet described in `research/csic2010/README.md`):

    python paper/analysis/paired_stats.py research/csic2010/test.parquet
