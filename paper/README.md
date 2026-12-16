# Manuscript files (IJIS submission, release tag ijis-v1)

| File | Content |
|---|---|
| `llm_adaptive_defense_IJIS_r2_clean.docx` | Manuscript (English) |
| `llm_adaptive_defense_IJIS_supplementary_r2_clean.docx` | Electronic supplementary material S1–S5 (English) |
| `llm_adaptive_defense_IJIS_ko_r2_clean.docx`, `llm_adaptive_defense_IJIS_ko_supplementary_r2_clean.docx` | Korean versions of the same two documents |
| `figures_ijis/` | Figures 1–3 as placed in the manuscript; `make_fig3.py` redraws Fig. 3, `fig2_patch.py` documents the one label change in Fig. 2 |
| `analysis/ijis_r1_paired_stats.py` | Recomputes the paired CSIC-2010 comparison (rule on the same 50 + 50 requests as the LLMs) and the exact McNemar bounds from stored results; output in `ijis_r1_paired_stats.json` |

Raw run outputs are under `research/`, the provenance chain under `evidence/` (see `evidence/PROVENANCE.md`).
`sha256sum -c SHA256SUMS_ijis_public` (run inside `paper/`) checks every file listed above.

Reproduce the paired statistics (needs the CSIC-2010 parquet described in `research/csic2010/README.md`):

    python paper/analysis/ijis_r1_paired_stats.py research/csic2010/test.parquet
