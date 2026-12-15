# Evidence for "llm-adaptive-defense" (KSII TIIS submission)

This folder holds the original logs behind numbers in the manuscript that are not reproduced by a script in
`research/`, plus the provenance needed to check them. It adds files only; nothing in `paper/`, `research/` or
the code was changed, and no experiment was re-run to produce these files.

- `raw/` files are byte-for-byte copies of the originals (line-ending conversion is disabled by `.gitattributes`).
- `derived/` files were produced from the originals by the command or script recorded in the file or in
  `PROVENANCE.md`.
- `PROVENANCE.md` gives, for every file, its original location, size, original mtime, SHA-256, how it was
  copied and which manuscript statement it supports.

## Layout

```
evidence/
  README.md, PROVENANCE.md, SHA256SUMS, .gitattributes
  vm_hashes/originals_sha256_20261215.txt          sha256sum of the three VM originals, taken on the VM before copying
  pentagi_ctester/raw/ctester_ollama.log           PentAGI function-calling test log (Table 11, §5.3)
  pentagi_ctester/derived/ctester_counts.txt       [PASS]/[FAIL] counts, at the end and up to 20:56:08
  pentagi_ctester/derived/session_excerpt_ctester.jsonl   the 2026-11-19 20:56 snapshot that produced "215 / 14"
  cochise/raw/run-20261117-231506.json             Cochise run log (Table 11, §5.3, Conclusion)
  cochise/raw/target_requests.jsonl.preflow.1795133589    target request log covering that run
  cochise/derived/cochise_window_counts.txt        requests before / inside / after the run window, with flags
  agent_runs_settings/derived/command_excerpts.jsonl      the commands (temperature, seed) of the autonomous-agent runs
  agent_runs_settings/derived/run_settings.csv     each run folder in research/ matched to its command
  csic2010/SOURCE.md, fetch_csic2010.py, count_csic2010.py   CSIC-2010 source, pinned revision, hashes, counts
  tools/extract_log_excerpt.py, tools/make_sha256sums.py
```

Session-log excerpts contain only the cited lines of the original Claude Code / Codex logs, with metadata
dropped and secrets, e-mail addresses and user paths redacted. Each excerpt part starts with a header line
giving the source file name and the SHA-256 of the whole source file, and every excerpted line carries the
SHA-256 of the original line, so the holder of the original can confirm the excerpt.

## How to verify

1. Integrity of every file:
   ```
   cd evidence && sha256sum -c SHA256SUMS
   # or, without coreutils:
   python evidence/tools/make_sha256sums.py --check
   ```
   All entries should be OK. The three raw originals should also match `vm_hashes/originals_sha256_20261215.txt`.
2. ctester counts: run the commands in the header of `pentagi_ctester/derived/ctester_counts.txt` with
   `LOG=evidence/pentagi_ctester/raw/ctester_ollama.log`. Expected: 273 lines, `[PASS]` 241, `[FAIL]` 14;
   up to 20:56:08, `[PASS]` 216 and `[FAIL]` 14.
3. Cochise run-window counts: run the script in the header of `cochise/derived/cochise_window_counts.txt` with
   `F = 'evidence/cochise/raw/target_requests.jsonl.preflow.1795133589'`. Expected: by day 332 (2026-11-17) +
   2 (2026-11-18); before 2, in_run 330, after 2; no true flag inside the run window.
4. CSIC-2010: `python evidence/csic2010/fetch_csic2010.py` (downloads from the pinned revision and stops on a
   hash mismatch), then `python evidence/csic2010/count_csic2010.py` (needs pandas and pyarrow). Expected for
   test.parquet: 18,538 rows (10,800 normal / 7,738 anomalous), GET-only 12,971.
5. Agent run settings: compare the `run_folder` and `created_at` columns of
   `agent_runs_settings/derived/run_settings.csv` with `research/<experiment>/<run_folder>/result.json`;
   the command for each row is in `command_excerpts.jsonl` at the line given in `command_source`.

All times are UTC unless marked KST.
