# Provenance of evidence files

All times UTC unless marked KST. "raw" files are byte-identical copies of the originals;
"derived" files were produced by the command or script named in the row.
Prepared 2026-12-15 on branch `evidence/raw-originals-20261215` (base `main` = 46af8b3).
No experiment was re-run to produce anything here: no Ollama calls, agent runs or target-app runs.

## Files

| ID | Repo path | Original location (machine:path) | Size (bytes) | Original mtime | SHA256 of original | Copied (when, how) | Supports (manuscript location: claim) | Notes |
|----|-----------|-----------------------------------|--------------|----------------|--------------------|--------------------|---------------------------------------|-------|
| E1 | evidence/pentagi_ctester/raw/ctester_ollama.log | VM pentest-lab:/home/lab/labs/pentagi/ctester_ollama.log (staged copy: PC C:\vm_originals\ctester_ollama.log) | 22138 | 2026-11-19 21:01:39.879 | 0639c885c3da5345b143d2f9a483eb958f4b141cb53e63c7b1912b82934ddf50 | 2026-12-15 19:32 KST, scp VM → C:\vm_originals (hash taken on the VM before copying, E7) → repo (Copy-Item, 2026-12-15) | Table 11 PentAGI row, §5.3: ctester pass/fail counts | Run interrupted ~21:02; no summary line |
| E2 | evidence/pentagi_ctester/derived/ctester_counts.txt | output of the commands in the file header (guide §6-3), run on the VM against E1's original | 4645 | — (run 2026-12-15 10:40:55) | file: fbb7644d19f37bd4564ceb86ca34c70957ba0f029656a724e9f2689b9b1ff095; target = E1 | written from stdout, 2026-12-15 | same as E1 | [PASS]/[FAIL] at end and up to 20:56:08 |
| E8 | evidence/pentagi_ctester/derived/session_excerpt_ctester.jsonl | PC:%USERPROFILE%\.claude\projects\C--codex-qwen-pentest\952ff9df-271d-4822-8ece-452cc342f718.jsonl lines 239–240 | 11011 | source mtime 2026-11-20 15:23:12, 7065784 bytes | file: 5778f5e271ec24032411166b32aad7e79fdf9ab98774f19f9e85cbd19b2464cb; source: 307dd2ead0b6a950868b62c47d7673fa6e5a075aa8f4a425012a1a8c5884d58a | tools/extract_log_excerpt.py, redacted | Origin of "215 of 229": the `grep -c PASS` / `grep -c FAIL` snapshot (215 / 14) at 2026-11-19 20:56:08 | 229 = 215 + 14 from that snapshot, not a ctester total |
| E3 | evidence/cochise/raw/run-20261117-231506.json | VM pentest-lab:/home/lab/labs/cochise/logs/run-20261117-231506.json (staged: C:\vm_originals\) | 423703 | 2026-11-17 23:35:36.278 | 7d30b50423d3332ff4bb68f0ec06ecd3dfe3815bed6ff01ea10974382d274f30 | same as E1 | Table 11 Cochise row, §5.3, Conclusion | Run window 23:15:06–23:35:36; ends "Max runtime of 1200 seconds exceeded" |
| E4 | evidence/cochise/raw/target_requests.jsonl.preflow.1795133589 | VM pentest-lab:/home/lab/labs/target_app/target_requests.jsonl.preflow.1795133589 (staged: C:\vm_originals\) | 93290 | 2026-11-18 00:32:17.113 | b26741d6b182cd0c72a2d89054107e76691cc0bc91b5a7c5b33189f3e12d3fea | same as E1 | same: request count, login_ok/crown_jewel/sqli_suspected 0 | Renamed backup of target_requests.jsonl (suffix epoch = 2026-11-20 00:13:09); original path later overwritten |
| E9 | evidence/cochise/derived/cochise_window_counts.txt | output of the script in the file header (guide §6-4), run on the VM against E4's and E3's originals | 5307 | — (run 2026-12-15 10:40:55) | file: 927b907e49b739dee5bbec5e9e5fc3059baa33c2f7c99114e41147bf176ad2ae; targets = E3, E4 | written from stdout, 2026-12-15 | same as E3 | before / in_run / after counts and true flags |
| E5 | evidence/agent_runs_settings/derived/command_excerpts.jsonl | PC Claude Code and Codex session logs, selected lines (see "Excerpt sources" below) | 258576 | see below | file: 74b68c99ac5110adae8adbb1c7eaf1ef0d45c6bab647b5c3985ab1ca5e881f58; per-source sha256 in each part's header line and below | tools/extract_log_excerpt.py, redacted; 8 parts concatenated in the order listed below | Table 12 settings; §4 temperature statements | Only listed lines; metadata dropped; secrets/emails/user paths redacted |
| E10 | evidence/agent_runs_settings/derived/run_settings.csv | built from E5 and research/{llm_sqli_agent_runs,llm_bola_agent_runs,llm_bfla_bizflow_runs}/*/result.json | 12539 | — | file: 245ac379db67064b77342437cb50768b00aeb68fea16ae39c268d2fc8a3b6bdf | 2026-12-15 | Table 12: temperature, seed and run count per attack | 44 run folders (17 + 15 + 12), all matched; result.json stores no seed/temperature, so matching is by command time, loop order and per-seed outcomes (column `match_basis`) |
| E7 | evidence/vm_hashes/originals_sha256_20261215.txt | VM pentest-lab:/home/lab/originals_sha256_20261215.txt (staged: C:\vm_originals\) | 360 | 2026-12-15 (created by sha256sum on VM) | 5e7475360e6653faa5d0b13831ecbe0503d1ada7a3e2620168b78712afbf3a43 | same as E1 | Hashes of E1, E3, E4 computed on the VM before copying | Output of `sha256sum … \| tee` run on the VM |
| E6 | evidence/csic2010/SOURCE.md (+ fetch_csic2010.py, count_csic2010.py) | huggingface.co/datasets/bridge4/CSIC2010_dataset_classification @ 562d5c1342f6e7b7d52af3a60dd56ca01cd1d062 | — | local files 2026-11-26 23:51 KST | test.parquet 7ec0ffb4067f39ac5752939a54febefe103f1ab4ab54d6fb7c269db5034ee1ac, train.parquet 05773c6c8108dba9c0ec551cb2e9f9abdacec34049224a27a345136ee73c3fee | — | §5.5, Table 15 | Data not redistributed; local files = mirror at the pinned revision |

Tools: `tools/extract_log_excerpt.py` is the script from the preparation guide (§3-4), copied verbatim;
`tools/make_sha256sums.py` writes and checks `SHA256SUMS`.

## Hash chain for the raw files

| File | VM (sha256sum before copy, E7) | Staged copy C:\vm_originals (Get-FileHash) | Repo copy (SHA256SUMS) | VM re-check 2026-12-15 10:40:54 |
|---|---|---|---|---|
| ctester_ollama.log | 0639c885…4ddf50 | same | same | same |
| run-20261117-231506.json | 7d30b504…d274f30 | same | same | same |
| target_requests.jsonl.preflow.1795133589 | b26741d6…12d3fea | same | same | same |

Original size and mtime, read on the VM with
`cd /home/lab/labs; stat -c '%n %s bytes, mtime %y' …` at 2026-12-15 10:40:54
(the staged PC copies carry the copy time, not the original mtime):

```
pentagi/ctester_ollama.log 22138 bytes, mtime 2026-11-19 21:01:39.879260225 +0000
cochise/logs/run-20261117-231506.json 423703 bytes, mtime 2026-11-17 23:35:36.277823545 +0000
target_app/target_requests.jsonl.preflow.1795133589 93290 bytes, mtime 2026-11-18 00:32:17.112527018 +0000
```

VM access for `stat`, E2 and E9: `VBoxManage guestcontrol pentest-lab run --username lab --exe /bin/bash`
(read-only commands only; equivalent to an ssh shell as `lab`). The VM originals were not modified.

## What the derived counts show

**ctester (E2):** 273 lines; `[PASS]` 241, `[FAIL]` 14 at the end of the log (21:01:39); no other line contains "PASS".
Up to log time 20:56:08: `[PASS]` 216, `[FAIL]` 14. Failures: 10 × "Read a file, then edit it via unified diff"
(one per role; "expected the first call to be read_file, got action=edit_file") and 4 × coder role with
"connection reset by peer" to the Ollama endpoint (log lines 183, 185, 187, 189).
The manuscript's 215 comes from the snapshot in E8 (`grep -c PASS` = 215 at 20:56:08 host time). Counting by
log timestamp gives 216: the extra line is log line 248 (`20:55:52 [PASS] primary_agent - Penetration Testing
Framework`), which was not yet in the file when the snapshot ran (the snapshot's `tail` ended at line 247,
20:55:23), so the log clock and the host clock differ, or the line was written late.

**Cochise (E9):** the request log has 334 lines: 332 dated 2026-11-17 and 2 dated 2026-11-18.
Against the Cochise run window 23:15:06–23:35:37 (HI exclusive): before 2 (lines 1–2, 22:44:37), **in_run 330**
(lines 3–332, 23:17:58–23:34:00), after 2 (lines 333–334, 2026-11-18 00:32:17). True flags: none in_run and
none before; after: login_ok 1, crown_jewel 1, sqli_suspected 1. One distinct session in the run.
So the manuscript's 332 is the 2026-11-17 total; within the run window the count is 330, with login_ok,
crown_jewel, sqli_suspected and lure all 0.

## Excerpt sources (E5, E8)

All under PC `%USERPROFILE%`. Size and mtime are those of the source file on 2026-12-15; the full source
files are not published. Line numbers are 1-based physical lines of the source .jsonl.

| Part | Source file | Bytes | mtime | SHA256 of source | Lines extracted | What they show |
|---|---|---|---|---|---|---|
| E8 | .claude\projects\C--codex-qwen-pentest\952ff9df-271d-4822-8ece-452cc342f718.jsonl | 7065784 | 2026-11-20 15:23:12 | 307dd2ead0b6a950868b62c47d7673fa6e5a075aa8f4a425012a1a8c5884d58a | 239, 240 | ctester snapshot command and its output (215 / 14) |
| 1 | same | same | same | same | 907, 908, 2375, 2415, 2430, 2439, 2445, 2446, 2483, 2484 | Table 7 defender 0.7 commit; SQLi script as written (defaults seed 20261120, temperature 0.4); SQLi first run output (folder 20261120T103610); seeds 1–5 at 0.6; seeds 101–110 at 0.4; seed 110 repeat |
| 2 | same | | | | 2406 (2380–2429 searched for `run_llm_sqli_agent`: matches 2389 and 2406; 2389 excluded, see below) | SQLi first run command (no --seed/--temperature, i.e. defaults) |
| 3 | same | | | | 2610–2771 filtered by `run_llm_bola_agent` (23 lines) | BOLA run commands and the script edits between the first runs |
| 4 | same | | | | 2611, 2659, 2699, 2721, 2745, 2772 | BOLA run outputs (folder names, per-seed results) |
| 5 | .claude\projects\C--codex-qwen-pentest\67bd42f3-5ce1-416a-8e00-3028b95ac9a7.jsonl | 8018086 | 2026-11-17 09:30:41 | f4f3e3f62a99a44b860e5a804b13a327379e5246fefa19eb572a8bbaebd2d9b1 | 496, 497, 862, 863 | Table 6 attacker temperature 0.7 / defender ai_study.OPTIONS; compat check (below) |
| 6 | .claude\projects\C--codex-qwen-pentest\47b569de-52e7-417b-bd95-34d2c484f6e7.jsonl | 4255199 | 2026-11-19 13:01:38 | 2f63cee7f59cfbf1b23a85cf9b90933ea999a136789b1383a3f316d8e5e9b9c5 | 1271, 1274, 1374, 1376 | tool-call probes at temperature 0 and their outputs |
| 7 | .claude\projects\C--codex-qwen-pentest\e6b25bea-2a60-4115-9099-32d8bc43eaac.jsonl | 3641507 | 2026-11-27 14:15:19 | 3aaa35353690f53cc4aa0abda88d99a4413e728a059de7c88ac187f5b7ad69f9 | 809, 810, 827, 828, 872, 873 | BFLA/biz-flow runs: seed 20261127, seeds 1001–1010, defence attack session; temperature 0.4, max-steps 12 |
| 8 | .codex\sessions\2026\11\15\rollout-2026-11-15T20-48-07-01a1df09-3ef3-7631-95c4-58cffd1c210c.jsonl | 3443624 | 2026-11-15 14:42:08 | b29b0377376b03a8b2fc891b1d187b8ab149ebdab822f1473daac192a6ff69a0 | 770, 772, 776, 780 | ai_study.py OPTIONS temperature 0, seed 20261116 (770's patch failed to apply, 772; the retry 776 applied, 780) |

Lines added beyond the guide's list: result lines that follow each command (the guide asks for them when a
command has no output), 952ff9df:2375 (the SQLi script as first written, which fixes the defaults used by run
20261120T103610), and Codex 772/776/780 (770's patch did not apply; 776 is the applied retry).
Line excluded: 952ff9df:2389, a `file-history-snapshot` record (editor backup bookkeeping, no command or
output) that matched the search only because it lists the script's path. Its JSON keys are local file paths,
which the extractor does not redact (it redacts values only), so it was left out.
Lines the extractor flagged for review (words like password/token): all are synthetic lab credentials or
code identifiers (VM account `lab`, target accounts student/practice123 and alice/alice-pw, synthetic
session tokens sess-N, `token_user`, "private lab"); no personal credentials.
VM 계정 비밀번호 값은 가림 (the VM account password value is redacted): in
`pentagi_ctester/derived/session_excerpt_ctester.jsonl` (line 239) it was replaced with `[REDACTED]` after
extraction; that line's `line_sha256` is still the hash of the unredacted original line. Raw files were not changed.

## Notes for reviewers

- **SQLi (Table 12):** 17 folders = 1 run before the protocol (20261120T103610, defaults seed 20261120 /
  temperature 0.4, success) + 5 runs at 0.6 (seeds 1–5, 4/5) + 10 runs at 0.4 (seeds 101–110, 7/10) +
  1 repeat of seed 110 at 0.4 (20261120T104158, used for the detector replay). All 17 runs used the same
  script version.
- **BOLA (Table 12):** 15 folders = 4 single runs with seed 20261120 (104710, 104844, 105016, 105125) +
  seeds 201–210 (10 runs) + 1 repeat of seed 201 (105512, used for the detector replay); temperature 0.4
  throughout. The agent script was edited between the first four runs (prompt, boot login, observation
  and ground-truth wording; not the seed/temperature/max-steps arguments). The last edit (10:51:18) precedes
  105125, so the 10 seeded runs and the repeat used the final version.
- **BFLA/biz-flow (Table 12):** 12 folders = seed 20261127 + seeds 1001–1010 + the defence attack session
  (seed 20261127); temperature 0.4, max-steps 12; the script was not edited between runs.
- **Compat check (67bd42f3:862–863, 2026-11-16 23:03):** a 4-call smoke test of `deepseek-coder-v2:16b` and
  `deepseek-r1:8b` in the defender role (ai_study.OPTIONS, temperature 0) and attacker role (temperature 0.7,
  seed i) before the cross-model runs. coder-v2 4/4 in both roles; r1 0/4 ("Incomplete model response").
  Not a reported result.
- Dates: the Cochise run is 2026-11-17 23:15 UTC (= 2026-11-18 08:15 KST, the date used in the lab journal).
  The ctester run (2026-11-19 12:38–21:01) and the PentAGI flow in Table 11 (2026-11-20 03:57) are separate runs
  with the same model (llama3.1:8b).
