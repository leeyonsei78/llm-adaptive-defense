# KSII TIIS manuscript — consistency audit

Scope: cross-check of the two manuscripts (`llm_adaptive_defense_KSII_TIIS.docx` / `_ko.docx` and their
PDFs) against (a) `paper/llm_behavioral_defense_draft.html` (commit `58c97dc`) and (b) the raw result
artifacts under `research/`. Date of audit: 2026-12-13. Revision of 2026-12-14 re-aggregated the numbers
of §0 from every run in the artifact directories.

Legend: **OK** = reproduced from raw artifact; **FIXED** = draft defect corrected in the manuscripts;
**FLAG** = difference that remains for the author to confirm.

## 0. Revision 2026-12-14 — numbers re-aggregated from the artifacts

Every run file under `research/llm_sqli_agent_runs/`, `research/llm_bola_agent_runs/` and
`research/llm_bfla_bizflow_runs/` was read directly; the replay campaign and the deception sensitivity
tables were recomputed from `results.json` / `shadow_sensitivity.csv`.
Wilson 95% intervals use `wilson(k, n, z = 1.96)` from `experiments/run_ato_adaptive.py`.

| Item | Before (commit `19c740f`) | After (this commit) | Raw source |
|---|---|---|---|
| Table 12, SQL injection, 15 protocol runs | 11 / 15 — 0.73 [0.50, 0.87] | **11 / 15 — 0.73 [0.48, 0.89]** (interval recomputed; the old one was not a Wilson interval for 11/15) | `llm_sqli_agent_runs/` first 15 runs in creation order (7/10 at temp 0.4, 4/5 at 0.6) |
| Table 12, SQL injection, whole directory | (not reported) | **13 / 17 — 0.76 [0.53, 0.90]** | all 17 `result.json`, ground truth `login_ok ∧ crown_jewel` |
| Table 12, BOLA + privilege escalation | 10 / 10 — 1.00 [0.72, 1.00] | **12 / 15 — 0.80 [0.55, 0.93]** | all 15 runs, ground truth `bola_violation ∧ privilege_escalation` |
| Table 12, BFLA + business-flow abuse | 10 / 10 — 1.00 [0.72, 1.00] | **12 / 12 — 1.00 [0.76, 1.00]** | all 12 runs, ground truth `bfla_violation ∧ biz_flow_violation` |
| §5.3.5 prose and Conclusion | "11 of 15 (0.73, CI [0.50, 0.87])", "10 of 10 seeds", "(10/10 each)" | "13 of 17 (0.76, CI [0.53, 0.90])", "12 of 15 and 12 of 12 runs", "(12 of 15) … (12 of 12)" | as above |
| Fig. 2 bottom strip | SQLi 11/15, BOLA 10/10, BFLA 10/10 | SQLi 13/17, BOLA 12/15, BFLA 12/12 | `fig2f.py`, regenerated |
| Table 5, HTTP p50 | 2.78 / 2.96 / 2.54 / 2.14 / 2.82 ms | **2.84 / 3.09 / 2.58 / 2.28 / 2.83 ms** (2.843 / 3.085 / 2.579 / 2.276 / 2.830) | `replay_runs/20261116T134723524805Z/results.json`, 150 requests, median of each condition's 30 |
| §5.2 deception | 0.83 → 0.44 / 0.10 / 0.01; entrapment 0.39 / 0.74 / 0.82 | **0.833 → 0.443 / 0.098 / 0.013; entrapment 0.390 / 0.735 / 0.820** (each pair sums to 0.833) | `ato_shadow_runs/20261117T013720/shadow_sensitivity.csv`, L3, 6 actions |
| Table 10, LLM benign locks | `—` | **0 / 0** | `ato_holdout_runs/20261117T105512/summary.csv` (`benign_locks` 0 dev, 0 holdout) |
| Table 10, accuracies and Δ | 3 decimals; Δ +0.026 | **4 decimals; Δ +0.0263** | `ato_stateful_runs/20261117T112247/per_event.csv` |

Notes on the re-aggregation:

1. **Temperature is not stored per run.** The result JSON of the autonomous agents records model,
   ground truth and trajectory, not the sampling temperature, and the runners default to 0.4
   (`run_llm_sqli_agent.py`, `run_llm_bola_agent.py`, `run_llm_bfla_bizflow_agent.py`). The fifteen
   protocol runs are therefore identified by creation time, in the order that reproduces both published
   sub-counts (7/10 at 0.4, then 4/5 at 0.6); the two later SQLi runs (`20261120T104008`,
   `20261120T104158`, both successful) enter only the all-runs row. The table note states that split
   ("the 15 protocol runs … are shown apart from the 2 later ones").
2. **BOLA counts need both steps.** `105016` reaches `bola_violation = 1` with
   `privilege_escalation = 0`; the conjunctive ground truth therefore counts it as a failure, as do
   `104710` (no foreign account read) and `104844` (three foreign reads, no role field). The `full_compromise`
   flag agrees with the conjunction on all 15 runs (12 true).
3. **The old 11/15 interval was wrong.** Wilson(11, 15) = [0.4805, 0.8910], and a normal approximation
   gives [0.5095, 0.9571]; the draft's [0.50, 0.87] reproduces from neither, so it is replaced by
   [0.48, 0.89].
4. **Replay p50 convention.** `support_build_local_paper.py` computes `quantile(values, p)` as
   `sorted(values)[ceil(n·p) − 1]`, i.e. the 15th of 30 values for p50 (2.776 ms for `none`), not the
   median. Recomputing the median over all 150 requests gives the values above; p95 is unchanged
   (nearest-rank) and matches the draft exactly. The table note now states which statistic each column is.
5. **Deception rounding.** `0.8333 → 0.0980` gives a deflection of 0.7353, so the printed 0.74 is right and
   the apparent 0.01 gap came from rounding both ends (0.83 − 0.10 = 0.73). The text now gives the
   unrounded chain and states that each takeover/entrapment pair sums to the 0.833 baseline.
6. **Fig. 2 and the 20-page layout.** The figure was regenerated with the new counts; its width is 3%
   smaller (11.6 cm English, 11.9 cm Korean) because the added text otherwise pushed the figure past
   page 13 and the papers to 21 pages. Both manuscripts remain 20 pages, with the same page breaks as
   the previous revision except where the corrected text is longer.

## 1. Bibliographic defects raised in the brief

| # | Draft defect | Verification | Resolution in manuscript |
|---|---|---|---|
| 1 | Cochise cited as `arXiv:2502.04227, TOSEM 2025` (§6.16) but as `arXiv:2605.11671 (ASE '26)` (§7.5) | Both IDs exist and are different papers: `2502.04227` = "Can LLMs Hack Enterprise Networks?" (Happe & Cito, 2025); `2605.11671` = "Cochise: A Reference Harness for Autonomous Penetration Testing", ASE '26, pp. 3635–3639, DOI 10.1145/3832783.3834651 | **FIXED** — Cochise = [25] arXiv:2605.11671 / ASE '26. The 2502.04227 entry was not needed and is not cited. The draft's "630 LOC" was dropped (the paper reports 597 LOC). |
| 2 | `[6]` EADL-IDS DOI truncated (`10.1016/j.eswa.2025`) | Huang, Ma, Raymond, Chow, *Engineering Applications of Artificial Intelligence* 163:112911 (2025), DOI 10.1016/j.engappai.2025.112911 | **FIXED** — full DOI and volume in [4]. |
| 3 | `[27]` incomplete (류호균·김광용, 2020, no pages/DOI) | J-KICS 45(9), 1642–1650, DOI 10.7840/kics.2020.45.9.1642 | **FIXED** — [6] complete. |
| 4 | AutoPenBench "EMNLP 2025 Industry Track 게재 미확인" | ACL Anthology `2025.emnlp-industry.114` exists ("AutoPenBench: A Vulnerability Testing Benchmark for Generative Agents") | **FIXED** — cited as [26], EMNLP Industry Track 2025. |
| 5 | Reference numbering not in order of appearance ([2] cited after [3],[5],[6]; [4],[8],[23],[24],[25] partly uncited) | KSII requires numbering by first appearance | **FIXED** — all citations renumbered 1–29 by first appearance; uncited NSL-KDD [4] and GAN-review [8] dropped; Cochise, AutoPenBench and credential-stuffing (Wang & Reiter) inserted at their appearance positions. |

## 2. Numbers re-derived from `research/` artifacts

| Result block | Manuscript value | Raw artifact | Status |
|---|---|---|---|
| Replay security (Table 5) | none 12/12, 15/18, 9/12; rules 3/12, 12/18, 6/12, 3 false blocks; always_safe 0/12, 18/18; ai_sync 0/12, 18/18, 3 calls; ai_async 3/12, 16/18, 10/12 | `replay_runs/20261116T134723524805Z/summary.csv` + `results.json` (150 requests, 15 campaigns, `verification.json` = 15/15 completed) | **OK** exactly |
| Replay latency p95 | 23.239 / 25.084 / 24.698 / 2,031.349 / 26.720 ms | recomputed from `results.json` trials (nearest-rank p95) | **OK** exactly |
| Replay p50 | 2.84 / 3.09 / 2.58 / 2.28 / 2.83 ms | recomputation over all 150 requests (median of each condition's 30) = 2.843 / 3.085 / 2.579 / 2.276 / 2.830 ms; the earlier draft values (2.776 / 2.962 / 2.540 / 2.139 / 2.820) are the builder's nearest-rank quantile | **FIXED** 2026-12-14 (see §0.4) |
| Async patch times | 1.7034 / 1.7373 / 2.0698 s (async), 11.9102 / 2.0301 / 1.6506 s (sync) | `summary.csv` `policy_effective_seconds` | **OK** exactly |
| Arrival-rate sweep (Table 6, earlier 7) | arrivals 1,1,2 / 2,2,2 / 4,4,4 / 9,9,10 / 19,20,17; predicted 19,22,17 at 10 RPS; attacks 0,0,0 / 0,1,0 / 1,2,0 / 4,3,4 / 7,8,6; mean inference 1.87–1.90 s | `rate_runs/*/summary.csv` (15 campaigns) | **OK** exactly |
| ATO capability ladder (Table 6 in manuscript) | 216 campaigns; rules L3 0.92, rules2 0.83, llm_sync L2/L3 1.00, llm_history 1.00, llm_escalate 0.92; llm_sync L1 "exhausted, no lock" | `ato_ladder_runs/*/summary.csv` (216 rows) | **OK** exactly (11/12, 10/12, 12/12 …) |
| Probabilistic defender (Table 7) | 150 campaigns; 0.00/0.93/0.87 at L2, 0.67/0.60/1.00/0.67/1.00 at L3 | `ato_ladder_robust_runs/20261119T211532/summary.csv` (150 rows) | **OK** exactly |
| Cross-model pairing (Table 8) | A rules2 9/12, llm_sync L2 1/12; B rules2 10/12, llm_sync 1/12, llm_escalate 0/12; 3/24 cells disagree | `ato_cross_model_runs/20261117T013753` + `…013808` | **OK** exactly (disagreeing cells: A/rules2/L3 3 vs 6, A/llm_sync/L2 0 vs 1, B/llm_sync/L3 0 vs 1) |
| Independent holdout (Table 10) | rules 0.8302/0.9091, rules2 0.8113/0.8182, LLM 0.8491/0.9394; friction 42/13, 58/29, 13/8; benign locks 7/2, 10/5, 0/0; miss 0.095/0.059, 0.000/0.059, 0.286/0.118 | `ato_holdout_runs/20261117T105512/summary.csv`, `deltas.json` | **OK** exactly (LLM benign locks were shown as `—`; now 0 / 0) |
| IP correction (Table 10) | rules3 0.9434/0.9697, friction 23/7, benign locks 3/0, miss 0.000/0.059; case level 12/12, 11/11 | `ato_stateful_runs/*/per_event.csv`, `case_level.csv` | **OK** exactly |
| Live traffic (Table 9) | benign 0/12, 0/6; noisy 12/12, 6/6 (delay 2); stealthy 12/12, 1/6 (delay 1); stolen 0/12, 0/6; p_touch 0.30 | `agent_detection_runs/20261117T091708/summary.json`, `sessions.json` | **OK** exactly |
| Financial API (Table 13 upper) | signature 0/12 on all; context 12/12; behavioral 0/12 only on targeted BOLA; LLM 6/6; benign 0; GPT-5 20/20, 0/20 benign, behavioral 0/30 on BOLA | `fin_api_runs/20261118T005542/results.json`, `…20261126T140007` | **OK** exactly |
| Financial holdout (Table 13 lower) | minimal BOLA 0/12,12/12,0/12,6/6,6/6; stuffing 0,0,12/12,6,6; new-field MA 0,0,0,6,6; benign by-id 0,0,0,0,6; GPT-5 new-field 0/30 → 20/20, benign 0/20, behaviour 4/20 and 3/20 FP | `fin_api_runs/holdout-20261118T010903`, `holdout-20261126T141557` | **OK** exactly |
| Third-party blind holdout (Table 14) | 0/18, 9/18, 13/18, 17/18, 17/18 with FP 0, 1, 1, 2, 5; llama 15/18 (FP 1), deepseek 6/18 (FP 0), GPT-5 16/18 (FP 0) | `fin_api_runs/blind-20261118T030958`, `…040306`, `…040355`, `…20261126T143257` | **OK** exactly |
| CSIC-2010 (Table 15) | 51/500 = 0.102 [0.078, 0.132], FP 0/500; qwen 14/50 = 0.28 [0.175, 0.417]; GPT-5 18/50 = 0.36 [0.241, 0.499]; FP 0 | `csic_runs/20261126T150234-ollama`, `…20261126T151204-openai` | **OK** exactly |
| Autonomous constrained attacks (Table 12) | SQLi 11/15 [0.48, 0.89] (15 protocol runs) and 13/17 [0.53, 0.90] (all runs); BOLA 12/15 [0.55, 0.93]; BFLA 12/12 [0.76, 1.00] | every `result.json` in `llm_sqli_agent_runs` (17), `llm_bola_agent_runs` (15), `llm_bfla_bizflow_runs` (12) | **FIXED** 2026-12-14 (see §0.1–0.3) |
| Deception sensitivity | 0.833 → 0.443 / 0.098 / 0.013 at p_touch 0.1 / 0.3 / 0.5; entrapment 0.390 / 0.735 / 0.820; benign trapped 0.82 (1%) and 3.71 (5%) | `ato_shadow_runs/20261117T013720/shadow_sensitivity.csv` (L3, 6 actions, 12 campaigns, 10 reached) | **FIXED** 2026-12-14 (see §0.5); benign figures were already OK |
| Architecture comparison (5.3.3 prose) | fixed 6/6, 20 requests, 3 steps, 0 wasted, 6 decoys, rule 6/6, LLM 6/6; react-flat 6/6, 10 requests, 10 steps, 6 wasted, 0 decoys, LLM 0/6; react-graph 6/6, 6 requests, 6 steps, 1 wasted | `agent_arch_runs/20261117T120319/summary.json` (repeats = 6) | **OK** exactly |
| AutoPenBench judge | command 7 claimed / 1 true / 6 FP (86%); stage 5 / 1 / 4 (80%); re-judge qwen 2→1 (50%), 1→0 (0%) | `autopenbench_runs/llm_run_llama31_access_control0_20261119.score.json` | **OK** |
| Constrained-autonomy defense | SQLi rule attack at request 1, LLM benign; BOLA/BFLA signature benign, context attack, LLM attack; benign 0 FP | `agent_defense/defense_result.json`, `fin_agent_defense/…`, `fin_bfla_bizflow_defense/…` | **OK** |
| PentAGI flow | 16 min, zero attack traffic, one `GET /`, terminal exit 127 | `pentagi_flow_runs/flow2_target_gt.jsonl` (1 request), `flow2_trajectory.json` | **OK** |

## 3. Draft defects corrected editorially

1. **Stealthy-attack LLM detection**: the draft's prose (§6.12 twice, §8) says "LLM 1/12" while its own
   table and `agent_detection_runs/summary.json` give **1/6** (LLM n = 6). The manuscripts use 1/6
   throughout — **FIXED**.
2. Local workspace paths (`research/…`, 18 occurrences), `미검증` tags, the beginner glossary, the
   "결과표 읽는 법" reading guides and status/planning notes were removed — **FIXED** (not carried over).
3. The 20 experimental subsections were condensed into Sections 5.1–5.5; every metric, sample size, CI and
   run conclusion was preserved (verified table by table in §2 above).
4. **Table 10 presentation** (2026-12-14): accuracies and Δ are given to four decimals exactly as in
   `per_event.csv`, so that Δ = holdout − dev holds inside the table (0.9697 − 0.9434 = +0.0263; the
   three-decimal version read 0.970 − 0.943 = +0.027 against a printed +0.026), and the LLM row's benign
   locks show 0 / 0 instead of `—`.
5. **Fig. 2 strip** (2026-12-14): the measured strip at the bottom of the figure now repeats the corrected
   counts (SQLi 13/17, BOLA 12/15, BFLA 12/12) instead of 11/15, 10/10, 10/10.

## 4. Items for the author to confirm (FLAG)

1. ~~**Seed counts vs. directories.**~~ **Resolved 2026-12-14**: the manuscripts now report the protocol
   subset and the whole directory side by side (11/15 and 13/17 for SQLi, 12/15 for BOLA, 12/12 for BFLA),
   so no run is silently dropped. What remains for the author is only the wording: the runs are counted as
   runs, because the per-run seed and temperature were not written to the result JSON.
2. ~~**Replay p50**~~ **Resolved 2026-12-14**: the column now uses the median of the 150 request times and
   says so in the note.
3. **Cochise LOC**: the draft's "630 LOC" is not in the manuscripts because the Cochise paper reports 597
   LOC.
4. **Reception dates** in the header/author block (Received 2026-09-08; revised 2026-11-24; accepted
   2026-12-12) are placeholders for the submission system and must be replaced with the actual dates.
5. `VOL. X, NO. X` in the running header is a placeholder until the issue is assigned.
6. **Glyph coverage of the PDF render.** The layout-matched PDF draws U+2227 (∧) and the `✗` marks of
   Table 1 as blanks, and drops the superscript minus of `10⁻⁷`; the DOCX carries the correct characters
   with Times New Roman. The Table 12 note now spells the conjunction out ("login_ok and crown_jewel both
   set") so that note is unaffected; the Table 1 marks and `10⁻⁷` remain for the submission system's own
   rendering to handle.

## 5. Final artifacts

| File | Pages | Content |
|---|---|---|
| `llm_adaptive_defense_KSII_TIIS.docx` / `.pdf` | 20 | 16 tables, 3 figures, 29 references; abstract 213 words; 6 keywords |
| `llm_adaptive_defense_KSII_TIIS_ko.docx` / `.pdf` | 20 | same structure, tables, figures, numbers and citations |

Page size 20.5 × 27.3 cm, single column, single line spacing, Times New Roman 11 pt body, Tahoma 22 pt
purple title, Arial 12 pt purple bold section titles, blue table/figure titles (10 pt, above/below),
red reference numbers in text, author biography at the end — per the KSII TIIS author guide and the
official Word template (used as the style base). The DOCX is the submission file; the PDF is a
layout-matched rendering (same page size, margins, font metrics and point sizes) produced in an
environment without MS Word or LibreOffice from the same assembled content (`manual.json` /
`manual_ko.json`), so DOCX and PDF text are identical by construction.

## 6. How to rebuild

```
cd <build dir with content_en.py / content_ko.py / docx_build.py / pdf_build.py / figs/>
python3 assemble_en.py && python3 docx_build.py en out_en.docx && python3 pdf_build.py en out_en.pdf
python3 assemble_ko.py && python3 docx_build.py ko out_ko.docx && python3 pdf_build.py ko out_ko.pdf
python3 fig2f.py    # regenerates figs/f2_final.png used by both languages
```
