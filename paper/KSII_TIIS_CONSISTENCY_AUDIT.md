# KSII TIIS manuscript — consistency audit

Scope: cross-check of the two manuscripts (`llm_adaptive_defense_KSII_TIIS.docx` / `_ko.docx` and their
PDFs) against (a) `paper/llm_behavioral_defense_draft.html` (commit `58c97dc`) and (b) the raw result
artifacts under `research/`. Date of audit: 2026-12-13.

Legend: **OK** = reproduced from raw artifact; **FIXED** = draft defect corrected in the manuscripts;
**FLAG** = difference that remains for the author to confirm.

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
| Replay p50 | 2.776 / 2.962 / 2.540 / 2.139 / 2.820 ms | recomputation over all trials gives 2.843 / 3.085 / 2.579 / 2.276 / 2.830 ms | **FLAG** — differences ≤ 0.35 ms; the draft's column is traceable to its report builder, presumably a different percentile convention. Manuscript keeps the draft values (manuscript = draft, 100%). |
| Async patch times | 1.7034 / 1.7373 / 2.0698 s (async), 11.9102 / 2.0301 / 1.6506 s (sync) | `summary.csv` `policy_effective_seconds` | **OK** exactly |
| Arrival-rate sweep (Table 6, earlier 7) | arrivals 1,1,2 / 2,2,2 / 4,4,4 / 9,9,10 / 19,20,17; predicted 19,22,17 at 10 RPS; attacks 0,0,0 / 0,1,0 / 1,2,0 / 4,3,4 / 7,8,6; mean inference 1.87–1.90 s | `rate_runs/*/summary.csv` (15 campaigns) | **OK** exactly |
| ATO capability ladder (Table 6 in manuscript) | 216 campaigns; rules L3 0.92, rules2 0.83, llm_sync L2/L3 1.00, llm_history 1.00, llm_escalate 0.92; llm_sync L1 "exhausted, no lock" | `ato_ladder_runs/*/summary.csv` (216 rows) | **OK** exactly (11/12, 10/12, 12/12 …) |
| Probabilistic defender (Table 7) | 150 campaigns; 0.00/0.93/0.87 at L2, 0.67/0.60/1.00/0.67/1.00 at L3 | `ato_ladder_robust_runs/20261119T211532/summary.csv` (150 rows) | **OK** exactly |
| Cross-model pairing (Table 8) | A rules2 9/12, llm_sync L2 1/12; B rules2 10/12, llm_sync 1/12, llm_escalate 0/12; 3/24 cells disagree | `ato_cross_model_runs/20261117T013753` + `…013808` | **OK** exactly (disagreeing cells: A/rules2/L3 3 vs 6, A/llm_sync/L2 0 vs 1, B/llm_sync/L3 0 vs 1) |
| Independent holdout (Table 10) | rules 0.830/0.909, rules2 0.811/0.818, LLM 0.849/0.939; friction 42/13, 58/29, 13/8; benign locks 7/2, 10/5; miss 0.095/0.059, 0.000/0.059, 0.286/0.118 | `ato_holdout_runs/20261117T105512/summary.csv`, `deltas.json` | **OK** exactly |
| IP correction (Table 10) | rules3 0.943/0.970, friction 23/7, benign locks 3/0, miss 0.000/0.059; case level 12/12, 11/11 | `ato_stateful_runs/*/per_event.csv`, `case_level.csv` | **OK** exactly |
| Live traffic (Table 9) | benign 0/12, 0/6; noisy 12/12, 6/6 (delay 2); stealthy 12/12, 1/6 (delay 1); stolen 0/12, 0/6; p_touch 0.30 | `agent_detection_runs/20261117T091708/summary.json`, `sessions.json` | **OK** exactly |
| Financial API (Table 13 upper) | signature 0/12 on all; context 12/12; behavioral 0/12 only on targeted BOLA; LLM 6/6; benign 0; GPT-5 20/20, 0/20 benign, behavioral 0/30 on BOLA | `fin_api_runs/20261118T005542/results.json`, `…20261126T140007` | **OK** exactly |
| Financial holdout (Table 13 lower) | minimal BOLA 0/12,12/12,0/12,6/6,6/6; stuffing 0,0,12/12,6,6; new-field MA 0,0,0,6,6; benign by-id 0,0,0,0,6; GPT-5 new-field 0/30 → 20/20, benign 0/20, behaviour 4/20 and 3/20 FP | `fin_api_runs/holdout-20261118T010903`, `holdout-20261126T141557` | **OK** exactly |
| Third-party blind holdout (Table 14) | 0/18, 9/18, 13/18, 17/18, 17/18 with FP 0, 1, 1, 2, 5; llama 15/18 (FP 1), deepseek 6/18 (FP 0), GPT-5 16/18 (FP 0) | `fin_api_runs/blind-20261118T030958`, `…040306`, `…040355`, `…20261126T143257` | **OK** exactly |
| CSIC-2010 (Table 15) | 51/500 = 0.102 [0.078, 0.132], FP 0/500; qwen 14/50 = 0.28 [0.175, 0.417]; GPT-5 18/50 = 0.36 [0.241, 0.499]; FP 0 | `csic_runs/20261126T150234-ollama`, `…20261126T151204-openai` | **OK** exactly |
| Deception sensitivity | 0.83 → 0.44 / 0.10 / 0.01 at p_touch 0.1 / 0.3 / 0.5; deflection 0.39 / 0.74 / 0.82; benign trapped 0.82 (1%) and 3.71 (5%) | `ato_shadow_runs/*/shadow_sensitivity.csv` | **OK in formula and in the 1%/5% benign figures**; the CSV baseline is 0.90 (9/10 sessions reached) whereas the manuscript uses 0.83 = the measured rules2 L3 takeover in the ladder. Same formula, different baseline — stated in the text. |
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

## 4. Items for the author to confirm (FLAG)

1. **Seed counts vs. directories.** The reported flip results are 11/15 (SQLi: 7/10 at temp 0.4 + 4/5 at
   temp 0.6), 10/10 (BOLA) and 10/10 (BFLA). The directories retain more runs: `llm_sqli_agent_runs` 17
   runs (13 successful, two later runs beyond the 10 + 5 protocol), `llm_bola_agent_runs` 15 runs (two
   `exhausted` pre-fix failures at step 12, then successes), `llm_bfla_bizflow_runs` 12 runs (all
   successful). The manuscripts keep the declared protocol numbers; please confirm which runs belong to
   the reported batch before submission.
2. **Replay p50** (see §2): draft values differ from a straight recomputation by ≤ 0.35 ms; p95 matches
   exactly.
3. **Cochise LOC**: the draft's "630 LOC" is not in the manuscripts because the Cochise paper reports 597
   LOC.
4. **Reception dates** in the header/author block (Received 2026-09-08; revised 2026-11-24; accepted
   2026-12-12) are placeholders for the submission system and must be replaced with the actual dates.
5. `VOL. X, NO. X` in the running header is a placeholder until the issue is assigned.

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
environment without MS Word or LibreOffice.
