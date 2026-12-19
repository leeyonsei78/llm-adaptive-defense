# Academic-tone polish — IEEE TDSC manuscript (2026-12-20)

- **Branch:** `polish/academic-tone` (base: `paper/tdsc-q1` @ `8d67915`, the submitted state)
- **Scope of this pass:** Abstract, Section I Introduction (paragraphs 1–5, including C1–C4), Section VII Conclusion (both paragraphs).
- **Files changed:** `paper/llm_adaptive_defense_TDSC.docx` (rebuilt from the block source; 8 tables, 3 figures, 31 references, unchanged structure). The submitted 9-page PDF and `SHA256SUMS_tdsc` are kept as the as-submitted snapshot and are not updated on this branch.
- **Source note:** the DOCX was built from `/workspace/scratch/tdsc/main_blocks.json` with `build_tdsc_docx.py`; the pre-polish copy is kept at `/workspace/scratch/tdsc/main_blocks_submitted_20261218.json`.

## Representative edits

| Location | Before | After |
|---|---|---|
| Abstract | em-dashes: "depended on the attack’s definition—signature attacks fell to rules, ..." and "We therefore claim conditionally—which model, at which attack difficulty, at what cost—and recommend ..." | commas/colon: "depended on how the attack was defined, with signature-based attacks falling to rules and ..." and "We therefore state our conclusions conditionally, by model, attack difficulty, and cost, and recommend ..." |
| Abstract | "Autonomous agents in an isolated VM over-reported success, which target logs refute;" | "Autonomous agents in an isolated VM over-reported success, a claim refuted by the target logs;" |
| Introduction ¶2 | em-dash triple: "along three axes — enforcement timing ..., an ATO ... ladder, and cross-model pairing — extended to ..." | "along three axes: enforcement timing ..., an ATO capability ladder, and cross-model pairing of attacker and defender. The testbed is extended to ..." |
| Introduction ¶3 | telegraphic "RQ1 (feasibility): can an LLM defense ...? RQ2 (effect and cost): how does ...?" | Full sentences: "RQ1 (feasibility) asks whether ... RQ2 (effect and cost) asks how ..." |
| Introduction ¶4 | "We contribute: (C1) ...; (C2) ...; (C3) ...; and (C4) ..." (semicolon catalogue) | "The contributions are fourfold. (C1) We provide ... (C2) We establish ... (C3) We execute ... (C4) We mitigate ..." |
| Conclusion ¶1 | parenthetical (1)–(7) list with "Seven findings rest on measurement." | same (1)–(7) structure, grammar smoothed ("whereas", "while", "the advantage is model-dependent") |
| Conclusion ¶2 | three em-dash interruptions ("... results — 330 ... — while ...", "two verification gaps — ... — remain", "We claim a conditional answer — ... — with ...") | parentheses and a colon ("... results (330 ...), while ...", "two verification gaps remain: ...", "Our answer is conditional, specifying ..., with ...") |

## Integrity checks

- All numeric tokens in the block source are identical before and after (0 differences; abstract 258 words, unchanged data).
- Em-dash count in the edited blocks reduced (whole-document count 47 → 32; untouched sections retain their original style).
- Layout simulator page count: 11 pages, same as before (12-page limit).
