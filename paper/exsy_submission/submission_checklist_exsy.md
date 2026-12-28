# Submission checklist — Expert Systems (Wiley, Track 2: Artificial Intelligence and Practical Applications)

**Manuscript:** Adaptive Large Language Model-Based Defense Against Artificial-Intelligence-Driven Attacks: Enforcement Timing, Capability Ladders, and the Signature–Context Dichotomy
**Author:** Jongjae Lee (sole and corresponding author), Independent Researcher, Seoul, Republic of Korea, privat@naver.com, ORCID 0009-0001-2693-1482
**Branch:** `paper/exsy-submission` (this package is committed on top of the neutralized package commit `3241b4c`; `main`, the earlier submission branch and all existing tags untouched)
**Prepared:** 28 December 2026 · **Status:** upload package ready; portal upload and final Submit NOT done

> Journal terms: `documents/llm_defense_journal_gate_20261228.md` (2026-12-28) and the Expert Systems editorial office reply of 2026-12-28 17:26 KST (`EXSYeditorialoffice@wiley.com`): submit with a cover letter if the manuscript fits the aims and scope; **Free Format submission** is available. The Wiley journal page could not be fetched live on 2026-12-28 (HTTP 504) — re-check the live Guide for Authors on submission day (R-S2).

## 1. Files to upload (Wiley Authors)

| # | File | Wiley Authors item | Ready? | Notes |
|---|---|---|---|---|
| 1 | `manuscript_exsy.docx` | Main document (editable Word) | ✅ ready | Single-column A4; 8 tables, 3 figures; 35 references; 124 blocks; abstract 240 words; 9,500 paragraph words + 635 table words = 10,135 words |
| 2 | `supplementary_exsy.docx` | Supplementary material | ✅ ready | Sections S1–S14, Tables S1–S11; journal-neutral, carries the EXSY title |
| 3 | `cover_letter_exsy.docx` / `cover_letter_exsy.md` | Cover letter | ✅ ready | Expert Systems (Track 2); pre-submission inquiry + office reply; Free Format; subscription model ($0); artifact-v1 link |
| 4 | `author_biography_exsy.docx` / `author_biography_exsy.md` | Author biography (55 words; limit 100) | ✅ ready | Carries the manuscript title line |
| 5 | `highlights_exsy.docx` / `highlights_exsy.md` | Highlights | ✅ ready | 5 bullets, each ≤85 characters (max 83); not separately required by Expert Systems — kept in the bundle |
| 6 | `declarations_exsy.md` | Reference copy for the form fields | ✅ ready | Paste the statements into the portal fields (including the generative-AI disclosure) |
| 7 | `Figure_1.png`, `Figure_2.png`, `Figure_3.png` | Figures (separate files) | ✅ ready | 300-dpi PNG copies of the manuscript figures |
| 8 | `SHA256SUMS_exsy`, `verify_exsy_output.json` | Internal audit (not for upload) | ✅ ready | Checksum list and verifier output |
| — | Passport-type author photo / graphical abstract | Optional | ⬜ not prepared | Only if the portal asks; nothing prepared by the assistant |

The checksum-listed files (14: the deliverable content files plus `Figure_1.png`–`Figure_3.png`), `SHA256SUMS_exsy` and `verify_exsy_output.json` are copied to `documents/exsy-upload-20261228/` (16 files).

## 2. Wiley Authors portal fields (what to enter)

- **Journal:** Expert Systems (Wiley-Blackwell; ISSN 0266-4720 / e1468-0394)
- **Track:** Track 2 — Artificial Intelligence and Practical Applications (stated in the cover letter)
- **Article type:** Research article (original research)
- **Title:** Adaptive Large Language Model-Based Defense Against Artificial-Intelligence-Driven Attacks: Enforcement Timing, Capability Ladders, and the Signature–Context Dichotomy
- **Abstract:** copy from `manuscript_exsy.docx` (240 words; limit 250)
- **Keywords (6):** Large language models; Adaptive defense architecture; Account takeover; Policy enforcement timing; API business-logic attacks; Authentication and access control
- **Authors:** Jongjae Lee, Independent Researcher, Seoul, Republic of Korea; corresponding e-mail privat@naver.com (personal address — no institutional affiliation); ORCID 0009-0001-2693-1482. Co-authors: none.
- **Funding:** “The author received no specific funding for this work.”
- **Competing interests:** “The author declares that he has no known competing financial interests or personal relationships that could have appeared to influence the work reported in this paper.”
- **Data availability:** public repository `https://github.com/leeyonsei78/llm-adaptive-defense/tree/artifact-v1` (release tag `artifact-v1`); full statement in `declarations_exsy.md`
- **Generative AI disclosure:** confirm “Yes” and paste the Declaration of Generative AI and AI-assisted technologies text from `declarations_exsy.md`; it is also in the manuscript immediately before the References.
- **Open access / licence:** choose the **subscription (hybrid, non-OA) option — $0**. Do **not** select the open-access option (Wiley APC; confirm the amount on the portal).
- **Peer review:** single-anonymous — the manuscript carries the author name, affiliation, e-mail, ORCID and the public repository link.
- **Running title (if the portal asks; ≤40 characters):** `Adaptive LLM Defense: Timing, Dichotomy` (39 characters)
- **Suggested reviewers:** optional; none prepared.
- **Submission format:** Free Format submission (stated in the cover letter); no journal Word/LaTeX template applied.

## 3. Word counts (measured from `exsy_blocks.json` and `manuscript_exsy.docx`)

| Measure | Count |
|---|---|
| Title | 16 words (167 characters) |
| Abstract | **240 words** (target 230–240; journal limit 250) |
| Keywords | 6 |
| Body text blocks (headings, paragraphs, notes) | 8,076 words |
| Abstract | 240 words |
| Table text (cells + captions) | 714 words (635 cells + 79 captions) |
| Figure captions | 210 words |
| References | 816 words (35 entries) |
| Manuscript DOCX — paragraph words | 9,500 |
| Manuscript DOCX — incl. table text | **10,135** |

Within the 15,000-word limit noted in the 2026-12-24 gate record (the same measure gave 9,453 words then). All experimental numbers are unchanged.

## 4. Mandatory checks (automated with `verify_exsy.py`)

Run from the repository root:

```
python3 paper/exsy_submission/verify_exsy.py --json paper/exsy_submission/verify_exsy_output.json
```

The script checks:

- **Forbidden traces = 0** in every file of `paper/exsy_submission/` except the verifier itself (DOCX text and every internal XML part — `document.xml`, `core.xml`, `app.xml`, …; MD; JSON; build scripts; source dump) and in every file name: prior-journal acronyms (whole-word tokens), legacy lowercase tag/path forms, wording that would reveal an earlier or declined submission, plus prior publisher, university and placeholder markers — the exact pattern lists live in `verify_exsy.py`;
- **old abbreviated title token = 0** everywhere; the allowed journal-name mention is exactly the **4 cited reference entries** (each with a `10.1016/j.jisa` DOI, inside the Reference list only) and 0 in all other content files;
- **Title** = EXSY title in JSON, manuscript DOCX and its core title property, the other DOCX bodies and core subject properties, and the markdown files;
- **Abstract** 230–240 words; manuscript DOCX abstract equals the source JSON; `SQL` and `API` defined at first use;
- keywords 1–7 and keywords line present; highlights 3–5 bullets ≤85 characters, DOCX equals markdown, title line present;
- the Declaration of Generative AI heading sits immediately before the References; declaration wording (Claude Opus 5.5 / Claude Opus 4.8 holdout subagents / OpenAI Codex) present and unchanged;
- no leftover numeric `[n]` citations; every author–year in-text citation resolves to a reference entry and every reference is cited; reference list alphabetical;
- identity strings, 8 tables / 3 inline figures, required sections, no “Online Resource” wording, artifact-v1 link present;
- biography ≤100 words; cover-letter checks (Expert Systems Track 2, subscription $0, independent researcher + personal e-mail reason, pre-submission inquiry + reply + Free Format, artifact-v1 link, four cited related studies);
- `SHA256SUMS_exsy`: every entry matches and the list covers all deliverable content and figure files.

**Last run result (2026-12-28):** see `verify_exsy_output.json` — all checks PASS (0 failed).

## 5. Reference / format notes for the Free Format submission

- **Free Format submission** is used (editorial office reply, 2026-12-28). The manuscript keeps its current author–year (name–date) alphabetical reference style with DOIs (35 entries); a full manual restyle to APA 6th was deliberately not done (minimal-cleanup scope). If the editorial office asks for a specific style at revision, reformat from `exsy_blocks.json`.
- **Allowed citations:** four reference entries in the manuscript cite articles published in a security journal (Li & Fung 2025; Saint-Hilaire et al. 2025; Anbiaee et al. 2026; Stamnes Karlsen et al. 2026). These are legitimate citations and are retained; the journal name appears nowhere else in the package.
- **Structure:** the manuscript uses decimal section numbering and a roadmap paragraph at the end of the Introduction. If the editor asks for the journal's template after acceptance, rebuild from `exsy_blocks.json` (`make_exsy_blocks.py` → `build_exsy_docx.py`).
- **AI declaration position:** the “Declaration of Generative AI and AI-assisted technologies in the manuscript preparation process” section sits immediately before the References; repeat it in the portal's AI disclosure field.

## 6. Items the user must confirm / do before Submit

1. **AI disclosure wording (facts kept as recorded)** — Anthropic Claude Opus 5.5 via Claude Code (experiment runs, re-run script edits, evidence-folder assembly, translation, copy-editing, drafting); Anthropic Claude Opus 4.8 (`claude-opus-4-8`) subagents for the two blind holdouts (Sections 4.4 and 6.5; Supplementary E5); OpenAI Codex (experiment-script edits). Please confirm these three tool records read as you want them; the report flags the two ambiguity points (version timeline 5.5 vs 4.8; whether 5.5 was used for the original runs or only for re-runs).
2. **Title change** — the abbreviated AI adjective in the title was spelled out as `Artificial-Intelligence-Driven` (unabbreviated; Expert Systems bans undefined abbreviations in the title).
3. **Abstract** — 245 → 240 words; `SQL` and `API` defined at first use; all numbers and claims identical.
4. **Cover-letter date** — 28 December 2026; change if you submit on another day.
5. **Running title** — portal-only suggestion `Adaptive LLM Defense: Timing, Dichotomy` (39 characters); confirm or skip.
6. **Final Submit** — the assistant did not open the portal, create a draft, or click Submit. The author enters Wiley Authors, selects the subscription ($0) option, and clicks Submit.
7. **Live re-check (R-S2)** — the Wiley journal page returned HTTP 504 on 2026-12-28; re-check the live Guide for Authors (aims & scope, Track 2, word/abstract limits, free-format note) on submission day.

## 7. Changes made for this EXSY package (vs the neutralized package at `3241b4c`)

- **Folder and names:** the earlier package folder was renamed to `paper/exsy_submission/` (single package path on this branch): `manuscript_exsy.docx`, `supplementary_exsy.docx`, `cover_letter_exsy.md/.docx`, `declarations_exsy.md`, `author_biography_exsy.md/.docx`, `highlights_exsy.md/.docx`, `submission_checklist_exsy.md`, `exsy_blocks.json`, `SHA256SUMS_exsy`, `verify_exsy.py`, `verify_exsy_output.json`, `make_exsy_blocks.py`, `build_exsy_docx.py`, `build_exsy_extras.py`.
- **Title:** the abbreviated AI adjective was replaced by `Artificial-Intelligence-Driven` in the manuscript, supplementary, cover letter, declarations, checklist, biography, highlights, JSON, and DOCX core properties/subjects.
- **Abstract:** 245 → 240 words with `Structured Query Language (SQL)` and `Application Programming Interface (API)` defined at first use; no number or claim changed.
- **Cover letter:** newly written for Expert Systems (Track 2; pre-submission inquiry and office reply; Free Format; subscription $0; independent-researcher and personal e-mail explanation; artifact-v1 link); 0 prior journal names or rejection history.
- **Declarations and checklist:** rewritten for Expert Systems. Biography and highlights carry a manuscript-title line.
- **Source dump:** `main_blocks_source.json` neutralized for legacy path/tag strings (`figures/`, `artifact-v1`) and title; `make_exsy_blocks.py` no longer carries legacy path literals.
- **Unchanged:** all experimental numbers, tables, figures, supplementary sections, references (35 entries) and author identity.
- **Not touched:** `main`, the earlier submission branch and every existing tag.
