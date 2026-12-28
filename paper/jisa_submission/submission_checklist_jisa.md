# Submission checklist — Journal of Information Security and Applications (Elsevier)

**Manuscript:** Adaptive Large Language Model-Based Defense Against AI-Driven Attacks: Enforcement Timing, Capability Ladders, and the Signature–Context Dichotomy
**Author:** Jongjae Lee (sole and corresponding author), Independent Researcher, Seoul, Republic of Korea, privat@naver.com, ORCID 0009-0001-2693-1482
**Branch:** `paper/jisa-submission` (branched from the base manuscript branch `8624702`; `main` untouched)
**Prepared:** 24 December 2026 · **Status:** upload package ready; portal upload and final Submit NOT done

> Source of journal terms: `handoffs/🎯-llm-adaptive-defense-저널-스콥-게이트/scope_gate_report.md` (2026-12-24). Re-check the live Guide for Authors and the portal's APC amount at submission.

## 1. Files to upload (Editorial Manager)

| # | File | EM item | Ready? | Notes |
|---|---|---|---|---|
| 1 | `manuscript_jisa.docx` | Manuscript (main document, editable Word) | ✅ ready | Single-column A4, 8 tables, 3 figures, 35 references, 124 blocks |
| 2 | `highlights_jisa.docx` | Highlights (required; separate editable file) | ✅ ready | 5 bullets, each ≤85 characters (max 83) |
| 3 | `cover_letter_jisa.docx` / `cover_letter_jisa.md` | Cover Letter | ✅ ready | Subscription ($0) request, journal differentiation, independent contribution |
| 4 | `author_biography_jisa.docx` / `.md` | Author biography (≤100 words) | ✅ ready | 55 words; separate file |
| 5 | `author_photo.jpg` | Passport-type photo of the author | ⬜ **author to supply** | Not prepared by the assistant; upload with the biography |
| 6 | `supplementary_jisa.docx` | Supplementary Material | ✅ ready | Sections S1–S14, Tables S1–S11 (converted from the previous supplementary) |
| 7 | `Figure_1.png`, `Figure_2.png`, `Figure_3.png` | Figures (separate files, optional at first) | ✅ ready | 300-dpi PNG copies of the manuscript figures |
| 8 | Graphical abstract | Optional | ⬜ not prepared | Optional for this journal; skip unless the author wants one |
| — | `declarations_jisa.md` | (reference copy for form fields) | ✅ ready | Paste the statements into the EM declaration fields |

The same files are copied to `documents/jisa-upload-20261224/` for easy upload.

## 2. Editorial Manager fields (what to enter)

- **Journal:** Journal of Information Security and Applications (Elsevier)
- **Article type:** Research article (original research)
- **Title:** Adaptive Large Language Model-Based Defense Against AI-Driven Attacks: Enforcement Timing, Capability Ladders, and the Signature–Context Dichotomy
- **Abstract:** copy from `manuscript_jisa.docx` (245 words; limit 250)
- **Keywords (6):** Large language models; Adaptive defense architecture; Account takeover; Policy enforcement timing; API business-logic attacks; Authentication and access control
- **Authors:** Jongjae Lee, Independent Researcher, Seoul, Republic of Korea; corresponding e-mail privat@naver.com; ORCID 0009-0001-2693-1482. Co-authors: none.
- **Funding:** none (“The author received no specific funding for this work.”)
- **Competing interests:** “The author declares that he has no known competing financial interests or personal relationships that could have appeared to influence the work reported in this paper.”
- **Data availability:** Research Data — Option C: data/code deposited in a public repository with a link. Enter the repository URL `https://github.com/leeyonsei78/llm-adaptive-defense/tree/artifact-v1` (release tag `artifact-v1`) and the statement in `declarations_jisa.md`.
- **Generative AI declaration:** confirm “Yes” and paste the Declaration of Generative AI and AI-assisted technologies text; it is also placed in the manuscript immediately before the References.
- **Open access:** choose **Subscription — Nothing to pay ($0)**. Do **not** select the Gold open-access option (APC USD 3,130; amount per the 2026-12-24 scope gate report — confirm on the portal). The journal is hybrid.
- **Suggested reviewers:** optional; none prepared.
- **Peer review type:** single anonymized — the manuscript carries the author name, affiliation, e-mail, ORCID and the public GitHub URL.

## 3. Mandatory checks (automated with `verify_jisa.py`)

Run from the repository root:

```
python3 paper/jisa_submission/verify_jisa.py
```

The script checks:

- prior-journal acronyms and legacy tag/path forms → 0 occurrences in the package content (the verifier scans the DOCX/MD/JSON content only — never file names — and matches acronyms as whole-word tokens and legacy lowercase tag/path forms as substrings); journal names remaining inside cited reference entries are allowed;
- abstract ≤250 words; keywords 1–7; highlights 3–5 bullets with each ≤85 characters;
- the Declaration of Generative AI heading sits immediately before the References (heading sequence check on the DOCX);
- no leftover numeric `[n]` citations; every author–year in-text citation resolves to a reference entry and every reference is cited;
- reference list is alphabetical;
- required sections present (Abstract, Keywords, Highlights text is separate, Declarations, References, author name/affiliation/ORCID/e-mail, “Independent Researcher”);
- title, abstract, keywords in the DOCX equal the source JSON; DOCX opens and contains 8 tables and 3 figures.

Result of the last run is recorded in the final report (and in `verify_jisa_output.txt` when saved by the run).

## 4. Items the user must confirm / do before Submit

1. **Passport-type photo and author signature/approval** — the journal asks for an author biography ≤100 words plus a passport-type photo. Photo is not prepared; the biography text is ready. The author's own signature/confirmation is given only by the author at submission (the assistant signed nothing).
2. **AI declaration wording** — updated to the latest policy: *Anthropic Claude Opus 5.5* (via Claude Code) for manuscript preparation and experiment assistance. The November blind holdouts were written by Claude Code subagents running *Claude Opus 4.8* (`claude-opus-4-8`) — kept as a factual method record (Section 4.4, 6.5, E5) rather than rewritten. *OpenAI Codex* (code edits to experiment scripts) is kept because it is recorded in the evidence folder (E5/E8). Please confirm these three names are as you want them stated.
3. **Title expansion** — `LLM-Based` → `Large Language Model-Based` (unabbreviated title; the journal does not ban abbreviations but this avoids an undefined abbreviation in the title). Confirm if you prefer the shorter title.
4. **Keyword change** — `Autonomous attack agents` was replaced by `Authentication and access control` to align with the journal's scope topics. Confirm or revert.
5. **Cover-letter date** — 24 December 2026; change if you submit on another day.
6. **Final Submit** — the assistant did not open the portal, create a draft, or click Submit. The author enters the portal, pays nothing (Subscription $0), and clicks Submit.
7. **Journal template/format** — the manuscript is free-format Word (single-column). If the portal or editor asks for their LaTeX/Word template later, the content is in `paper/jisa_submission/jisa_blocks.json`.
8. **Suggested reviewers** — optional; none prepared.
9. **Graphical abstract** — optional; not prepared.
10. **Portal APC label** — verify on the portal that “Subscription — Nothing to pay ($0)” is selected (not the USD 3,130 Gold OA option).

## 5. Changes made for this submission package (vs the base manuscript `8624702`)

- **Framing:** abstract, introduction and contributions (C1–C4) reframed as an *information-security evaluation protocol and design procedure*, not a new AI model or a routine application of an existing model to a standard dataset; the phrase “applied-intelligence problem” was replaced by “information-security design problem”; the conclusion now reads “information-security architecture”.
- **Recent related work:** new Section 2.6 (Recent Work on LLM Security Assurance and Evaluation) discusses and differentiates Li and Fung (2025), Saint-Hilaire et al. (2025), Anbiaee et al. (2026) and Stamnes Karlsen et al. (2026); all four DOIs verified via Crossref on 2026-12-24; references added (35 total).
- **Citations/references:** all numeric `[n]` citations converted to author–year; reference list converted to Elsevier name-date style, alphabetical order.
- **Structure:** Statements and Declarations → Elsevier `Declarations` (competing interest, funding, CRediT, data availability, ethics, acknowledgements) followed by the `Declaration of Generative AI and AI-assisted technologies in the manuscript preparation process` section immediately before the References.
- **Supplementary wording:** “Electronic Supplementary Material (Online Resource 1)” wording removed from the main text (now “Supplementary material”).
- **Highlights, biography, cover letter, declarations, checklist:** new files.
- **Unchanged:** all experimental numbers, tables, figures, supplementary sections and limitations statements; author identity `Jongjae Lee`, `Independent Researcher, Seoul, Republic of Korea`, `privat@naver.com`, ORCID `0009-0001-2693-1482`.
- **Not touched:** `main` and the base branch; the inherited `paper/alt_applied_intelligence/` files remain on the base branch as history and are not part of this package.
