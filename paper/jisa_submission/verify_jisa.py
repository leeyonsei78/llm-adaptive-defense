#!/usr/bin/env python3
"""verify_jisa.py — automated checks for the JISA submission package.

Usage (from anywhere):
    python3 paper/jisa_submission/verify_jisa.py [--json out.json]

Exits 0 when all checks pass, 1 otherwise. Files are resolved relative to this
script's directory. The script scans the submission content files (DOCX/MD/JSON)
but not the build scripts or this verifier, whose own source lists the
forbidden literals.
"""
import json
import os
import re
import sys
from collections import Counter

from docx import Document

HERE = os.path.dirname(os.path.abspath(__file__))

CONTENT_FILES = [
    'manuscript_jisa.docx',
    'highlights_jisa.docx',
    'cover_letter_jisa.docx',
    'author_biography_jisa.docx',
    'supplementary_jisa.docx',
    'cover_letter_jisa.md',
    'declarations_jisa.md',
    'submission_checklist_jisa.md',
    'author_biography_jisa.md',
    'highlights_jisa.md',
    'jisa_blocks.json',
]

REQUIRED_FILES = CONTENT_FILES + [
    'verify_jisa.py',
    'build_jisa_docx.py',
    'build_jisa_extras.py',
    'make_jisa_blocks.py',
    'SHA256SUMS_jisa',
    'Figure_1.png', 'Figure_2.png', 'Figure_3.png',
]

FORBIDDEN_SUBSTR = ['Applied Intelligence', 'Springer', 'Yonsei', '연세', 'TBD', 'PLACEHOLDER',
                   # prior-journal traces that tripped the 2026-12-24 package (legacy tag/path forms)
                   'ijis', 'figures_ijis']
FORBIDDEN_TOKEN = ['APIN', 'TDSC', 'IJIS', 'JISA', 'JISAS', 'KSII', 'TIIS']

TITLE = ('Adaptive Large Language Model-Based Defense Against AI-Driven Attacks: '
         'Enforcement Timing, Capability Ladders, and the Signature–Context Dichotomy')

RESULTS = []


def check(name, ok, detail=''):
    RESULTS.append({'check': name, 'pass': bool(ok), 'detail': str(detail)})
    print(('[PASS] ' if ok else '[FAIL] ') + name + ((' — ' + str(detail)) if detail else ''))
    return bool(ok)


def docx_text(path):
    doc = Document(path)
    parts = [p.text for p in doc.paragraphs]
    for t in doc.tables:
        for row in t.rows:
            for cell in row.cells:
                parts.append(cell.text)
    return '\n'.join(parts), doc


def read_text(path):
    if path.endswith('.docx'):
        return docx_text(path)[0]
    with open(path, encoding='utf-8') as f:
        return f.read()


def main():
    # ---------- 0. files ----------
    missing = [f for f in REQUIRED_FILES if not os.path.isfile(os.path.join(HERE, f))]
    check('all required package files present', not missing, missing or 'ok')

    data = json.load(open(os.path.join(HERE, 'jisa_blocks.json'), encoding='utf-8'))
    front, blocks, refs = data['front'], data['blocks'], data['references']

    # ---------- 1. forbidden literals ----------
    hits = []
    for fn in CONTENT_FILES:
        p = os.path.join(HERE, fn)
        if not os.path.isfile(p):
            continue
        txt = read_text(p)
        for w in FORBIDDEN_SUBSTR:
            if w in txt:
                pos = txt.find(w)
                hits.append(f'{fn}: {w!r} …{txt[max(0,pos-30):pos+len(w)+30]!r}')
        for w in FORBIDDEN_TOKEN:
            for m in re.finditer(r'\b' + w + r'\b', txt):
                hits.append(f'{fn}: {w} …{txt[max(0,m.start()-30):m.end()+30]!r}')
    check('forbidden literals in the submission package = 0 (prior journal names, acronyms, legacy paths, rejection traces)',
          not hits, hits[:8] if hits else '0 hits')

    # ---------- 2. abstract / keywords / highlights ----------
    abs_json = front['abstract']
    n_abs = len(abs_json.split())
    check('abstract word count <= 250', n_abs <= 250, f'{n_abs} words')

    manuscript_txt, manuscript_doc = docx_text(os.path.join(HERE, 'manuscript_jisa.docx'))
    paras = [p.text for p in manuscript_doc.paragraphs]
    abs_in_doc = False
    for i, t in enumerate(paras):
        if t == 'Abstract' and i + 1 < len(paras):
            abs_in_doc = (paras[i + 1] == abs_json)
            break
    check('abstract in manuscript DOCX equals source JSON', abs_in_doc)

    kw = [k.strip() for k in re.split(r'[;,]', front['keywords']) if k.strip()]
    check('keywords 1–7', 1 <= len(kw) <= 7, f'{len(kw)} keywords: {kw}')
    check('keywords line present in manuscript DOCX',
          ('Keywords: ' + '; '.join(kw)) in manuscript_txt)

    # highlights
    md_hl = [l[2:].strip() for l in open(os.path.join(HERE, 'highlights_jisa.md'), encoding='utf-8')
             if l.startswith('- ')]
    hl_doc = Document(os.path.join(HERE, 'highlights_jisa.docx'))
    doc_hl = [p.text.strip() for p in hl_doc.paragraphs if p.text.strip() and p.text.strip() != 'Highlights']
    maxlen = max(len(h) for h in md_hl) if md_hl else 0
    check('highlights: 3–5 bullets', 3 <= len(md_hl) <= 5, f'{len(md_hl)} bullets')
    check('each highlight <= 85 characters', maxlen <= 85, f'max {maxlen} chars: {[len(h) for h in md_hl]}')
    check('highlights DOCX equals markdown', doc_hl == md_hl, f'docx={len(doc_hl)} md={len(md_hl)}')
    check('highlights JSON equals markdown', front.get('highlights') == md_hl)

    # ---------- 3. structure: AI declaration immediately before References ----------
    decl_heading = 'Declaration of Generative AI and AI-assisted technologies in the manuscript preparation process'
    idx_ai = next((i for i, t in enumerate(paras) if t.strip() == decl_heading), None)
    idx_ref = next((i for i, t in enumerate(paras) if t.strip() == 'References'), None)
    ok_loc = idx_ai is not None and idx_ref is not None and 0 < (idx_ref - idx_ai) <= 3
    between = paras[idx_ai + 1:idx_ref] if (idx_ai is not None and idx_ref is not None) else []
    ok_loc = ok_loc and all(t.strip() for t in between)
    check('Declaration of Generative AI sits immediately before References', ok_loc,
          f'heading index {idx_ai}, References index {idx_ref}, paragraphs between={len(between)}')
    check('AI declaration names Anthropic Claude Opus 5.5',
          'Anthropic Claude Opus 5.5' in '\n'.join(between))
    check('AI declaration records Claude Opus 4.8 holdout subagents and OpenAI Codex',
          ('Claude Opus 4.8' in '\n'.join(between)) and ('OpenAI Codex' in '\n'.join(between)))
    # heading order in JSON blocks
    h_ai = next((i for i, b in enumerate(blocks) if b['type'] == 'h1' and b['text'] == decl_heading), None)
    tail_types = [b['type'] for b in blocks[h_ai:]] if h_ai is not None else []
    check('JSON block order: AI heading then declaration paragraph(s) last, before References',
          h_ai is not None and tail_types == ['h1', 'p'], tail_types)

    # ---------- 4. author–year citations ----------
    body_parts = []
    for b in blocks:
        if b['type'] in ('p', 'h1', 'h2', 'note'):
            body_parts.append(b.get('text', ''))
        elif b['type'] == 'table':
            for r in b.get('rows', []):
                body_parts.extend(r)
            body_parts.append(b.get('caption', ''))
        elif b['type'] == 'figure':
            body_parts.append(b.get('caption', ''))
    body = '\n'.join(body_parts)

    left_numeric = re.findall(r'\[\d+\]', body)
    check('no leftover numeric [n] citations in body', not left_numeric, left_numeric[:10])

    # reference list: alphabetical, no numbering, year present
    alpha_ok = refs == sorted(refs, key=str.lower)
    check('reference list alphabetical (author–year style)', alpha_ok)
    numbered = [r for r in refs if re.match(r'^\s*\d+[\.\)]\s', r)]
    check('reference list not numbered', not numbered, len(numbered))
    refs_parsed = []
    for r in refs:
        m = re.match(r'^(.+?),\s.*?((?:19|20)\d{2})\.', r)
        if not m:
            m2 = re.search(r'((?:19|20)\d{2})\.', r)
            refs_parsed.append((None, m2.group(1) if m2 else None))
        else:
            refs_parsed.append((m.group(1), m.group(2)))
    no_year = [r for r, (s, y) in zip(refs, refs_parsed) if y is None]
    check('every reference has a year', not no_year, no_year[:3])

    ref_names = set()
    ref_years = set()
    for s, y in refs_parsed:
        if s:
            ref_names.add(s.strip().lower())
        if y:
            ref_years.add(y)
    missing_cited = []
    for r, (s, y) in zip(refs, refs_parsed):
        if not s:
            continue
        sur = s.split(',')[0].strip().lower()
        # surname first token for matching in body (e.g. 'stamnes karlsen' -> also check first word)
        first_word = sur.split()[0]
        found_name = (sur in body.lower()) or (first_word in body.lower())
        found_year = (y in body) if y else False
        if not (found_name and found_year):
            missing_cited.append(f'{s} ({y})')
    check('every reference is cited in the body (surname + year)', not missing_cited, missing_cited[:8])

    # parenthetical citation items
    paren_chunks = re.findall(r'\(((?:[^()]|\([^()]*\))*?(?:19|20)\d{2}[^()]*?)\)', body)
    unresolved = []
    n_items = 0
    skip_pat = re.compile(r'(?:19|20)\d{2}[-/]?\d|temperature|snapshot|UTC|Section|Table|Fig\.|revision|version')
    for chunk in paren_chunks:
        if skip_pat.search(chunk):
            continue
        for item in chunk.split(';'):
            item = item.strip()
            yrs = re.findall(r'(?:19|20)\d{2}', item)
            if not yrs:
                continue
            name = item.split(',')[0].strip()
            name = re.sub(r'\s+et al\.$', '', name).strip()
            name = re.split(r'\s+and\s+', name)[0].strip() if ' and ' in name else name
            # strip leading words like 'see '
            name = re.sub(r'^(?:see|e\.g\.,?)\s+', '', name, flags=re.I).strip()
            if not name or not re.match(r"^[A-ZÀ-ÿ]", name):
                continue
            n_items += 1
            if name.lower() not in ref_names:
                unresolved.append(item)
                continue
            for y in yrs:
                if y not in ref_years:
                    unresolved.append(item)
    check('parenthetical author–year citations resolve to reference entries', not unresolved,
          f'{n_items} items; unresolved={unresolved[:8]}')

    # narrative citations: "Name et al. (YYYY)" / "Name and Name (YYYY)" / "Name (YYYY)"
    narr = re.findall(r'([A-Z][\w\-]+(?:\s+[A-Z][\w\-]+)?)(?:\s+et al\.|\s+and\s+[A-Z][\w\-]+)?\s*\(((?:19|20)\d{2})\)', body)
    narr_bad = []
    for name, y in narr:
        low = name.lower()
        if not any(low == rn or rn.startswith(low + ' ') or low.startswith(rn + ' ') for rn in ref_names):
            narr_bad.append(f'{name} ({y})')
    check('narrative author–year citations resolve to reference entries', not narr_bad, narr_bad[:8])

    # all 4-digit years in body must be reference years (ignore 2048-style numbers)
    years_body = set(re.findall(r'(?<!\d)((?:19\d{2}|20[0-2]\d))(?!\d)', body))
    stray_years = sorted(years_body - ref_years)
    check('all 4-digit years in body belong to a reference entry', not stray_years, stray_years)

    # ---------- 5. identity / title / docx structure ----------
    for needle in ['Jongjae Lee', 'Independent Researcher, Seoul, Republic of Korea',
                   'privat@naver.com', '0009-0001-2693-1482', TITLE]:
        check(f'manuscript DOCX contains {needle[:60]!r}', needle in manuscript_txt)
    check('manuscript title equals expected JISA title', front['title'] == TITLE)
    check('manuscript DOCX structure: 8 tables, 3 inline figures',
          len(manuscript_doc.tables) == 8 and len(manuscript_doc.inline_shapes) == 3,
          f'tables={len(manuscript_doc.tables)} figures={len(manuscript_doc.inline_shapes)}')
    for sec in ['Declarations', 'Declaration of competing interest',
                'Data availability', 'Ethics statement', 'References']:
        check(f'manuscript DOCX has section/label {sec!r}', sec in manuscript_txt)
    check('manuscript DOCX has no "Online Resource" wording (Springer term)', 'Online Resource' not in manuscript_txt)

    # ---------- 6. biography word count ----------
    bio_words = len(front['bio'].split())
    check('author biography <= 100 words', bio_words <= 100, f'{bio_words} words')
    check('biography docx contains the biography text',
          front['bio'] in docx_text(os.path.join(HERE, 'author_biography_jisa.docx'))[0])

    # ---------- 7. cover letter checks ----------
    cl = read_text(os.path.join(HERE, 'cover_letter_jisa.md'))
    cl_doc = docx_text(os.path.join(HERE, 'cover_letter_jisa.docx'))[0]
    check('cover letter requests subscription model ($0)', 'subscription model' in cl.lower() and 'no article publishing charge' in cl.lower())
    check('cover letter mentions recent JISA works (4 surnames)',
          all(x in cl for x in ['Li and Fung', 'Saint-Hilaire', 'Anbiaee', 'Stamnes Karlsen']))
    check('cover letter states independent researcher status', 'Independent Researcher' in cl)
    check('cover letter DOCX built from the markdown (key sentence present)',
          'I request publication under the subscription model' in cl_doc)

    # ---------- 8. summary ----------
    n_fail = sum(1 for r in RESULTS if not r['pass'])
    print(f'\n{len(RESULTS) - n_fail} passed, {n_fail} failed, {len(RESULTS)} checks')
    if '--json' in sys.argv:
        out = sys.argv[sys.argv.index('--json') + 1]
        with open(out, 'w', encoding='utf-8') as f:
            json.dump({'results': RESULTS, 'passed': len(RESULTS) - n_fail, 'failed': n_fail}, f, ensure_ascii=False, indent=1)
        print('wrote', out)
    return 0 if n_fail == 0 else 1


if __name__ == '__main__':
    sys.exit(main())
