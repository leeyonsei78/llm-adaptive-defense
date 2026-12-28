#!/usr/bin/env python3
"""verify_exsy.py — automated checks for the Expert Systems (Wiley) submission package.

Usage (from anywhere):
    python3 paper/exsy_submission/verify_exsy.py [--json verify_exsy_output.json]

Exits 0 when all checks pass, 1 otherwise. Files are resolved relative to this
script's directory.

Scan scope for prior-journal traces: every file in paper/exsy_submission except
this verifier itself (whose source lists the patterns) — deliverable content
files (DOCX text plus every internal XML part such as document.xml and
core.xml, MD, JSON), the build scripts and source dump — and every file name in
the folder. The four cited articles whose reference entries contain the journal
name 'Journal of Information Security and Applications' (with a 10.1016/j.jisa
DOI) are permitted and checked separately: exactly four, inside the Reference
list only, and absent everywhere else.
"""
import hashlib
import json
import os
import re
import sys
import zipfile

from docx import Document

HERE = os.path.dirname(os.path.abspath(__file__))

CONTENT_FILES = [
    'manuscript_exsy.docx',
    'highlights_exsy.docx',
    'cover_letter_exsy.docx',
    'author_biography_exsy.docx',
    'supplementary_exsy.docx',
    'cover_letter_exsy.md',
    'declarations_exsy.md',
    'submission_checklist_exsy.md',
    'author_biography_exsy.md',
    'highlights_exsy.md',
    'exsy_blocks.json',
]

REQUIRED_FILES = CONTENT_FILES + [
    'verify_exsy.py',
    'build_exsy_docx.py',
    'build_exsy_extras.py',
    'make_exsy_blocks.py',
    'main_blocks_source.json',
    'SHA256SUMS_exsy',
    'Figure_1.png', 'Figure_2.png', 'Figure_3.png',
]

FORBIDDEN_SUBSTR = ['Applied Intelligence', 'Springer', 'Yonsei', '연세', 'TBD', 'PLACEHOLDER',
                    'ijis', 'figures_ijis', 'previous submission', 'rejected']
FORBIDDEN_TOKEN = ['APIN', 'TDSC', 'IJIS', 'JISA', 'JISAS', 'KSII', 'TIIS']
FORBIDDEN_NAME_PARTS = ['ijis', 'jisa', 'jisas', 'ksii', 'tiis', 'tdsc', 'apin']

OLD_TITLE_TOKEN = 'AI-Driven'
TITLE = ('Adaptive Large Language Model-Based Defense Against Artificial-Intelligence-Driven '
         'Attacks: Enforcement Timing, Capability Ladders, and the Signature–Context Dichotomy')
JOURNAL_NAME = 'Journal of Information Security and Applications'

ABSTRACT_MIN, ABSTRACT_MAX = 230, 240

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


def docx_xml_text(path):
    """All XML parts inside the DOCX package (document.xml, core.xml, app.xml, ...)."""
    z = zipfile.ZipFile(path)
    parts = []
    for n in z.namelist():
        if n.endswith('.xml') or n.endswith('.rels'):
            parts.append(z.read(n).decode('utf-8', errors='ignore'))
    return '\n'.join(parts)


def docx_core_xml(path):
    return zipfile.ZipFile(path).read('docProps/core.xml').decode('utf-8', errors='ignore')


def read_text(path):
    if path.endswith('.docx'):
        return docx_text(path)[0]
    with open(path, encoding='utf-8') as f:
        return f.read()


def package_files():
    out = []
    for root, dirs, files in os.walk(HERE):
        dirs.sort()
        for f in sorted(files):
            out.append(os.path.join(root, f))
    return out


def scan_text_of(path):
    """Text used by the trace scan: DOCX internal XML, or raw text; binaries skipped."""
    if path.endswith('.docx'):
        return docx_xml_text(path)
    if path.lower().endswith(('.png', '.jpg', '.jpeg', '.zip')):
        return ''
    try:
        with open(path, encoding='utf-8') as f:
            return f.read()
    except UnicodeDecodeError:
        return ''


def sha256_of(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def main():
    # ---------- 0. files ----------
    missing = [f for f in REQUIRED_FILES if not os.path.isfile(os.path.join(HERE, f))]
    check('all required package files present', not missing, missing or 'ok')

    data = json.load(open(os.path.join(HERE, 'exsy_blocks.json'), encoding='utf-8'))
    front, blocks, refs = data['front'], data['blocks'], data['references']

    manuscript_txt, manuscript_doc = docx_text(os.path.join(HERE, 'manuscript_exsy.docx'))
    manuscript_paras = [p.text for p in manuscript_doc.paragraphs]

    # ---------- 1. forbidden traces: content, DOCX internal XML, build files, file names ----------
    self_path = os.path.abspath(__file__)
    hits = []
    ai_driven_hits = []
    scanned = 0
    for p in package_files():
        if os.path.abspath(p) == self_path:
            continue
        scanned += 1
        rel = os.path.relpath(p, HERE)
        txt = scan_text_of(p)
        for w in FORBIDDEN_SUBSTR:
            if w in txt:
                pos = txt.find(w)
                hits.append(f'{rel}: {w!r} ...{txt[max(0, pos - 30):pos + len(w) + 30]!r}')
        for w in FORBIDDEN_TOKEN:
            for m in re.finditer(r'\b' + w + r'\b', txt):
                hits.append(f'{rel}: {w} ...{txt[max(0, m.start() - 30):m.end() + 30]!r}')
        for m in re.finditer(r'\b' + re.escape(OLD_TITLE_TOKEN) + r'\b', txt):
            ai_driven_hits.append(rel)
        # file name itself
        low = rel.lower()
        for w in FORBIDDEN_NAME_PARTS:
            if w in low:
                hits.append(f'file name {rel}: {w!r}')
    check('forbidden traces = 0 in package content, DOCX internal XML and file names',
          not hits, hits[:8] if hits else f'{scanned} files scanned, 0 hits')
    check('old abbreviated title token occurrences = 0 across the package',
          not ai_driven_hits, sorted(set(ai_driven_hits)) or '0 files')

    # allowed journal-name exception: exactly the 4 cited reference entries
    idx_ref = next((i for i, t in enumerate(manuscript_paras) if t.strip() == 'References'), None)
    ref_hits = [t for t in manuscript_paras if JOURNAL_NAME in t]
    refs_ok = (idx_ref is not None and len(ref_hits) == 4
               and all(manuscript_paras.index(t) > idx_ref and '10.1016/j.jisa.' in t for t in ref_hits))
    check('journal-name mentions allowed only as the 4 cited reference entries', refs_ok,
          f'{len(ref_hits)} reference entries')
    other_mentions = []
    for fn in CONTENT_FILES:
        if fn == 'manuscript_exsy.docx':
            continue
        if fn == 'exsy_blocks.json':
            jrefs = [r for r in refs if JOURNAL_NAME in r]
            rest = json.dumps({'front': front, 'blocks': blocks}, ensure_ascii=False)
            if len(jrefs) != 4 or JOURNAL_NAME in rest:
                other_mentions.append(f'exsy_blocks.json (refs={len(jrefs)})')
            continue
        if JOURNAL_NAME in read_text(os.path.join(HERE, fn)):
            other_mentions.append(fn)
    check('journal-name mentions in other content files = 0 (JSON: reference entries only)',
          not other_mentions, other_mentions or '0 files')

    # ---------- 2. title ----------
    check('manuscript JSON title equals the EXSY title', front['title'] == TITLE, front['title'][:70])
    check('manuscript DOCX contains the EXSY title', TITLE in manuscript_txt)
    check('manuscript DOCX core title equals the EXSY title',
          f'<dc:title>{TITLE}</dc:title>' in docx_core_xml(os.path.join(HERE, 'manuscript_exsy.docx')))
    title_in_core = {}
    for fn in ['highlights_exsy.docx', 'cover_letter_exsy.docx', 'author_biography_exsy.docx',
               'supplementary_exsy.docx']:
        title_in_core[fn] = TITLE in docx_core_xml(os.path.join(HERE, fn)) and TITLE in docx_text(os.path.join(HERE, fn))[0]
    check('title in other DOCX files (body + core properties subject)', all(title_in_core.values()), title_in_core)
    title_md = {}
    for fn in ['cover_letter_exsy.md', 'declarations_exsy.md', 'submission_checklist_exsy.md',
               'author_biography_exsy.md', 'highlights_exsy.md']:
        title_md[fn] = TITLE in read_text(os.path.join(HERE, fn))
    check('title in markdown files (cover letter, declarations, checklist, biography, highlights)',
          all(title_md.values()), title_md)

    # ---------- 3. abstract / keywords ----------
    abs_json = front['abstract']
    n_abs = len(abs_json.split())
    check('abstract word count 230–240', ABSTRACT_MIN <= n_abs <= ABSTRACT_MAX, f'{n_abs} words')

    abs_in_doc = False
    for i, t in enumerate(manuscript_paras):
        if t == 'Abstract' and i + 1 < len(manuscript_paras):
            abs_in_doc = (manuscript_paras[i + 1] == abs_json)
            break
    check('abstract in manuscript DOCX equals source JSON', abs_in_doc)

    def defined_at_first_use(abbr, full):
        needle = f'{full} ({abbr})'
        if needle not in abs_json:
            return False, 'definition missing'
        m = re.search(r'(?<![A-Za-z])' + abbr + r'(?![A-Za-z])', abs_json)
        if not m:
            return False, 'abbreviation not used'
        pos = m.start()
        dpos = abs_json.index(needle)
        return dpos <= pos < dpos + len(needle), f'first use at {pos}, definition at {dpos}'

    for abbr, full in (('SQL', 'Structured Query Language'),
                       ('API', 'Application Programming Interface')):
        ok, detail = defined_at_first_use(abbr, full)
        check(f'abstract defines {abbr} at first use ({full})', ok, detail)

    kw = [k.strip() for k in re.split(r'[;,]', front['keywords']) if k.strip()]
    check('keywords 1–7', 1 <= len(kw) <= 7, f'{len(kw)} keywords: {kw}')
    check('keywords line present in manuscript DOCX',
          ('Keywords: ' + '; '.join(kw)) in manuscript_txt)

    # ---------- 4. highlights ----------
    md_hl_lines = open(os.path.join(HERE, 'highlights_exsy.md'), encoding='utf-8').read().split('\n')
    md_hl = [l[2:].strip() for l in md_hl_lines if l.startswith('- ')]
    hl_doc = Document(os.path.join(HERE, 'highlights_exsy.docx'))
    doc_hl_paras = [p.text.strip() for p in hl_doc.paragraphs if p.text.strip() and p.text.strip() != 'Highlights']
    doc_hl = [t for t in doc_hl_paras if not t.startswith('Manuscript:')]
    title_line = 'Manuscript: ' + TITLE
    check('highlights: 3–5 bullets', 3 <= len(md_hl) <= 5, f'{len(md_hl)} bullets')
    maxlen = max(len(h) for h in md_hl) if md_hl else 0
    check('each highlight <= 85 characters', maxlen <= 85, f'max {maxlen} chars: {[len(h) for h in md_hl]}')
    check('highlights DOCX equals markdown', doc_hl == md_hl, f'docx={len(doc_hl)} md={len(md_hl)}')
    check('highlights JSON equals markdown', front.get('highlights') == md_hl)
    check('highlights markdown + DOCX carry the manuscript title line',
          title_line in md_hl_lines and title_line in doc_hl_paras)

    # ---------- 5. structure: AI declaration immediately before References ----------
    decl_heading = 'Declaration of Generative AI and AI-assisted technologies in the manuscript preparation process'
    idx_ai = next((i for i, t in enumerate(manuscript_paras) if t.strip() == decl_heading), None)
    ok_loc = idx_ai is not None and idx_ref is not None and 0 < (idx_ref - idx_ai) <= 3
    between = manuscript_paras[idx_ai + 1:idx_ref] if (idx_ai is not None and idx_ref is not None) else []
    ok_loc = ok_loc and all(t.strip() for t in between)
    check('Declaration of Generative AI sits immediately before References', ok_loc,
          f'heading index {idx_ai}, References index {idx_ref}, paragraphs between={len(between)}')
    check('AI declaration names Anthropic Claude Opus 5.5',
          'Anthropic Claude Opus 5.5' in '\n'.join(between))
    check('AI declaration records Claude Opus 4.8 holdout subagents and OpenAI Codex',
          ('Claude Opus 4.8' in '\n'.join(between)) and ('OpenAI Codex' in '\n'.join(between)))
    h_ai = next((i for i, b in enumerate(blocks) if b['type'] == 'h1' and b['text'] == decl_heading), None)
    tail_types = [b['type'] for b in blocks[h_ai:]] if h_ai is not None else []
    check('JSON block order: AI heading then declaration paragraph(s) last, before References',
          h_ai is not None and tail_types == ['h1', 'p'], tail_types)

    # ---------- 6. author–year citations ----------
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
        first_word = sur.split()[0]
        found_name = (sur in body.lower()) or (first_word in body.lower())
        found_year = (y in body) if y else False
        if not (found_name and found_year):
            missing_cited.append(f'{s} ({y})')
    check('every reference is cited in the body (surname + year)', not missing_cited, missing_cited[:8])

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
            name = re.sub(r'^(?:see|e\.g\.,?)\s+', '', name, flags=re.I).strip()
            if not name or not re.match(r'^[A-ZÀ-ÿ]', name):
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

    narr = re.findall(r'([A-Z][\w\-]+(?:\s+[A-Z][\w\-]+)?)(?:\s+et al\.|\s+and\s+[A-Z][\w\-]+)?\s*\(((?:19|20)\d{2})\)', body)
    narr_bad = []
    for name, y in narr:
        low = name.lower()
        if not any(low == rn or rn.startswith(low + ' ') or low.startswith(rn + ' ') for rn in ref_names):
            narr_bad.append(f'{name} ({y})')
    check('narrative author–year citations resolve to reference entries', not narr_bad, narr_bad[:8])

    years_body = set(re.findall(r'(?<!\d)((?:19\d{2}|20[0-2]\d))(?!\d)', body))
    stray_years = sorted(years_body - ref_years)
    check('all 4-digit years in body belong to a reference entry', not stray_years, stray_years)

    # ---------- 7. identity / docx structure ----------
    for needle in ['Jongjae Lee', 'Independent Researcher, Seoul, Republic of Korea',
                   'privat@naver.com', '0009-0001-2693-1482', TITLE]:
        check(f'manuscript DOCX contains {needle[:60]!r}', needle in manuscript_txt)
    check('manuscript DOCX structure: 8 tables, 3 inline figures',
          len(manuscript_doc.tables) == 8 and len(manuscript_doc.inline_shapes) == 3,
          f'tables={len(manuscript_doc.tables)} figures={len(manuscript_doc.inline_shapes)}')
    for sec in ['Declarations', 'Declaration of competing interest',
                'Data availability', 'Ethics statement', 'References']:
        check(f'manuscript DOCX has section/label {sec!r}', sec in manuscript_txt)
    check('manuscript DOCX has no "Online Resource" wording', 'Online Resource' not in manuscript_txt)
    check('manuscript DOCX carries the artifact-v1 repository link',
          'https://github.com/leeyonsei78/llm-adaptive-defense/tree/artifact-v1' in manuscript_txt)

    # ---------- 8. biography ----------
    bio_words = len(front['bio'].split())
    check('author biography <= 100 words', bio_words <= 100, f'{bio_words} words')
    bio_doc_txt = docx_text(os.path.join(HERE, 'author_biography_exsy.docx'))[0]
    check('biography docx contains the biography text', front['bio'] in bio_doc_txt)
    check('biography markdown/DOCX carry the manuscript title line',
          title_line in read_text(os.path.join(HERE, 'author_biography_exsy.md')) and title_line in bio_doc_txt)

    # ---------- 9. cover letter ----------
    cl = read_text(os.path.join(HERE, 'cover_letter_exsy.md'))
    cl_doc = docx_text(os.path.join(HERE, 'cover_letter_exsy.docx'))[0]
    check('cover letter addresses Expert Systems (Track 2)', ('Expert Systems' in cl) and ('Track 2' in cl))
    check('cover letter requests subscription model ($0)',
          ('subscription model' in cl.lower()) and ('no article publishing charge' in cl.lower()))
    check('cover letter states independent researcher and non-institutional e-mail reason',
          ('Independent Researcher' in cl) and ('privat@naver.com' in cl)
          and ('no institutional affiliation' in cl))
    check('cover letter records pre-submission inquiry, office reply and Free Format submission',
          ('pre-submission inquiry' in cl) and ('EXSYeditorialoffice@wiley.com' in cl)
          and ('Free Format' in cl))
    check('cover letter carries the artifact-v1 repository link',
          'https://github.com/leeyonsei78/llm-adaptive-defense/tree/artifact-v1' in cl)
    check('cover letter mentions the four cited related studies',
          all(x in cl for x in ['Li and Fung', 'Saint-Hilaire', 'Anbiaee', 'Stamnes Karlsen']))
    check('cover letter DOCX built from the markdown (key sentence present)',
          'I request publication under the subscription model' in cl_doc)
    check('cover letter DOCX contains the EXSY title', TITLE in cl_doc)

    # ---------- 10. SHA256SUMS_exsy ----------
    sums = {}
    with open(os.path.join(HERE, 'SHA256SUMS_exsy'), encoding='utf-8') as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            h, fn = line.split(None, 1)
            sums[fn.strip()] = h.strip()
    bad = []
    for fn, h in sums.items():
        p = os.path.join(HERE, fn)
        if not os.path.isfile(p) or sha256_of(p) != h:
            bad.append(fn)
    check('SHA256SUMS_exsy: every entry matches', not bad and len(sums) > 0,
          f'{len(sums) - len(bad)}/{len(sums)} OK' + (f'; bad={bad}' if bad else ''))
    expected_sums = set(CONTENT_FILES + ['Figure_1.png', 'Figure_2.png', 'Figure_3.png'])
    check('SHA256SUMS_exsy lists all deliverable content and figure files',
          set(sums) == expected_sums,
          f'listed {len(sums)}, missing={sorted(expected_sums - set(sums))}, extra={sorted(set(sums) - expected_sums)}')

    # ---------- 11. summary ----------
    n_fail = sum(1 for r in RESULTS if not r['pass'])
    print(f'\n{len(RESULTS) - n_fail} passed, {n_fail} failed, {len(RESULTS)} checks')
    if '--json' in sys.argv:
        out = sys.argv[sys.argv.index('--json') + 1]
        with open(out, 'w', encoding='utf-8') as f:
            json.dump({'results': RESULTS, 'passed': len(RESULTS) - n_fail, 'failed': n_fail},
                      f, ensure_ascii=False, indent=1)
        print('wrote', out)
    return 0 if n_fail == 0 else 1


if __name__ == '__main__':
    sys.exit(main())
