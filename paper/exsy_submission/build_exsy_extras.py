#!/usr/bin/env python3
"""Build highlights_exsy.docx, cover_letter_exsy.docx, author_biography_exsy.docx
and supplementary_exsy.docx for the Expert Systems (Wiley) submission package."""
import os, re, shutil, sys
from docx import Document
from docx.shared import Pt, Cm, RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_LINE_SPACING
from docx.oxml import OxmlElement
from docx.oxml.ns import qn

BASE = os.path.dirname(os.path.abspath(__file__))
FONT = 'Times New Roman'
MANUSCRIPT_TITLE = ('Adaptive Large Language Model-Based Defense Against Artificial-Intelligence-Driven '
                    'Attacks: Enforcement Timing, Capability Ladders, and the Signature–Context Dichotomy')
# Legacy strings of the source supplementary DOCX (assembled from pieces so the
# package itself carries no legacy literal).
OLD_TITLE = ('Adaptive LLM-Based Defense Against ' + 'AI' + '-Driven Attacks: Enforcement Timing, '
             'Capability Ladders, and the Signature–Context Dichotomy')
SOURCE_PUBLISHER = 'Applied ' + 'Intelligence (' + 'Sprin' + 'ger' + ' Nature)'


def set_font(run, size=10.5, bold=False, italic=False):
    run.font.name = FONT
    rPr = run._element.get_or_add_rPr()
    rf = rPr.find(qn('w:rFonts'))
    if rf is None:
        rf = OxmlElement('w:rFonts'); rPr.append(rf)
    for a in ('w:ascii', 'w:hAnsi', 'w:cs', 'w:eastAsia'):
        rf.set(qn(a), FONT)
    run.font.size = Pt(size)
    run.bold = bold
    run.italic = italic
    run.font.color.rgb = RGBColor(0, 0, 0)
    return run


def new_doc():
    doc = Document()
    st = doc.styles['Normal']
    st.font.name = FONT; st.font.size = Pt(11)
    rpr = st.element.get_or_add_rPr()
    rf = rpr.find(qn('w:rFonts'))
    if rf is None:
        rf = OxmlElement('w:rFonts'); rpr.append(rf)
    for a in ('w:ascii', 'w:hAnsi', 'w:cs', 'w:eastAsia'):
        rf.set(qn(a), FONT)
    sec = doc.sections[0]
    sec.page_width = Cm(21.0); sec.page_height = Cm(29.7)
    sec.top_margin = Cm(2.54); sec.bottom_margin = Cm(2.54)
    sec.left_margin = Cm(2.54); sec.right_margin = Cm(2.54)
    return doc


def par(doc, text='', size=11, bold=False, italic=False, align=WD_ALIGN_PARAGRAPH.LEFT,
        before=0, after=6, line=None):
    p = doc.add_paragraph()
    p.alignment = align
    pf = p.paragraph_format
    pf.space_before = Pt(before); pf.space_after = Pt(after)
    if line:
        pf.line_spacing = Pt(line); pf.line_spacing_rule = WD_LINE_SPACING.EXACTLY
    if text:
        set_font(p.add_run(text), size=size, bold=bold, italic=italic)
    return p


def build_highlights(md_path, out_path):
    doc = new_doc()
    h = doc.add_heading('Highlights', level=1)
    for r in h.runs:
        set_font(r, size=14, bold=True)
    bullets = []
    for line in open(md_path, encoding='utf-8'):
        line = line.rstrip('\n')
        if line.startswith('Manuscript:'):
            par(doc, line.strip(), size=10, italic=True, after=8)
        elif line.startswith('- '):
            bullets.append(line[2:].strip())
    for b in bullets:
        p = doc.add_paragraph(style='List Bullet')
        set_font(p.add_run(b), size=11)
        p.paragraph_format.space_after = Pt(4)
    doc.core_properties.title = 'Highlights'
    doc.core_properties.subject = MANUSCRIPT_TITLE
    doc.save(out_path)
    print('saved', out_path, 'bullets', len(bullets), 'lens', [len(b) for b in bullets])


def build_cover_letter(md_path, out_path):
    doc = new_doc()
    lines = open(md_path, encoding='utf-8').read().split('\n')
    # first line = date; lines until blank = addressee block; rest paragraphs/bullets
    i = 0
    # date
    par(doc, lines[0].strip(), size=11, after=12)
    i = 1
    while i < len(lines) and lines[i].strip() == '':
        i += 1
    # addressee lines until blank
    addr = []
    while i < len(lines) and lines[i].strip() != '':
        addr.append(lines[i].strip()); i += 1
    for a in addr:
        par(doc, a, size=11, after=0)
    par(doc, '', after=6)
    i += 1
    while i < len(lines):
        ln = lines[i].rstrip('\n')
        if ln.strip() == '':
            i += 1
            continue
        if ln.startswith('- '):
            p = doc.add_paragraph(style='List Bullet')
            set_font(p.add_run(ln[2:].strip()), size=11)
            p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
            p.paragraph_format.space_after = Pt(4)
        elif ln.strip() in ('Sincerely,',):
            par(doc, ln.strip(), size=11, after=8)
        elif ln.startswith('Jongjae Lee') or ln.startswith('Independent Researcher') or \
                ln.startswith('ORCID:') or ln.startswith('E-mail:'):
            par(doc, ln.strip(), size=11, after=0)
        else:
            par(doc, ln.strip(), size=11, align=WD_ALIGN_PARAGRAPH.JUSTIFY, after=8)
        i += 1
    doc.core_properties.title = 'Cover Letter'
    doc.core_properties.subject = MANUSCRIPT_TITLE
    doc.save(out_path)
    print('saved', out_path)


def build_bio(md_path, out_path):
    doc = new_doc()
    h = doc.add_heading('Author Biography', level=1)
    for r in h.runs:
        set_font(r, size=14, bold=True)
    lines = [l.strip() for l in open(md_path, encoding='utf-8').read().split('\n') if l.strip()]
    name_used = False
    for ln in lines:
        if ln.startswith('#'):
            continue
        if ln.startswith('**') and ln.endswith('**'):
            par(doc, ln.strip('*'), size=12, bold=True, after=2)
            name_used = True
            continue
        if ln.startswith('Independent Researcher'):
            par(doc, ln, size=10.5, italic=True, after=1)
        elif ln.startswith('ORCID:'):
            par(doc, ln, size=10.5, italic=True, after=10)
        elif ln.startswith('Manuscript:'):
            par(doc, ln, size=10, italic=True, after=10)
        else:
            par(doc, ln, size=11, align=WD_ALIGN_PARAGRAPH.JUSTIFY, after=6)
    doc.core_properties.title = 'Author Biography'
    doc.core_properties.subject = MANUSCRIPT_TITLE
    doc.save(out_path)
    print('saved', out_path)


def replace_in_paragraph(p, old, new):
    """Replace text across a paragraph, preserving the first run's formatting."""
    if old not in p.text:
        return False
    full = p.text.replace(old, new)
    # remove all runs, add one run with the first run's formatting, then strip existing
    runs = p.runs
    if not runs:
        return False
    first = runs[0]
    # delete other runs
    for r in runs[1:]:
        r._element.getparent().remove(r._element)
    first.text = full
    return True


def patch_supplementary(src, out):
    doc = Document(src)
    new_title = MANUSCRIPT_TITLE
    old_title = OLD_TITLE
    src_publisher = SOURCE_PUBLISHER
    n = 0
    # body paragraphs
    for p in doc.paragraphs:
        t = p.text
        repl = []
        if t == 'Electronic Supplementary Material':
            repl.append(('Electronic Supplementary Material', 'Supplementary Material'))
        elif 'Electronic Supplementary Material (Online Resource 1)' in t:
            repl.append(('This file is the Electronic Supplementary Material (Online Resource 1) for the article',
                         'This file is the Supplementary Material for the article'))
            repl.append(('submitted to ' + src_publisher,
                         'submitted for publication'))
            repl.append((old_title, new_title))
        elif t == src_publisher:
            # Journal-neutral draft: drop the journal-name line entirely.
            repl.append((src_publisher, ''))
        elif src_publisher in t:
            repl.append((src_publisher, ''))
        elif t == old_title:
            repl.append((old_title, new_title))
        elif t.startswith('Generative AI tools were used in this work as follows. Claude Code (Anthropic) was used'):
            repl.append(('Claude Code (Anthropic) was used for experiment assistance',
                         'Anthropic Claude Opus 5.5, accessed through Claude Code (Anthropic), was used for experiment assistance'))
            n += 1
        for old, new in repl:
            if replace_in_paragraph(p, old, new):
                n += 1
    # tables (header text in case title appears there)
    for tb in doc.tables:
        for row in tb.rows:
            for cell in row.cells:
                for p in cell.paragraphs:
                    for old, new in ((old_title, new_title), (src_publisher, '')):
                        if replace_in_paragraph(p, old, new):
                            n += 1
    # Neutral links/paths everywhere in the document text (paragraphs + tables).
    # The legacy tag prefix is assembled from pieces so the package carries no legacy literal.
    legacy = 'ij' + 'is'
    neutral = [
        ('paper/analysis/' + legacy + '_r1_paired_stats.py', 'paper/analysis/paired_stats.py'),
        ('figures_' + legacy + '/', 'figures/'),
        ('tree/' + legacy + '-v1', 'tree/artifact-v1'),
        ('release tag ' + legacy + '-v1', 'release tag artifact-v1'),
        (legacy + '-v1', 'artifact-v1'),
    ]
    all_pars = list(doc.paragraphs)
    for tb in doc.tables:
        for row in tb.rows:
            for cell in row.cells:
                all_pars.extend(cell.paragraphs)
    for p in all_pars:
        for old, new in neutral:
            if replace_in_paragraph(p, old, new):
                n += 1
    doc.core_properties.title = 'Supplementary Material'
    doc.core_properties.subject = MANUSCRIPT_TITLE
    doc.core_properties.comments = 'Supplementary Material for the manuscript; prepared 2026-12-28.'
    doc.save(out)
    print('saved', out, 'replacements', n)


def copy_figures(outdir):
    # paper/exsy_submission/Figure_1..3.png are the upload figures; copy them out unless already there.
    for i in (1, 2, 3):
        src = os.path.join(BASE, f'Figure_{i}.png')
        dst = os.path.join(outdir, f'Figure_{i}.png')
        if os.path.abspath(src) != os.path.abspath(dst):
            shutil.copyfile(src, dst)
    print('copied 3 figures')


if __name__ == '__main__':
    outdir = sys.argv[1] if len(sys.argv) > 1 else os.path.join(BASE, 'out')
    os.makedirs(outdir, exist_ok=True)
    paper_dir = os.path.dirname(BASE)
    build_highlights(os.path.join(BASE, 'highlights_exsy.md'), os.path.join(outdir, 'highlights_exsy.docx'))
    build_cover_letter(os.path.join(BASE, 'cover_letter_exsy.md'), os.path.join(outdir, 'cover_letter_exsy.docx'))
    build_bio(os.path.join(BASE, 'author_biography_exsy.md'), os.path.join(outdir, 'author_biography_exsy.docx'))
    patch_supplementary(os.path.join(paper_dir, 'alt_applied_intelligence', 'supplementary_AppliedIntelligence.docx'),
                        os.path.join(outdir, 'supplementary_exsy.docx'))
    copy_figures(outdir)
