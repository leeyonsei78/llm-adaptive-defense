#!/usr/bin/env python3
"""Build the Journal of Information Security and Applications (Elsevier) manuscript DOCX.

Single-column A4, Times New Roman 10 pt / 12.4 pt leading, 2.54 cm margins.
Elsevier style: decimal section headings, "Table 1"/"Fig. 1" captions,
author–year in-text citations, alphabetical reference list (hanging indent).

Usage:
    python3 build_jisa_docx.py <jisa_blocks.json> <out.docx> <figures_base_dir>
"""
import json, os, re, sys
from docx import Document
from docx.shared import Pt, Cm, RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_LINE_SPACING
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.oxml import OxmlElement
from docx.oxml.ns import qn

FONT = 'Times New Roman'
BODY_PT = 10.0
BODY_LEAD_PT = 12.4
PAGE_W_CM, PAGE_H_CM = 21.0, 29.7
MARG_CM = 2.54
TEXT_W_CM = PAGE_W_CM - 2 * MARG_CM

DECL_LABELS = (
    'Declaration of competing interest', 'Funding',
    'CRediT authorship contribution statement', 'Data availability',
    'Ethics statement', 'Acknowledgements',
)

TBLPR_ORDER = ['tblStyle', 'tblpPr', 'tblOverlap', 'bidiVisual', 'tblStyleRowBandSize',
               'tblStyleColBandSize', 'tblW', 'jc', 'tblCellSpacing', 'tblInd', 'tblBorders',
               'shd', 'tblLayout', 'tblCellMar', 'tblLook', 'tblCaption', 'tblDescription']


def set_run(run, size=BODY_PT, bold=False, italic=False, color=RGBColor(0, 0, 0)):
    run.font.name = FONT
    rPr = run._element.get_or_add_rPr()
    rFonts = rPr.find(qn('w:rFonts'))
    if rFonts is None:
        rFonts = OxmlElement('w:rFonts'); rPr.append(rFonts)
    for a in ('w:ascii', 'w:hAnsi', 'w:cs', 'w:eastAsia'):
        rFonts.set(qn(a), FONT)
    run.font.size = Pt(size)
    run.bold = bold
    run.italic = italic
    run.font.color.rgb = color
    return run


def add_par(doc, text='', size=BODY_PT, bold=False, italic=False, align=WD_ALIGN_PARAGRAPH.JUSTIFY,
            before=0, after=0, line=BODY_LEAD_PT, indent_first=None, left_indent=None,
            keep_next=False):
    p = doc.add_paragraph()
    pf = p.paragraph_format
    pf.alignment = align
    pf.space_before = Pt(before)
    pf.space_after = Pt(after)
    pf.line_spacing = Pt(line)
    pf.line_spacing_rule = WD_LINE_SPACING.EXACTLY
    if indent_first is not None:
        pf.first_line_indent = Cm(indent_first)
    if left_indent is not None:
        pf.left_indent = Cm(left_indent)
    pf.keep_with_next = keep_next
    if text:
        set_run(p.add_run(text), size=size, bold=bold, italic=italic)
    return p


def add_runs(p, parts):
    for text, kw in parts:
        set_run(p.add_run(text), **kw)
    return p


def add_page_field(par):
    def fld(instr):
        r = par.add_run(); fc = OxmlElement('w:fldChar'); fc.set(qn('w:fldCharType'), 'begin'); r._r.append(fc)
        r2 = par.add_run(); it = OxmlElement('w:instrText'); it.set(qn('xml:space'), 'preserve'); it.text = instr; r2._r.append(it)
        r3 = par.add_run(); fs = OxmlElement('w:fldChar'); fs.set(qn('w:fldCharType'), 'separate'); r3._r.append(fs)
        r4 = par.add_run('1')
        r5 = par.add_run(); fe = OxmlElement('w:fldChar'); fe.set(qn('w:fldCharType'), 'end'); r5._r.append(fe)
        for rr in (r, r2, r3, r4, r5):
            set_run(rr, size=9)
    fld(' PAGE ')


def insert_tblpr_child(tblPr, el):
    tag = el.tag.split('}')[-1]
    for child in list(tblPr):
        if child.tag.split('}')[-1] == tag:
            tblPr.remove(child)
    idx = TBLPR_ORDER.index(tag)
    for child in list(tblPr):
        ctag = child.tag.split('}')[-1]
        if ctag in TBLPR_ORDER and TBLPR_ORDER.index(ctag) > idx:
            child.addprevious(el)
            return
    tblPr.append(el)


def set_table_borders(table):
    tblPr = table._tbl.tblPr
    borders = OxmlElement('w:tblBorders')
    for side in ('top', 'bottom'):
        el = OxmlElement(f'w:{side}')
        el.set(qn('w:val'), 'single'); el.set(qn('w:sz'), '8'); el.set(qn('w:space'), '0'); el.set(qn('w:color'), '000000')
        borders.append(el)
    for side in ('left', 'right', 'insideH', 'insideV'):
        el = OxmlElement(f'w:{side}'); el.set(qn('w:val'), 'nil'); borders.append(el)
    insert_tblpr_child(tblPr, borders)


def set_cell_margins(table, top=25, bottom=25, left=50, right=50):
    tblPr = table._tbl.tblPr
    mar = OxmlElement('w:tblCellMar')
    for side, val in (('top', top), ('left', left), ('bottom', bottom), ('right', right)):
        el = OxmlElement(f'w:{side}'); el.set(qn('w:w'), str(val)); el.set(qn('w:type'), 'dxa')
        mar.append(el)
    insert_tblpr_child(tblPr, mar)


def set_fixed_layout(table):
    tblPr = table._tbl.tblPr
    layout = OxmlElement('w:tblLayout'); layout.set(qn('w:type'), 'fixed')
    insert_tblpr_child(tblPr, layout)


def set_cell_bottom_border(cell, sz='6'):
    tcPr = cell._tc.get_or_add_tcPr()
    borders = OxmlElement('w:tcBorders')
    el = OxmlElement('w:bottom')
    el.set(qn('w:val'), 'single'); el.set(qn('w:sz'), sz); el.set(qn('w:space'), '0'); el.set(qn('w:color'), '000000')
    borders.append(el)
    tcPr.append(borders)


def set_repeat_header(row):
    trPr = row._tr.get_or_add_trPr()
    el = OxmlElement('w:tblHeader'); el.set(qn('w:val'), 'true'); trPr.append(el)


def set_cant_split(row):
    trPr = row._tr.get_or_add_trPr()
    el = OxmlElement('w:cantSplit'); el.set(qn('w:val'), 'true'); trPr.append(el)


def disp_width(s):
    return sum(2 if ord(ch) > 127 else 1 for ch in s)


def compute_col_widths(rows, ncol, font_size=8.0, total_cm=TEXT_W_CM):
    min_widths, weights = [], []
    for ci in range(ncol):
        mx = max((disp_width(r[ci]) if ci < len(r) else 0) for r in rows)
        longest_tok = 1
        for r in rows:
            if ci < len(r):
                for tok in r[ci].split():
                    longest_tok = max(longest_tok, disp_width(tok))
        char_cm = font_size * 0.5 * 0.03528
        mw = min(3.4, max(0.65, longest_tok * char_cm + 0.22))
        min_widths.append(mw)
        weights.append((min(mx, 85) + 4) ** 0.85)
    if sum(min_widths) > total_cm:
        sc = total_cm / sum(min_widths)
        return [w * sc for w in min_widths]
    remaining = total_cm - sum(min_widths)
    sw = sum(weights)
    widths = [min_widths[i] + remaining * weights[i] / sw for i in range(ncol)]
    sc = total_cm / sum(widths)
    return [w * sc for w in widths]


def add_table(doc, caption, rows, tlabel):
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.LEFT
    pf = p.paragraph_format
    pf.space_before = Pt(10); pf.space_after = Pt(3); pf.line_spacing = Pt(11)
    pf.line_spacing_rule = WD_LINE_SPACING.EXACTLY
    pf.keep_with_next = True
    add_runs(p, [(f'Table {tlabel} ', dict(size=9.5, bold=True)),
                 (caption, dict(size=9.5, bold=False))])
    ncol = max(len(r) for r in rows)
    table = doc.add_table(rows=len(rows), cols=ncol)
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    table.autofit = False
    set_fixed_layout(table); set_table_borders(table); set_cell_margins(table)
    lfont = 8.0 if ncol >= 7 else (8.2 if ncol == 6 else 8.5)
    widths = compute_col_widths(rows, ncol, font_size=lfont, total_cm=TEXT_W_CM)
    tblGrid = table._tbl.tblGrid
    for gi, gc in enumerate(tblGrid.findall(qn('w:gridCol'))):
        gc.set(qn('w:w'), str(int(round(widths[gi] * 567))))
    for tr in table.rows:
        for ci, cell in enumerate(tr.cells):
            cell.width = Cm(widths[ci])
    for ri, row in enumerate(rows):
        tr = table.rows[ri]
        set_cant_split(tr)
        if ri == 0:
            set_repeat_header(tr)
        for ci in range(ncol):
            cell = tr.cells[ci]
            txt = row[ci] if ci < len(row) else ''
            cp = cell.paragraphs[0]
            cpf = cp.paragraph_format
            cpf.space_after = Pt(0); cpf.space_before = Pt(0)
            cpf.line_spacing = Pt(lfont * 1.15); cpf.line_spacing_rule = WD_LINE_SPACING.EXACTLY
            cp.alignment = WD_ALIGN_PARAGRAPH.LEFT
            set_run(cp.add_run(txt), size=lfont, bold=(ri == 0))
            if ri == 0:
                set_cell_bottom_border(cell)


def add_figure(doc, path, caption, flabel, base_dir, width_cm=14.5):
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    pf = p.paragraph_format
    pf.space_before = Pt(10); pf.space_after = Pt(3); pf.keep_with_next = True
    run = p.add_run()
    fig_path = os.path.join(base_dir, path)
    if not os.path.exists(fig_path):
        # Block paths are neutral (figures/...); the upload figures sit next to this builder.
        fig_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), f'Figure_{flabel}.png')
    run.add_picture(fig_path, width=Cm(width_cm))
    cp = doc.add_paragraph()
    cp.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
    cpf = cp.paragraph_format
    cpf.space_before = Pt(0); cpf.space_after = Pt(10); cpf.line_spacing = Pt(11)
    cpf.line_spacing_rule = WD_LINE_SPACING.EXACTLY
    cap = caption.rstrip('.')
    add_runs(cp, [(f'Fig. {flabel} ', dict(size=9.5, bold=True)), (cap, dict(size=9.5))])


def build(data_path, out_path, base_dir):
    data = json.load(open(data_path, encoding='utf-8'))
    front, blocks, refs = data['front'], data['blocks'], data['references']

    doc = Document()
    st = doc.styles['Normal']
    st.font.name = FONT; st.font.size = Pt(BODY_PT)
    rpr = st.element.get_or_add_rPr()
    rf = rpr.find(qn('w:rFonts'))
    if rf is None:
        rf = OxmlElement('w:rFonts'); rpr.append(rf)
    for a in ('w:ascii', 'w:hAnsi', 'w:cs', 'w:eastAsia'):
        rf.set(qn(a), FONT)
    st.paragraph_format.space_after = Pt(0); st.paragraph_format.space_before = Pt(0)

    sec = doc.sections[0]
    sec.page_width = Cm(PAGE_W_CM); sec.page_height = Cm(PAGE_H_CM)
    sec.top_margin = Cm(MARG_CM); sec.bottom_margin = Cm(MARG_CM)
    sec.left_margin = Cm(MARG_CM); sec.right_margin = Cm(MARG_CM)
    sec.header_distance = Cm(1.25); sec.footer_distance = Cm(1.25)
    sec.footer.is_linked_to_previous = False
    fp = sec.footer.paragraphs[0]
    fp.alignment = WD_ALIGN_PARAGRAPH.CENTER
    add_page_field(fp)

    cp = doc.core_properties
    cp.title = front['title']
    cp.author = front['author']
    cp.subject = 'Manuscript (prepared 2026-12-24)'
    cp.keywords = front['keywords']
    cp.comments = 'Single anonymized review; subscription model.'

    # ---------------- Title block ----------------
    add_par(doc, front['title'], size=16, bold=True, align=WD_ALIGN_PARAGRAPH.LEFT,
            before=0, after=10, line=20)
    add_par(doc, front['author'], size=12, bold=False, align=WD_ALIGN_PARAGRAPH.LEFT,
            before=0, after=3, line=14)
    add_par(doc, 'Independent Researcher, Seoul, Republic of Korea', size=9.5, italic=True,
            align=WD_ALIGN_PARAGRAPH.LEFT, before=0, after=1, line=11.5)
    add_par(doc, 'E-mail: privat@naver.com  ·  ORCID: 0009-0001-2693-1482', size=9.5, italic=True,
            align=WD_ALIGN_PARAGRAPH.LEFT, before=0, after=14, line=11.5)

    # ---------------- Abstract & Keywords ----------------
    add_par(doc, 'Abstract', size=11, bold=True, align=WD_ALIGN_PARAGRAPH.LEFT,
            before=0, after=3, line=13, keep_next=True)
    add_par(doc, front['abstract'], size=10, align=WD_ALIGN_PARAGRAPH.JUSTIFY,
            before=0, after=8, line=12.4)

    kw = [k.strip() for k in front['keywords'].split(',') if k.strip()]
    kp = doc.add_paragraph()
    kp.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
    kpf = kp.paragraph_format
    kpf.space_before = Pt(0); kpf.space_after = Pt(12)
    kpf.line_spacing = Pt(12.4); kpf.line_spacing_rule = WD_LINE_SPACING.EXACTLY
    add_runs(kp, [('Keywords: ', dict(size=10, bold=True)), ('; '.join(kw), dict(size=10))])

    # ---------------- Body ----------------
    tcount = 0
    fcount = 0
    for b in blocks:
        typ = b['type']
        if typ == 'h1':
            add_par(doc, b['text'], size=12, bold=True, align=WD_ALIGN_PARAGRAPH.LEFT,
                    before=14, after=5, line=14.5, keep_next=True)
        elif typ == 'h2':
            add_par(doc, b['text'], size=10.5, bold=True, italic=True, align=WD_ALIGN_PARAGRAPH.LEFT,
                    before=10, after=3, line=12.8, keep_next=True)
        elif typ == 'p':
            txt = b['text']
            m = re.match(r'^([A-Z][A-Za-z\- ]{2,80}):\s(.*)$', txt)
            pp = doc.add_paragraph()
            pp.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
            ppf = pp.paragraph_format
            ppf.space_before = Pt(0); ppf.space_after = Pt(0)
            ppf.line_spacing = Pt(BODY_LEAD_PT); ppf.line_spacing_rule = WD_LINE_SPACING.EXACTLY
            if m and txt.split(':', 1)[0] in DECL_LABELS:
                ppf.first_line_indent = Cm(0)
                ppf.left_indent = Cm(0.0)
                ppf.space_after = Pt(4)
                add_runs(pp, [(m.group(1) + ': ', dict(size=10, bold=True)), (m.group(2), dict(size=10))])
            else:
                ppf.first_line_indent = Cm(0.5)
                set_run(pp.add_run(txt), size=10)
        elif typ == 'table':
            tcount += 1
            add_table(doc, b['caption'], b['rows'], tcount)
        elif typ == 'note':
            np_ = doc.add_paragraph()
            np_.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
            npf = np_.paragraph_format
            npf.space_before = Pt(2); npf.space_after = Pt(9)
            npf.line_spacing = Pt(10); npf.line_spacing_rule = WD_LINE_SPACING.EXACTLY
            add_runs(np_, [('Note. ', dict(size=8.5, italic=True)), (b['text'], dict(size=8.5))])
        elif typ == 'figure':
            fcount += 1
            add_figure(doc, b['path'], b['caption'], fcount, base_dir)

    # ---------------- References (author–year, alphabetical) ----------------
    add_par(doc, 'References', size=12, bold=True, align=WD_ALIGN_PARAGRAPH.LEFT,
            before=14, after=5, line=14.5, keep_next=True)
    for r in refs:
        rp = doc.add_paragraph()
        rp.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
        rpf = rp.paragraph_format
        rpf.space_before = Pt(0); rpf.space_after = Pt(2.5)
        rpf.line_spacing = Pt(10.4); rpf.line_spacing_rule = WD_LINE_SPACING.EXACTLY
        rpf.left_indent = Cm(0.6); rpf.first_line_indent = Cm(-0.6)
        set_run(rp.add_run(r), size=8.5)

    doc.save(out_path)
    print('saved', out_path, 'tables', tcount, 'figures', fcount, 'refs', len(refs))


if __name__ == '__main__':
    if len(sys.argv) < 4:
        print(__doc__); sys.exit(1)
    build(sys.argv[1], sys.argv[2], sys.argv[3])
