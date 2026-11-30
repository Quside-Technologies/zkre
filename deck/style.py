"""Shared visual language for the ZKee decks.

Neutral styling, no corporate template. Imported by build_deck.py (the
architecture-call deck) and build_outreach.py (the two-slide socialisation
deck) so both stay visually identical.
"""

from __future__ import annotations

from pathlib import Path

from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.oxml.ns import qn
from pptx.util import Emu, Inches, Pt

OUT = Path(__file__).with_name("legacy-concept.pptx")

# ------------------------------------------------------------------ palette
INK = RGBColor(0x1B, 0x26, 0x32)
MUTED = RGBColor(0x6B, 0x72, 0x80)
ACCENT = RGBColor(0x0F, 0x6E, 0x77)
BAD = RGBColor(0xA8, 0x2F, 0x2F)
GOOD = RGBColor(0x2C, 0x6A, 0x3D)
RULE = RGBColor(0xD5, 0xDA, 0xDE)
PAPER = RGBColor(0xFA, 0xFA, 0xF8)

TERM_BG = RGBColor(0x1B, 0x26, 0x32)
TERM_FG = RGBColor(0xE6, 0xE9, 0xEC)
TERM_DIM = RGBColor(0x8A, 0x97, 0xA5)
TERM_HI = RGBColor(0x7F, 0xD1, 0xC3)
TERM_BAD = RGBColor(0xF2, 0x8B, 0x8B)
TERM_OK = RGBColor(0x8E, 0xD9, 0xA6)

FONT = "Arial"
MONO = "Menlo"

W, H = Inches(13.333), Inches(7.5)
MARGIN = Inches(0.85)
BODY_W = W - 2 * MARGIN


# ------------------------------------------------------------------ helpers

def blank(prs: Presentation):
    s = prs.slides.add_slide(prs.slide_layouts[6])
    bg = s.background.fill
    bg.solid()
    bg.fore_color.rgb = PAPER
    return s


def textbox(slide, left, top, width, height):
    tb = slide.shapes.add_textbox(left, top, width, height)
    tf = tb.text_frame
    tf.word_wrap = True
    tf.margin_left = tf.margin_right = tf.margin_top = tf.margin_bottom = 0
    return tf


def para(tf, text, *, size=16, bold=False, color=INK, space_after=6,
         first=False, font=FONT, italic=False, align=PP_ALIGN.LEFT):
    p = tf.paragraphs[0] if first else tf.add_paragraph()
    p.alignment = align
    p.space_after = Pt(space_after)
    r = p.add_run()
    r.text = text
    r.font.size = Pt(size)
    r.font.bold = bold
    r.font.italic = italic
    r.font.color.rgb = color
    r.font.name = font
    return p


def rich(tf, chunks, *, size=16, space_after=6, first=False):
    """One paragraph built from (text, bold, color) chunks."""
    p = tf.paragraphs[0] if first else tf.add_paragraph()
    p.space_after = Pt(space_after)
    for text, bold, color in chunks:
        r = p.add_run()
        r.text = text
        r.font.size = Pt(size)
        r.font.bold = bold
        r.font.color.rgb = color
        r.font.name = FONT
    return p


def heading(slide, title, kicker=None):
    if kicker:
        tf = textbox(slide, MARGIN, Inches(0.52), BODY_W, Inches(0.3))
        para(tf, kicker.upper(), size=11, bold=True, color=ACCENT, first=True,
             space_after=0)
        top = Inches(0.86)
    else:
        top = Inches(0.7)
    tf = textbox(slide, MARGIN, top, BODY_W, Inches(0.7))
    para(tf, title, size=30, bold=True, first=True, space_after=0)
    line = slide.shapes.add_connector(1, MARGIN, top + Inches(0.62),
                                      MARGIN + BODY_W, top + Inches(0.62))
    line.line.color.rgb = RULE
    line.line.width = Pt(1)
    return top + Inches(0.95)


def bullets(slide, top, items, *, size=17, gap=10, width=None):
    tf = textbox(slide, MARGIN, top, width or BODY_W, H - top - Inches(0.6))
    for i, item in enumerate(items):
        if isinstance(item, tuple):
            lead, rest = item
            p = rich(tf, [("•  ", True, ACCENT), (lead, True, INK),
                          (rest, False, INK)],
                     size=size, space_after=gap, first=(i == 0))
        else:
            p = rich(tf, [("•  ", True, ACCENT), (item, False, INK)],
                     size=size, space_after=gap, first=(i == 0))
    return tf


def table(slide, top, rows, cols, col_widths, height=Inches(1.0)):
    shape = slide.shapes.add_table(rows, cols, MARGIN, top,
                                   sum(col_widths, Emu(0)), height)
    tbl = shape.table
    tbl.first_row = True
    tbl.horz_banding = False
    for i, w in enumerate(col_widths):
        tbl.columns[i].width = w
    return tbl


def cell(tbl, r, c, text, *, size=13, bold=False, color=INK, font=FONT,
         fill=None, align=PP_ALIGN.LEFT):
    cl = tbl.cell(r, c)
    cl.vertical_anchor = MSO_ANCHOR.MIDDLE
    cl.margin_left = cl.margin_right = Inches(0.09)
    cl.margin_top = cl.margin_bottom = Inches(0.05)
    if fill is None:
        cl.fill.background()
    else:
        cl.fill.solid()
        cl.fill.fore_color.rgb = fill
    tf = cl.text_frame
    tf.word_wrap = True
    p = tf.paragraphs[0]
    p.alignment = align
    r_ = p.add_run()
    r_.text = text
    r_.font.size = Pt(size)
    r_.font.bold = bold
    r_.font.color.rgb = color
    r_.font.name = font
    return cl


def header_row(tbl, labels, size=12):
    for c, label in enumerate(labels):
        cell(tbl, 0, c, label, size=size, bold=True, color=RGBColor(0xFF, 0xFF, 0xFF),
             fill=INK)


def arrowhead(connector):
    """python-pptx has no line-end API; set the DrawingML attribute directly."""
    ln = connector.line._get_or_add_ln()
    tail = ln.makeelement(qn("a:tailEnd"),
                          {"type": "triangle", "w": "med", "len": "med"})
    ln.append(tail)


def terminal(slide, left, top, width, height, rows, *, size=12, leading=4):
    """Dark console panel. `rows` is a list of [(text, colour), ...] lines."""
    box = slide.shapes.add_shape(5, left, top, width, height)
    box.fill.solid()
    box.fill.fore_color.rgb = TERM_BG
    box.line.fill.background()
    box.shadow.inherit = False

    tf = box.text_frame
    tf.word_wrap = False
    tf.margin_left = tf.margin_right = Inches(0.22)
    tf.margin_top = tf.margin_bottom = Inches(0.16)
    for i, chunks in enumerate(rows):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.alignment = PP_ALIGN.LEFT   # autoshapes default to centred
        p.space_after = Pt(leading)
        for text, colour in chunks:
            r = p.add_run()
            r.text = text
            r.font.size = Pt(size)
            r.font.name = MONO
            r.font.color.rgb = colour
    return box


def chain(slide, top, steps, *, height=Inches(0.62), size=12):
    """A left-to-right pipeline of small labelled boxes."""
    gap = Inches(0.26)
    box_w = (BODY_W - gap * (len(steps) - 1)) / len(steps)
    for i, (label, accent) in enumerate(steps):
        left = MARGIN + i * (box_w + gap)
        shp = slide.shapes.add_shape(5, left, top, box_w, height)
        shp.fill.solid()
        shp.fill.fore_color.rgb = RGBColor(0xEC, 0xF2, 0xF2) if accent else RGBColor(0xF4, 0xF5, 0xF6)
        shp.line.color.rgb = ACCENT if accent else RULE
        shp.line.width = Pt(1.25 if accent else 1)
        shp.shadow.inherit = False
        tf = shp.text_frame
        tf.word_wrap = True
        para(tf, label, size=size, bold=accent, color=ACCENT if accent else INK,
             first=True, space_after=0, align=PP_ALIGN.CENTER)
        if i < len(steps) - 1:
            arrow = slide.shapes.add_connector(
                1, left + box_w + Inches(0.04), top + height / 2,
                left + box_w + gap - Inches(0.04), top + height / 2)
            arrow.line.color.rgb = MUTED
            arrow.line.width = Pt(1.25)
            arrowhead(arrow)


def footnote(slide, text):
    tf = textbox(slide, MARGIN, H - Inches(0.72), BODY_W, Inches(0.4))
    para(tf, text, size=12, color=MUTED, first=True, space_after=0)

