#!/usr/bin/env python3
"""Two-slide socialisation deck: the concept, for people who are not in the room.

    python build_outreach.py    -> legacy-outreach.pptx

These get forwarded without a presenter, so each slide has to stand on its own,
and slide 1 has to work if it is the only one anybody looks at.

Deliberately absent: the claim taxonomy, the six adversary scenarios, the
instruction encoding, the evidence register map. That is the technical
conversation, not the one that wins converts.
"""

from __future__ import annotations

from pptx import Presentation
from pptx.enum.text import PP_ALIGN
from pptx.util import Inches, Pt

from style import (  # noqa: F401
    ACCENT, BAD, BODY_W, GOOD, H, INK, MARGIN, MUTED, PAPER, RULE, W,
    Presentation as _P, RGBColor, blank, para, rich, textbox,
)

OUT = "legacy-outreach.pptx"

MISSING = RGBColor(0xA8, 0x2F, 0x2F)
LAYER_OK_BG = RGBColor(0xF2, 0xF4, 0xF5)
LAYER_GAP_BG = RGBColor(0xFB, 0xEE, 0xEE)


def title_block(slide, kicker, title, sub=None):
    """Returns the y at which body content may start."""
    tf = textbox(slide, MARGIN, Inches(0.55), BODY_W, Inches(0.3))
    para(tf, kicker.upper(), size=12, bold=True, color=ACCENT, first=True,
         space_after=0)
    tf = textbox(slide, MARGIN, Inches(0.92), BODY_W, Inches(0.55))
    para(tf, title, size=34, bold=True, first=True, space_after=0)
    top = Inches(1.58)
    if sub:
        tf = textbox(slide, MARGIN, top, BODY_W, Inches(0.4))
        para(tf, sub, size=17, color=MUTED, first=True, space_after=0)
        top += Inches(0.46)
    return top


# --------------------------------------------------------------- slide one

def slide_gap(prs):
    s = blank(prs)
    top = title_block(
        s, "the problem",
        "Entropy evidence needs source context",
    )

    layers = [
        ("Workload and application attestation", "standardised", False),
        ("Confidential computing   ·   CoVE, TDX, SEV", "standardised", False),
        ("Platform and firmware   ·   DICE, SPDM, TPM", "standardised", False),
        ("Entropy source", "no standardised evidence", True),
    ]

    row_h = Inches(0.82)
    gap = Inches(0.12)
    for i, (label, status, missing) in enumerate(layers):
        y = top + Inches(0.25) + i * (row_h + gap)
        shp = s.shapes.add_shape(5, MARGIN, y, BODY_W, row_h)
        shp.fill.solid()
        shp.fill.fore_color.rgb = LAYER_GAP_BG if missing else LAYER_OK_BG
        shp.line.color.rgb = MISSING if missing else RULE
        shp.line.width = Pt(2 if missing else 1)
        shp.shadow.inherit = False
        shp.text_frame.word_wrap = True

        tf = textbox(s, MARGIN + Inches(0.32), y + Inches(0.24), Inches(7.2), Inches(0.4))
        para(tf, label, size=17, bold=missing,
             color=MISSING if missing else INK, first=True, space_after=0)

        tf = textbox(s, MARGIN + BODY_W - Inches(4.3), y + Inches(0.25),
                     Inches(4.0), Inches(0.4))
        para(tf, status, size=14, bold=missing,
             color=MISSING if missing else MUTED, first=True, space_after=0,
             align=PP_ALIGN.RIGHT)

    body_top = top + Inches(0.25) + 4 * (row_h + gap) + Inches(0.24)
    tf = textbox(s, MARGIN, body_top, BODY_W, Inches(1.4))
    rich(tf, [("Every key, nonce and session above is worth exactly what that "
               "bottom layer is worth.", True, INK)],
         size=19, first=True, space_after=9)
    rich(tf, [("It is also the only layer with no standard way to report its "
               "state. Entropy sources are certified once, at manufacture, and "
               "never asked again — while the physics they depend on drifts "
               "with temperature, voltage and age.", False, INK)],
         size=17, space_after=0)


# --------------------------------------------------------------- slide two

def slide_proposal(prs):
    s = blank(prs)
    title_block(
        s, "the proposal",
        "ZKee — Entropy Evidence",
        "A small RISC-V extension. Three ideas, none of them about any "
        "particular kind of entropy source.",
    )

    cols = [
        ("A proposed interface",
         "Four instructions that export entropy-source evidence from inside "
         "the CPU, where SPDM and PCIe-level protocols cannot reach. Register "
         "read-outs: no keys, no signatures, no memory access."),
        ("Source-reported measurements",
         "Min-entropy estimate, health-test state, and the physical conditions "
         "at the moment of sampling. Statistics alone do not tell you what the "
         "source is doing."),
        ("Transaction and source scope",
         "On every key generation, or on a policy interval. Certification is "
         "static; a degrading source is not."),
    ]

    col_gap = Inches(0.4)
    col_w = (BODY_W - col_gap * 2) / 3
    col_top = Inches(2.35)
    for i, (head, body) in enumerate(cols):
        left = MARGIN + i * (col_w + col_gap)
        bar = s.shapes.add_shape(1, left, col_top, col_w, Pt(3))
        bar.fill.solid()
        bar.fill.fore_color.rgb = ACCENT
        bar.line.fill.background()
        bar.shadow.inherit = False

        tf = textbox(s, left, col_top + Inches(0.22), col_w, Inches(1.6))
        para(tf, head, size=17, bold=True, color=ACCENT, first=True, space_after=6)
        para(tf, body, size=15, color=INK, space_after=0)

    strip_top = Inches(4.45)
    strip = s.shapes.add_shape(5, MARGIN, strip_top, BODY_W, Inches(1.5))
    strip.fill.solid()
    strip.fill.fore_color.rgb = RGBColor(0xEC, 0xF2, 0xF2)
    strip.line.color.rgb = ACCENT
    strip.line.width = Pt(1)
    strip.shadow.inherit = False
    strip.text_frame.word_wrap = True

    tf = textbox(s, MARGIN + Inches(0.35), strip_top + Inches(0.26),
                 BODY_W - Inches(0.7), Inches(1.1))
    rich(tf, [("It slides under DICE. ", True, ACCENT),
              ("Entropy evidence becomes one more package in the attestation "
               "chain that already exists. Everything above is unchanged.",
               False, INK)],
         size=16, first=True, space_after=7)
    rich(tf, [("It applies to any hardware entropy source. ", True, ACCENT),
              ("Existing TRNGs benefit first — this is not a proposal about "
               "quantum, or about any one vendor's silicon.", False, INK)],
         size=16, space_after=0)

    tf = textbox(s, MARGIN, Inches(6.15), BODY_W, Inches(0.9))
    rich(tf, [("Scope, stated up front: ", True, MUTED),
              ("the evidence reports what the source says about itself, and "
               "which delivered bits that report refers to. It is not a proof "
               "of min-entropy, and no interface that reports on an output can "
               "prove unpredictability.", False, MUTED)],
         size=13, first=True, space_after=5)
    rich(tf, [("Working name ZKee. A prototype implementing the instructions "
               "runs on the Spike RISC-V simulator today.", False, MUTED)],
         size=13, space_after=0)


def main() -> None:
    prs = Presentation()
    prs.slide_width, prs.slide_height = W, H
    slide_gap(prs)
    slide_proposal(prs)
    prs.save(OUT)
    print(f"wrote {OUT}  (2 slides)")


if __name__ == "__main__":
    main()
