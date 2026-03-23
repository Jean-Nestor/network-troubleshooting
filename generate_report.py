#!/usr/bin/env python3
"""Generate a single-slide PPT report from live scan data or CLI arguments."""

from pptx import Presentation
from pptx.util import Inches, Pt
from pptx.dml.color import RGBColor
from pptx.enum.text import PP_ALIGN, MSO_ANCHOR
from pptx.enum.shapes import MSO_SHAPE
import datetime
import json
import sys


# ── Colors ───────────────────────────────────────────────────────────────
DARK_BG = RGBColor(0x1A, 0x1A, 0x2E)
CARD_BG = RGBColor(0x24, 0x24, 0x3E)
ACCENT = RGBColor(0x00, 0xD4, 0xAA)
WHITE = RGBColor(0xFF, 0xFF, 0xFF)
LIGHT_GRAY = RGBColor(0xBB, 0xBB, 0xCC)
AMBER = RGBColor(0xFF, 0xB8, 0x00)
GREEN = RGBColor(0x00, 0xE6, 0x76)
RED = RGBColor(0xFF, 0x45, 0x45)
HEADER_BG = RGBColor(0x16, 0x16, 0x28)


def _color_for_latency(ms):
    if ms is None:
        return LIGHT_GRAY
    if ms < 50:
        return GREEN
    if ms < 150:
        return ACCENT
    if ms < 300:
        return AMBER
    return RED


def generate_report(scan_data: dict, output_path: str = "Network_Quality_Report.pptx"):
    """Generate a PPTX report from scan state data.

    scan_data should match the structure returned by /api/scan/status:
      host, port, warp, hops, summary, segments, tcp_pings
    """
    prs = Presentation()
    prs.slide_width = Inches(13.333)
    prs.slide_height = Inches(7.5)
    slide = prs.slides.add_slide(prs.slide_layouts[6])  # blank

    bg = slide.background
    fill = bg.fill
    fill.solid()
    fill.fore_color.rgb = DARK_BG

    def add_shape(left, top, width, height, fill_color):
        shape = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, left, top, width, height)
        shape.fill.solid()
        shape.fill.fore_color.rgb = fill_color
        shape.line.fill.background()
        shape.shadow.inherit = False
        return shape

    def add_text(left, top, width, height, text, font_size=12, color=WHITE, bold=False, alignment=PP_ALIGN.LEFT):
        txBox = slide.shapes.add_textbox(left, top, width, height)
        tf = txBox.text_frame
        tf.word_wrap = True
        p = tf.paragraphs[0]
        p.text = text
        p.font.size = Pt(font_size)
        p.font.color.rgb = color
        p.font.bold = bold
        p.alignment = alignment
        return tf

    def add_para(tf, text, font_size=12, color=WHITE, bold=False, space_before=4):
        p = tf.add_paragraph()
        p.text = text
        p.font.size = Pt(font_size)
        p.font.color.rgb = color
        p.font.bold = bold
        p.space_before = Pt(space_before)
        return p

    # Extract data
    host = scan_data.get("host", "unknown")
    port = scan_data.get("port", 0)
    target = f"{host}:{port}"
    sm = scan_data.get("summary", {})
    warp = scan_data.get("warp", {})
    segments = scan_data.get("segments", [])

    warp_status = "ON" if warp and warp.get("active") else "OFF"
    colo = warp.get("colo", "?") if warp else "?"

    # ── Title bar ────────────────────────────────────────────────────────
    add_shape(Inches(0), Inches(0), Inches(13.333), Inches(0.95), HEADER_BG)
    add_text(Inches(0.5), Inches(0.12), Inches(8), Inches(0.5),
             "Network Quality Report", font_size=26, color=ACCENT, bold=True)
    add_text(Inches(0.5), Inches(0.55), Inches(8), Inches(0.35),
             f"{target}  |  WARP: {warp_status} ({colo})  |  "
             f"{sm.get('total_probes', 0)} probes  |  "
             + datetime.datetime.now().strftime("%Y-%m-%d %H:%M"),
             font_size=11, color=LIGHT_GRAY)

    # ── KPI Cards ────────────────────────────────────────────────────────
    card_y = Inches(1.2)
    card_h = Inches(1.3)
    card_w = Inches(2.85)
    gap = Inches(0.25)
    start_x = Inches(0.5)

    avail = sm.get("availability", 0)
    rtt_avg = sm.get("rtt_avg")
    rtt_p95 = sm.get("rtt_p95")
    jitter_avg = sm.get("jitter_avg")
    loss = sm.get("loss_pct", 0)

    kpis = [
        ("AVAILABILITY", f"{avail}%",
         f"{sm.get('total_probes', 0)} probes sent",
         GREEN if avail >= 99 else (AMBER if avail >= 95 else RED)),
        ("AVG LATENCY", f"{rtt_avg} ms" if rtt_avg is not None else "—",
         f"min {sm.get('rtt_min', '—')} / max {sm.get('rtt_max', '—')} ms",
         _color_for_latency(rtt_avg)),
        ("P95 LATENCY", f"{rtt_p95} ms" if rtt_p95 is not None else "—",
         f"p99: {sm.get('rtt_p99', '—')} ms",
         _color_for_latency(rtt_p95)),
        ("JITTER (EWMA)", f"{jitter_avg} ms" if jitter_avg is not None else "—",
         f"max {sm.get('jitter_max', '—')} ms",
         _color_for_latency(jitter_avg) if jitter_avg else LIGHT_GRAY),
    ]

    for i, (label, value, sub, accent_color) in enumerate(kpis):
        x = start_x + i * (card_w + gap)
        add_shape(x, card_y, card_w, card_h, CARD_BG)
        add_text(x + Inches(0.2), card_y + Inches(0.12), card_w, Inches(0.25),
                 label, font_size=9, color=LIGHT_GRAY, bold=True)
        add_text(x + Inches(0.2), card_y + Inches(0.4), card_w, Inches(0.5),
                 value, font_size=32, color=accent_color, bold=True)
        add_text(x + Inches(0.2), card_y + Inches(0.95), card_w, Inches(0.25),
                 sub, font_size=9, color=LIGHT_GRAY)

    # ── Path Segments table ──────────────────────────────────────────────
    table_left = Inches(0.5)
    table_top = Inches(2.8)
    table_w = Inches(7.6)

    if segments:
        rows = len(segments) + 1
        table_h = Inches(0.5 + rows * 0.45)
        add_shape(table_left, table_top, table_w, table_h, CARD_BG)
        add_text(table_left + Inches(0.25), table_top + Inches(0.1), Inches(4), Inches(0.35),
                 "Path Segments", font_size=14, color=ACCENT, bold=True)

        cols = 4
        tbl_shape = slide.shapes.add_table(rows, cols,
                                            table_left + Inches(0.2), table_top + Inches(0.55),
                                            Inches(7.2), Inches(rows * 0.45))
        tbl = tbl_shape.table

        headers = ["Segment", "From → To", "Latency", "Jitter"]
        for c, h in enumerate(headers):
            cell = tbl.cell(0, c)
            cell.text = h
            cell.fill.solid()
            cell.fill.fore_color.rgb = RGBColor(0x30, 0x30, 0x50)
            for p in cell.text_frame.paragraphs:
                p.font.size = Pt(9)
                p.font.bold = True
                p.font.color.rgb = ACCENT
                p.alignment = PP_ALIGN.CENTER
            cell.vertical_anchor = MSO_ANCHOR.MIDDLE

        for r, seg in enumerate(segments, 1):
            lat = seg.get("latency_ms")
            jit = seg.get("jitter_ms")
            row_data = [
                seg.get("label", ""),
                f"{seg.get('from', '?')} → {seg.get('to', '?')}",
                f"{lat} ms" if lat is not None else ("DEAD" if seg.get("status") == "dead" else "—"),
                f"{jit} ms" if jit is not None else "—",
            ]
            for c, val in enumerate(row_data):
                cell = tbl.cell(r, c)
                cell.text = val
                cell.fill.solid()
                cell.fill.fore_color.rgb = CARD_BG
                for p in cell.text_frame.paragraphs:
                    p.font.size = Pt(10)
                    p.font.color.rgb = WHITE
                    p.alignment = PP_ALIGN.CENTER
                    if c == 2:
                        p.font.color.rgb = _color_for_latency(lat)
                cell.vertical_anchor = MSO_ANCHOR.MIDDLE

        # Style table borders
        from pptx.oxml.ns import qn
        from lxml import etree
        for r in range(rows):
            for c in range(cols):
                cell = tbl.cell(r, c)
                tc = cell._tc
                tcPr = tc.get_or_add_tcPr()
                for border_name in ['lnL', 'lnR', 'lnT', 'lnB']:
                    ln = tcPr.find(qn(f'a:{border_name}'))
                    if ln is not None:
                        tcPr.remove(ln)
                    ln = etree.SubElement(tcPr, qn(f'a:{border_name}'), w='6350')
                    solidFill = etree.SubElement(ln, qn('a:solidFill'))
                    etree.SubElement(solidFill, qn('a:srgbClr'), val='3A3A55')

    # ── Summary panel (right side) ───────────────────────────────────────
    assess_left = Inches(8.35)
    assess_top = Inches(2.8)
    assess_w = Inches(4.5)
    assess_h = Inches(3.8)

    add_shape(assess_left, assess_top, assess_w, assess_h, CARD_BG)
    add_text(assess_left + Inches(0.25), assess_top + Inches(0.1), Inches(4), Inches(0.35),
             "Summary", font_size=14, color=ACCENT, bold=True)

    # Build assessment text dynamically
    tf = add_text(assess_left + Inches(0.25), assess_top + Inches(0.5), Inches(4), Inches(3.2),
                  f"Target: {target}", font_size=11, color=WHITE, bold=True)

    if avail >= 99:
        add_para(tf, f"✓  {avail}% availability — connection is stable.",
                 font_size=11, color=GREEN, space_before=10)
    else:
        add_para(tf, f"✗  {avail}% availability — {loss}% packet loss detected.",
                 font_size=11, color=RED, space_before=10)

    if rtt_avg is not None:
        lat_color = _color_for_latency(rtt_avg)
        add_para(tf, f"{'✓' if rtt_avg < 150 else '⚠'}  Average RTT: {rtt_avg} ms (P95: {rtt_p95 or '—'} ms)",
                 font_size=11, color=lat_color, space_before=8)

    if jitter_avg is not None:
        jit_color = GREEN if jitter_avg < 10 else (AMBER if jitter_avg < 30 else RED)
        add_para(tf, f"{'✓' if jitter_avg < 15 else '⚠'}  Jitter (EWMA): {jitter_avg} ms (max {sm.get('jitter_max', '—')} ms)",
                 font_size=11, color=jit_color, space_before=8)

    cf_rtt = sm.get("cf_rtt_avg")
    if cf_rtt is not None:
        add_para(tf, f"  CF PoP RTT: {cf_rtt} ms | CF Jitter: {sm.get('cf_jitter_avg', '—')} ms",
                 font_size=10, color=LIGHT_GRAY, space_before=8)

    add_para(tf, f"WARP: {warp_status}" + (f" ({colo} PoP)" if warp_status == "ON" else ""),
             font_size=10, color=LIGHT_GRAY, space_before=8)

    # ── Footer ───────────────────────────────────────────────────────────
    add_text(Inches(0.5), Inches(6.9), Inches(12), Inches(0.4),
             f"rain Cybersecurity  |  Network Diagnostics  |  {target}  |  "
             + datetime.datetime.now().strftime("%Y-%m-%d %H:%M"),
             font_size=8, color=LIGHT_GRAY, alignment=PP_ALIGN.LEFT)

    prs.save(output_path)
    return output_path


if __name__ == "__main__":
    if len(sys.argv) > 1:
        # Load scan data from JSON file
        with open(sys.argv[1]) as f:
            data = json.load(f)
        out = sys.argv[2] if len(sys.argv) > 2 else "Network_Quality_Report.pptx"
        generate_report(data, out)
        print(f"Saved: {out}")
    else:
        print("Usage: python generate_report.py <scan_data.json> [output.pptx]")
        print("  scan_data.json should contain the output of /api/scan/status")
        sys.exit(1)
