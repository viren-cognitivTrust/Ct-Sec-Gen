from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from fpdf import FPDF

from ct_secure_gen.fix_sections import parse_fix_before_after
from ct_secure_gen.scan_run import ScanResult


def _txt(val: Any, max_len: int = 4000) -> str:
    s = str(val) if val is not None else ""
    s = s.replace("\r\n", "\n").replace("\r", "\n")
    s = s.encode("ascii", "replace").decode("ascii")
    if len(s) > max_len:
        s = s[: max_len - 3] + "..."
    return s


def _multi(pdf: FPDF, line_h: float, text: str, *, max_len: int = 4000) -> None:
    """
    Core PDF fonts (Helvetica, Courier) only support latin-1; sanitize text so
    fpdf2 never raises FPDFUnicodeEncodingException on smart quotes / em dashes.
    """
    pdf.set_x(pdf.l_margin)
    pdf.multi_cell(0, line_h, _txt(text, max_len=max_len))


class _CognitivTrustPDF(FPDF):
    def footer(self) -> None:
        self.set_y(-12)
        self.set_font("Helvetica", "I", 8)
        self.set_text_color(80, 80, 80)
        self.cell(0, 8, _txt(f"Page {self.page_no()}"), align="C")


def render_scan_pdf(result: ScanResult, dest_path: Path) -> None:
    """
    Write a multi-page PDF with a boxed CognitivTrust header and PDF outline
    sections (bookmarks) per major block; navigable in typical PDF viewers.
    """
    pdf = _CognitivTrustPDF()
    pdf.set_auto_page_break(auto=True, margin=18)
    pdf.set_margins(14, 14, 14)
    pdf.add_page()
    lm = pdf.l_margin
    tm = pdf.t_margin
    box_w = pdf.w - pdf.l_margin - pdf.r_margin

    # --- Head box (aligned with margins so body multi_cell has positive width) ---
    pdf.set_draw_color(0, 102, 204)
    pdf.set_fill_color(240, 248, 255)
    pdf.set_line_width(0.6)
    pdf.rect(lm, tm, box_w, 28, style="DF")
    pdf.set_xy(lm, tm + 4)
    pdf.set_font("Helvetica", "B", 20)
    pdf.set_text_color(0, 51, 120)
    pdf.cell(box_w, 10, "CognitivTrust", align="C", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 11)
    pdf.set_text_color(40, 40, 40)
    pdf.cell(box_w, 6, "Security scan report", align="C", new_x="LMARGIN", new_y="NEXT")
    pdf.ln(6)
    pdf.set_x(lm)

    pdf.set_font("Helvetica", "", 10)
    pdf.set_text_color(0, 0, 0)
    _multi(pdf, 5, _txt(f"Tool: {result.tool}  |  Version: {result.version}"))
    _multi(pdf, 5, _txt(f"Scan root: {result.root}"))
    _multi(
        pdf,
        5,
        _txt(
            f"Files discovered: {len(result.files_discovered)}  |  "
            f"Findings: {len(result.findings)}  |  Warnings: {len(result.warnings)}"
        ),
    )
    pdf.ln(4)

    pdf.start_section("Summary")
    pdf.set_font("Helvetica", "", 10)
    summary_lines = [
        f"Total findings: {len(result.findings)}",
        f"Total warnings: {len(result.warnings)}",
    ]
    if result.graph_artifacts:
        summary_lines.append("Graph artifacts:")
        for k, v in sorted(result.graph_artifacts.items()):
            summary_lines.append(f"  - {k}: {v}")
    _multi(pdf, 5, _txt("\n".join(summary_lines)))
    pdf.ln(3)

    if result.warnings:
        pdf.start_section("Warnings")
        pdf.set_font("Helvetica", "", 9)
        for w in result.warnings[:80]:
            _multi(pdf, 4, _txt(f"- {w}"))
        if len(result.warnings) > 80:
            _multi(pdf, 4, _txt(f"... ({len(result.warnings) - 80} more warnings omitted)"))
        pdf.ln(2)

    pdf.start_section("Findings")
    if not result.findings:
        pdf.set_font("Helvetica", "I", 10)
        _multi(pdf, 5, "No findings returned for this scan.")
    else:
        for i, fin in enumerate(result.findings, start=1):
            title = fin.get("title") or "(untitled)"
            sev = fin.get("severity", "")
            src = fin.get("source_file", "")
            pdf.start_section(_txt(f"Finding {i}: {title}", 120))
            pdf.set_font("Helvetica", "B", 9)
            _multi(pdf, 4, _txt(f"Severity: {sev}  |  File: {src}"))
            pdf.set_font("Helvetica", "", 9)
            for key in (
                "confidence",
                "detector_source",
                "rule_id",
                "analysis_mode",
                "entry_point",
                "sink",
                "what_happens",
                "damage",
                "exploitable",
                "exploitable_reason",
            ):
                if key in fin and fin[key] not in (None, ""):
                    _multi(pdf, 4, _txt(f"{key}: {fin[key]}"))
            fix_val = fin.get("fix")
            if fix_val not in (None, ""):
                bef, aft = parse_fix_before_after(str(fix_val))
                if bef is not None:
                    pdf.set_font("Helvetica", "B", 9)
                    _multi(pdf, 4, "fix - Before:")
                    pdf.set_font("Courier", "", 7)
                    for line in str(bef).splitlines():
                        _multi(pdf, 3, _txt(line))
                    pdf.set_font("Helvetica", "B", 9)
                    _multi(pdf, 4, "fix - After:")
                    pdf.set_font("Courier", "", 7)
                    for line in (aft or "").splitlines():
                        _multi(pdf, 3, _txt(line))
                    pdf.set_font("Helvetica", "", 9)
                else:
                    _multi(pdf, 4, _txt(f"fix: {aft}"))
            ap = fin.get("attack_path")
            if isinstance(ap, list) and ap:
                pdf.set_font("Helvetica", "B", 9)
                _multi(pdf, 4, "attack_path:")
                pdf.set_font("Helvetica", "", 8)
                for step in ap[:25]:
                    _multi(pdf, 3, _txt(json.dumps(step, default=str)[:500]))
                if len(ap) > 25:
                    _multi(pdf, 3, _txt(f"... ({len(ap) - 25} more steps)"))
            apv = fin.get("attack_path_validation")
            if isinstance(apv, dict) and apv:
                _multi(pdf, 3, _txt(f"attack_path_validation: {json.dumps(apv, default=str)[:800]}"))
            pdf.ln(2)

    pdf.start_section("Discovered files (excerpt)")
    pdf.set_font("Helvetica", "", 7)
    excerpt = result.files_discovered[:200]
    for fpath in excerpt:
        _multi(pdf, 3, _txt(f"  {fpath}"))
    if len(result.files_discovered) > 200:
        _multi(pdf, 3, _txt(f"... ({len(result.files_discovered) - 200} more files)"))

    dest_path.parent.mkdir(parents=True, exist_ok=True)
    pdf.output(str(dest_path))
