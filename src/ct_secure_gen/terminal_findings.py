from __future__ import annotations

import os
import re
import shutil
import sys
from typing import Any

from ct_secure_gen.fix_sections import parse_fix_before_after

# Box drawing (wide support in modern Windows Terminal / PowerShell / most Unix terms)
_TL, _TR, _BL, _BR = "╭", "╮", "╰", "╯"
_H, _V = "─", "│"


def _term_width(default: int = 82) -> int:
    try:
        w = shutil.get_terminal_size(fallback=(default, 24)).columns
        return max(40, min(w - 2, 120))
    except OSError:
        return default


def _wrap_paragraph(text: str, width: int) -> list[str]:
    text = (text or "").replace("\r\n", "\n").replace("\r", "\n").strip()
    if not text:
        return []
    lines: list[str] = []
    for para in text.split("\n"):
        para = para.strip()
        if not para:
            continue
        words = para.split()
        cur = ""
        for w in words:
            test = f"{cur} {w}".strip() if cur else w
            if len(test) <= width:
                cur = test
            else:
                if cur:
                    lines.append(cur)
                if len(w) > width:
                    for i in range(0, len(w), width):
                        lines.append(w[i : i + width])
                    cur = ""
                else:
                    cur = w
        if cur:
            lines.append(cur)
    return lines


def _wrap_code_block(text: str, width: int) -> list[str]:
    raw = (text or "").rstrip()
    if not raw:
        return ["  (empty)"]
    lines: list[str] = []
    for line in raw.splitlines():
        line = line.rstrip("\n")
        indent = "  "
        max_chunk = max(4, width - len(indent))
        if len(line) <= width:
            lines.append(indent + line if line else indent)
            continue
        rest = line
        while rest:
            chunk = rest[:max_chunk]
            rest = rest[max_chunk:]
            lines.append(indent + chunk)
    return lines


def _severity_label(fin: dict[str, Any]) -> str:
    sev = str(fin.get("severity") or "finding").strip().lower()
    return sev.upper() if sev else "FINDING"


def _damage_lines(damage: Any) -> list[str]:
    if damage is None or damage == "":
        return []
    d = str(damage).strip()
    if not d:
        return []
    parts = re.split(r"\n+|(?<=[.!?])\s+", d)
    out = [p.strip() for p in parts if p.strip()]
    return out if out else [d]


def format_finding_terminal_box(
    fin: dict[str, Any],
    index: int,
    *,
    inner_width: int | None = None,
    use_color: bool | None = None,
    total: int | None = None,
) -> str:
    """
    One finding as a framed, sectioned block (stdout-friendly).
    """
    if inner_width is None:
        inner_width = _term_width() - 4
    inner_width = max(36, inner_width)

    if use_color is None:
        use_color = bool(sys.stdout.isatty()) and not (os.environ.get("NO_COLOR", "").strip())

    def row(inner: str, *, bold: bool = False, dim: bool = False) -> str:
        t = inner
        if len(t) > inner_width:
            t = t[:inner_width]
        pad = inner_width - len(t)
        mid = f"{t}{' ' * pad}"
        if use_color:
            if bold:
                mid = f"\033[1;32m{mid}\033[0m"
            elif dim:
                mid = f"\033[2;32m{mid}\033[0m"
            else:
                mid = f"\033[32m{mid}\033[0m"
        return f"{_V} {mid} {_V}"

    def sep() -> str:
        return f"{_V}{_H * (inner_width + 2)}{_V}"

    def section_heading(name: str) -> list[str]:
        return [sep(), row(name, bold=True)]

    top = f"{_TL}{_H * (inner_width + 2)}{_TR}"
    bot = f"{_BL}{_H * (inner_width + 2)}{_BR}"

    title = str(fin.get("title") or "Security finding").strip()
    sev = _severity_label(fin)
    if total is not None and total > 1:
        header = f"Finding {index}/{total} · {sev} — {title}"
    else:
        header = f"{sev} — {title}" if title else f"{sev} — Attack path"

    lines: list[str] = [top, row(header, bold=True)]

    wh = fin.get("what_happens")
    if wh:
        lines.extend(section_heading("WHAT HAPPENS"))
        for ln in _wrap_paragraph(str(wh), inner_width):
            lines.append(row(ln))

    lines.extend(section_heading("HOW THEY DO IT"))
    entry = fin.get("entry_point")
    if entry:
        for ln in _wrap_paragraph(f"Entry -> {entry}", inner_width):
            lines.append(row(ln))
    ap = fin.get("attack_path")
    if isinstance(ap, list):
        for step in ap:
            if isinstance(step, dict):
                n = step.get("step", "?")
                desc = str(step.get("description") or "").strip()
                f = step.get("file")
                ln = step.get("line")
                loc = ""
                if f is not None and str(f).strip():
                    loc = f" ({f}"
                    if ln is not None:
                        loc += f":{ln}"
                    loc += ")"
                frag = f"Step {n} -> {desc}{loc}"
            else:
                frag = f"Step -> {step}"
            for wln in _wrap_paragraph(frag, inner_width):
                lines.append(row(wln))
    sink = fin.get("sink")
    if sink and not (isinstance(ap, list) and ap):
        for ln in _wrap_paragraph(f"Sink -> {sink}", inner_width):
            lines.append(row(ln))
    if not entry and not (isinstance(ap, list) and ap) and not sink:
        lines.append(row("(No attack path steps in this finding.)"))

    dmg = _damage_lines(fin.get("damage"))
    if dmg:
        lines.extend(section_heading("REAL DAMAGE"))
        for item in dmg:
            for wln in _wrap_paragraph(f"→ {item}", inner_width):
                lines.append(row(wln))

    lines.extend(section_heading("EXPLOITABLE NOW?"))
    ex = fin.get("exploitable")
    ex_s = str(ex).strip() if ex is not None else "unknown"
    lines.append(row(ex_s.capitalize() if ex_s.lower() in ("yes", "no") else ex_s))
    reason = fin.get("exploitable_reason")
    if reason:
        for ln in _wrap_paragraph(str(reason), inner_width):
            lines.append(row(ln))

    fix_raw = fin.get("fix")
    before, after_or_plain = parse_fix_before_after(str(fix_raw)) if fix_raw else (None, None)
    lines.extend(section_heading("FIX"))
    if before is not None:
        lines.append(row("Before:", bold=True))
        for cl in _wrap_code_block(before, inner_width):
            lines.append(row(cl))
        lines.append(row("After:", bold=True))
        for cl in _wrap_code_block(after_or_plain or "", inner_width):
            lines.append(row(cl))
    elif after_or_plain:
        for ln in _wrap_paragraph(after_or_plain, inner_width):
            lines.append(row(ln))
    else:
        lines.append(row("(No fix suggested.)"))

    src = fin.get("source_file")
    if src:
        lines.append(sep())
        for ln in _wrap_paragraph(f"Source: {src}", inner_width):
            lines.append(row(ln))

    lines.append(bot)
    return "\n".join(lines)


def format_all_findings_terminal(
    findings: list[dict[str, Any]],
    *,
    inner_width: int | None = None,
) -> str:
    if not findings:
        return ""
    n = len(findings)
    blocks = [
        format_finding_terminal_box(fin, i, inner_width=inner_width, total=n)
        for i, fin in enumerate(findings, start=1)
    ]
    return "\n\n".join(blocks)
