from __future__ import annotations

from typing import Any


def _norm_rel(f: str | None) -> str:
    if not f:
        return ""
    return str(f).replace("\\", "/").strip().lstrip("/")


def _primary_line(fin: dict[str, Any]) -> int | None:
    ap = fin.get("attack_path")
    if isinstance(ap, list) and ap:
        step0 = ap[0]
        if isinstance(step0, dict):
            ln = step0.get("line")
            try:
                n = int(ln)
                return n if n > 0 else None
            except (TypeError, ValueError):
                return None
    return None


def dedupe_rule_findings(rule_findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Drop duplicate rule hits (same file, line, rule_id)."""
    seen: set[tuple[str, int, str]] = set()
    out: list[dict[str, Any]] = []
    for fin in rule_findings:
        rel = _norm_rel(fin.get("source_file"))
        ln = _primary_line(fin) or 0
        rid = str(fin.get("rule_id") or "")
        key = (rel, ln, rid)
        if key in seen:
            continue
        seen.add(key)
        out.append(fin)
    return out


def merge_rule_and_llm_findings(
    rule_findings: list[dict[str, Any]],
    llm_findings: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """
    Combine rule and LLM findings. Rule rows are kept. LLM rows that duplicate
    the same (file, line) as an existing rule finding (±0) are skipped to reduce noise.
    """
    out: list[dict[str, Any]] = []
    rule_keys: set[tuple[str, int]] = set()
    for r in rule_findings:
        rel = _norm_rel(r.get("source_file"))
        ln = _primary_line(r) or 0
        rule_keys.add((rel, ln))
        out.append(r)

    for f in llm_findings:
        rel = _norm_rel(f.get("source_file"))
        ln = _primary_line(f) or 0
        if (rel, ln) in rule_keys and ln > 0:
            continue
        out.append(f)

    return out


def build_rule_hints_for_file(rel: str, rule_findings: list[dict[str, Any]], *, max_lines: int = 24) -> str:
    """Compact bullet list for LLM prompt / agent seed."""
    rel_n = _norm_rel(rel)
    lines_out: list[str] = []
    for fin in rule_findings:
        if _norm_rel(fin.get("source_file")) != rel_n:
            continue
        rid = fin.get("rule_id") or fin.get("title", "")
        ln = _primary_line(fin)
        title = fin.get("title", "")
        if ln:
            lines_out.append(f"- Line {ln} [{rid}]: {title}")
        else:
            lines_out.append(f"- [{rid}]: {title}")
        if len(lines_out) >= max_lines:
            lines_out.append(f"- … ({len(rule_findings)} rule hit(s) for this file; truncated)")
            break
    if not lines_out:
        return ""
    return (
        "Deterministic rule hints for this file (verify; may include false positives; "
        "GitHub Actions `${{ secrets.* }}` references are not literals):\n"
        + "\n".join(lines_out)
    )
