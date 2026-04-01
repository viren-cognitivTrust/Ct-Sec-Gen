from __future__ import annotations

from typing import Any


def _coerce_line(line: Any) -> int | None:
    if line is None:
        return None
    if isinstance(line, int) and line > 0:
        return line
    try:
        n = int(str(line).strip())
        return n if n > 0 else None
    except (TypeError, ValueError):
        return None


def sanitize_finding(finding: dict[str, Any]) -> dict[str, Any]:
    """Normalize attack_path steps to 1..N with valid lines; does not remove whole findings."""
    ap = finding.get("attack_path")
    if not isinstance(ap, list):
        return finding

    new_steps: list[dict[str, Any]] = []
    for step in ap:
        if not isinstance(step, dict):
            continue
        desc = str(step.get("description", "")).strip()
        file_val = step.get("file")
        line_val = _coerce_line(step.get("line"))
        if not desc or line_val is None:
            continue
        new_steps.append(
            {
                "step": 0,
                "description": desc,
                "file": str(file_val).strip() if file_val is not None else "",
                "line": line_val,
            }
        )

    for i, s in enumerate(new_steps, start=1):
        s["step"] = i
    finding["attack_path"] = new_steps
    return finding


def sanitize_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    for f in findings:
        sanitize_finding(f)
    return findings
