from __future__ import annotations

from typing import Optional

from ct_secure_gen.dataflow.models import FunctionFlowSummary


def format_dataflow_for_llm(
    summaries: list[FunctionFlowSummary],
    *,
    language: str = "python",
    engine_note: Optional[str] = None,
) -> str:
    if not summaries:
        return ""

    if engine_note:
        engine = engine_note
    elif language == "python":
        engine = "Python `ast`"
    else:
        engine = "Tree-sitter (JavaScript / TypeScript)"

    lines: list[str] = [
        f"Automated local dataflow / taint hints ({engine}, intraprocedural only):",
        "- Labels like `param:x` mean taint traced from parameter or binding `x`.",
        "- `http:request` (Python) / similar heuristics may appear when common request objects show up in expressions.",
        "- Empty taint on a sink line often means arguments look constant or unanalyzed (not proof of safety).",
        "- This is NOT a full interprocedural DFG; use it to ground claims, not as sole proof.",
        "",
    ]
    for fn in summaries:
        lines.append(
            f"Function `{fn.name}` (starts line {fn.lineno}), params: {', '.join(fn.params) or '(none)'}"
        )
        if not fn.sink_hits:
            lines.append("  (no tracked sinks matched in this function body)")
            lines.append("")
            continue
        for hit in sorted(fn.sink_hits, key=lambda h: (h.line, h.sink_kind)):
            labels = ", ".join(sorted(hit.taint_labels)) if hit.taint_labels else "(none / constant-like)"
            lines.append(f"  Line {hit.line}: [{hit.sink_kind}] {hit.detail} - arg taint sources: {labels}")
        lines.append("")
    return "\n".join(lines).rstrip()
