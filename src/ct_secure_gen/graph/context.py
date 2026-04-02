from __future__ import annotations

from pathlib import Path

from ct_secure_gen.graph.repo_index import RepoIndex
from ct_secure_gen.logging_config import get_logger

_log = get_logger("graph.context")


def _read_neighbor_snippet(root: Path, rel_file: str, max_chars: int) -> str:
    path = root / rel_file
    if not path.is_file():
        return ""
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        _log.debug("neighbor read failed %s: %s", rel_file, exc)
        return ""
    if len(text) <= max_chars:
        return text
    return text[:max_chars] + "\n... (truncated for prompt budget)"


def build_file_graph_prompt(
    index: RepoIndex,
    relative_path: str,
    *,
    max_import_snippets: int,
    max_call_hints: int,
) -> str:
    """
    Phase 1–2 context: resolved imports + resolved call targets for THIS file.
    """
    lines: list[str] = [
        "Automated cross-file graph context (best-effort static index; not a full DFG):",
        f"- Current file (relative to scan root): `{relative_path}`",
        "",
    ]

    imps = [e for e in index.import_edges if e.source_file == relative_path and e.resolved_target]
    _log.debug("graph prompt %s: resolved_imports=%s", relative_path, len(imps))
    if imps:
        lines.append("Resolved imports from this file (target exists under scan root):")
        shown = 0
        for e in imps[: max_import_snippets * 2]:
            if shown >= max_import_snippets:
                break
            lines.append(f"  - line {e.line}: `{e.spec}` -> `{e.resolved_target}` ({e.kind})")
            shown += 1
        lines.append("")

    calls = [c for c in index.call_edges if c.caller_file == relative_path]
    resolved_calls = [c for c in calls if c.resolved_callee_file]
    _log.debug(
        "graph prompt %s: call_edges=%s resolved=%s",
        relative_path,
        len(calls),
        len(resolved_calls),
    )
    if resolved_calls:
        lines.append("Static call hints (callee may be in another file; verify in source):")
        for c in resolved_calls[:max_call_hints]:
            loc = ""
            if c.resolved_callee_line:
                loc = f", callee line ~{c.resolved_callee_line}"
            lines.append(
                f"  - line {c.call_line}: `{c.callee_name}()` -> `{c.resolved_callee_file}`"
                f"{loc} [{c.resolution}]"
            )
        if len(resolved_calls) > max_call_hints:
            lines.append(f"  ... ({len(resolved_calls) - max_call_hints} more resolved calls omitted)")
        lines.append("")

    unresolved = [c for c in calls if not c.resolved_callee_file and c.callee_name not in ("print",)]
    if unresolved:
        lines.append(f"Unresolved calls in this file (count={len(unresolved)}); may be builtins, methods, or dynamic.")
        lines.append("")

    if len(lines) <= 4:
        lines.append("(No cross-file import/call edges were resolved for this file.)")
        lines.append("")

    lines.append(
        "Use this section to ground cross-file attack_path steps when a callee or import target is listed; "
        "do not invent other file paths."
    )
    return "\n".join(lines)


def build_neighbor_source_block(
    root: Path,
    index: RepoIndex,
    relative_path: str,
    *,
    max_files: int,
    max_chars_per_file: int,
) -> str:
    """Attach short source excerpts from directly imported files (Phase 1 retrieval)."""
    targets: list[str] = []
    for e in index.import_edges:
        if e.source_file != relative_path:
            continue
        if e.resolved_target and e.resolved_target not in targets:
            targets.append(e.resolved_target)
    if not targets:
        return ""

    lines: list[str] = [
        "Related file excerpts (from resolved imports; truncated):",
        "",
    ]
    for tgt in targets[:max_files]:
        snippet = _read_neighbor_snippet(root, tgt, max_chars_per_file)
        if not snippet.strip():
            continue
        lines.append(f"--- begin `{tgt}` ---")
        lines.append(snippet.rstrip())
        lines.append(f"--- end `{tgt}` ---")
        lines.append("")
        _log.debug("neighbor excerpt attached: %s chars=%s", tgt, len(snippet))
    if len(lines) <= 3:
        return ""
    return "\n".join(lines).rstrip()


def build_interprocedural_hint_block(
    index: RepoIndex,
    relative_path: str,
    *,
    max_rows: int,
) -> str:
    """
    Phase 3: lightweight interprocedural narrative from call graph only (no full taint fixpoint).
    """
    rows: list[str] = []
    for c in index.call_edges:
        if c.caller_file != relative_path:
            continue
        if not c.resolved_callee_file:
            continue
        if c.resolved_callee_file == relative_path:
            continue
        rows.append(
            f"- At line {c.call_line} this file calls `{c.callee_name}` "
            f"-> `{c.resolved_callee_file}`"
            + (f" (definition ~line {c.resolved_callee_line})" if c.resolved_callee_line else "")
        )
    if not rows:
        return ""
    lines = [
        "Interprocedural hints (call graph only; taint not propagated across files):",
        "If untrusted data is passed into these callees, also consider risks inside the callee file.",
        "",
    ]
    lines.extend(rows[:max_rows])
    if len(rows) > max_rows:
        lines.append(f"... ({len(rows) - max_rows} more cross-file calls omitted)")
    _log.debug("interprocedural block for %s: rows=%s", relative_path, min(len(rows), max_rows))
    return "\n".join(lines)
