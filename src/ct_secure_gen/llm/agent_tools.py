from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ct_secure_gen.dataflow import (
    analyze_js_ts_local_flow,
    analyze_python_local_flow,
    format_dataflow_for_llm,
)
from ct_secure_gen.graph.config_graph import ConfigGraphIndex
from ct_secure_gen.graph.repo_index import RepoIndex
from ct_secure_gen.logging_config import get_logger
from ct_secure_gen.parse.outline import build_outline, language_label

_log = get_logger("llm.agent_tools")

# OpenAI / Groq `tools` parameter format
SECURITY_TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "get_call_graph_for_file",
            "description": "Outgoing call edges from the static index for one file (callee name, line, resolved target file if known).",
            "parameters": {
                "type": "object",
                "properties": {
                    "relative_path": {
                        "type": "string",
                        "description": "Source file path relative to scan root, e.g. src/handler.py",
                    }
                },
                "required": ["relative_path"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_imports_for_file",
            "description": "Import edges from the static index for one file (spec, resolved target path if known).",
            "parameters": {
                "type": "object",
                "properties": {
                    "relative_path": {"type": "string"},
                },
                "required": ["relative_path"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "list_symbols_for_file",
            "description": "Top-level symbols indexed for this file (functions, classes, methods) with line numbers.",
            "parameters": {
                "type": "object",
                "properties": {
                    "relative_path": {"type": "string"},
                },
                "required": ["relative_path"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_outline_for_file",
            "description": "Tree-sitter syntax outline (node type @ line) for navigation.",
            "parameters": {
                "type": "object",
                "properties": {
                    "relative_path": {"type": "string"},
                },
                "required": ["relative_path"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_config_graph_for_file",
            "description": "Deterministic edges from Docker/Compose/CI/K8s/nginx extract for one file (listen, proxy_pass, images, secret refs, etc.).",
            "parameters": {
                "type": "object",
                "properties": {
                    "relative_path": {"type": "string"},
                },
                "required": ["relative_path"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_dataflow_hints_for_file",
            "description": "Intraprocedural taint/sink hints (Python ast or JS/TS tree-sitter), not a full DFG.",
            "parameters": {
                "type": "object",
                "properties": {
                    "relative_path": {"type": "string"},
                },
                "required": ["relative_path"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "read_file_snippet",
            "description": "Read a 1-based inclusive line range from a file under the scan root. Use for exact code.",
            "parameters": {
                "type": "object",
                "properties": {
                    "relative_path": {"type": "string"},
                    "start_line": {"type": "integer", "description": "First line (1-based)"},
                    "end_line": {"type": "integer", "description": "Last line (1-based, inclusive)"},
                },
                "required": ["relative_path", "start_line", "end_line"],
            },
        },
    },
]


@dataclass
class ToolContext:
    scan_root: Path
    repo_index: RepoIndex | None
    max_snippet_lines: int
    max_tool_response_chars: int
    config_graph: ConfigGraphIndex | None = None


def _normalize_rel(rel: str) -> str:
    return rel.replace("\\", "/").strip().lstrip("/")


def resolve_path_under_root(root: Path, relative_path: str) -> Path | None:
    rel = _normalize_rel(relative_path)
    if not rel or ".." in rel.split("/"):
        return None
    candidate = (root / rel).resolve()
    try:
        candidate.relative_to(root.resolve())
    except ValueError:
        return None
    return candidate


def execute_security_tool(
    name: str,
    arguments: dict[str, Any],
    ctx: ToolContext,
) -> str:
    root = ctx.scan_root.resolve()
    idx = ctx.repo_index

    def trunc(s: str) -> str:
        if len(s) <= ctx.max_tool_response_chars:
            return s
        return s[: ctx.max_tool_response_chars] + "\n... (truncated by max_tool_response_chars)"

    try:
        if name == "get_call_graph_for_file":
            rel = str(arguments.get("relative_path", ""))
            if not idx:
                return json.dumps({"error": "no_repo_index", "edges": []})
            rp = _normalize_rel(rel)
            edges = [e.to_json_dict() for e in idx.call_edges if e.caller_file == rp]
            _log.debug("tool get_call_graph_for_file %s -> %s edges", rp, len(edges))
            return trunc(json.dumps({"relative_path": rp, "edges": edges}, indent=2))

        if name == "get_imports_for_file":
            rel = str(arguments.get("relative_path", ""))
            if not idx:
                return json.dumps({"error": "no_repo_index", "edges": []})
            rp = _normalize_rel(rel)
            edges = [e.to_json_dict() for e in idx.import_edges if e.source_file == rp]
            _log.debug("tool get_imports_for_file %s -> %s edges", rp, len(edges))
            return trunc(json.dumps({"relative_path": rp, "edges": edges}, indent=2))

        if name == "list_symbols_for_file":
            rel = str(arguments.get("relative_path", ""))
            if not idx:
                return json.dumps({"error": "no_repo_index", "symbols": []})
            rp = _normalize_rel(rel)
            syms = [s.to_json_dict() for s in idx.symbols if s.file == rp]
            return trunc(json.dumps({"relative_path": rp, "symbols": syms}, indent=2))

        if name == "get_config_graph_for_file":
            rel = str(arguments.get("relative_path", ""))
            rp = _normalize_rel(rel)
            cg = ctx.config_graph
            if not cg:
                return json.dumps({"error": "no_config_graph", "relative_path": rp})
            summary = cg.summarize_for_file(rp)
            return trunc(
                json.dumps(
                    {
                        "relative_path": rp,
                        "summary_markdown": summary or "(no deterministic config edges for this file)",
                    },
                    indent=2,
                )
            )

        if name in ("get_outline_for_file", "get_dataflow_hints_for_file", "read_file_snippet"):
            rel = str(arguments.get("relative_path", ""))
            path = resolve_path_under_root(root, rel)
            if path is None or not path.is_file():
                return json.dumps({"error": "file_not_found_or_invalid", "relative_path": rel})
            if name == "get_outline_for_file":
                raw = path.read_text(encoding="utf-8", errors="replace")
                outline = build_outline(raw, path)
                return trunc(json.dumps({"relative_path": _normalize_rel(rel), "outline": outline}))

            if name == "get_dataflow_hints_for_file":
                raw = path.read_text(encoding="utf-8", errors="replace")
                lang = language_label(path)
                if lang == "python":
                    summaries = analyze_python_local_flow(raw)
                    text = format_dataflow_for_llm(summaries, language="python")
                elif lang in ("javascript", "typescript", "tsx"):
                    summaries = analyze_js_ts_local_flow(raw, path)
                    text = format_dataflow_for_llm(summaries, language=lang)
                else:
                    text = ""
                return trunc(
                    json.dumps(
                        {
                            "relative_path": _normalize_rel(rel),
                            "language": lang,
                            "dataflow_hints": text or "(none for this language)",
                        },
                        indent=2,
                    )
                )

            # read_file_snippet
            start = int(arguments.get("start_line", 1))
            end = int(arguments.get("end_line", 1))
            if start < 1 or end < start:
                return json.dumps({"error": "invalid_line_range", "start_line": start, "end_line": end})
            if end - start + 1 > ctx.max_snippet_lines:
                return json.dumps(
                    {
                        "error": "range_too_large",
                        "max_lines": ctx.max_snippet_lines,
                        "hint": "narrow start_line/end_line",
                    }
                )
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
            max_ln = len(lines)
            if start > max_ln:
                return json.dumps(
                    {"error": "start_line_past_eof", "start_line": start, "file_lines": max_ln}
                )
            chunk = lines[start - 1 : min(end, max_ln)]
            numbered = [f"{start + j}|{line}" for j, line in enumerate(chunk)]
            body = "\n".join(numbered)
            return trunc(
                json.dumps(
                    {
                        "relative_path": _normalize_rel(rel),
                        "start_line": start,
                        "end_line": min(end, max_ln),
                        "snippet": body,
                    },
                    indent=2,
                )
            )

        return json.dumps({"error": "unknown_tool", "name": name})
    except Exception as exc:
        _log.warning("tool %s failed: %s", name, exc)
        return json.dumps({"error": "tool_exception", "detail": str(exc)[:500]})
