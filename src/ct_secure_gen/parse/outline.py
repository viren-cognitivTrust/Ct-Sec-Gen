from __future__ import annotations

from pathlib import Path

from tree_sitter import Language, Parser


def language_label(path: Path) -> str:
    s = path.suffix.lower()
    if s in (".py", ".pyi"):
        return "python"
    if s in (".js", ".jsx", ".mjs", ".cjs"):
        return "javascript"
    if s == ".ts":
        return "typescript"
    if s == ".tsx":
        return "tsx"
    return "unknown"


def _parser_for_path(path: Path) -> Parser | None:
    ext = path.suffix.lower()
    try:
        if ext in (".py", ".pyi"):
            import tree_sitter_python as tspython

            return Parser(Language(tspython.language()))
        if ext in (".js", ".jsx", ".mjs", ".cjs"):
            import tree_sitter_javascript as tsjs

            return Parser(Language(tsjs.language()))
        if ext == ".ts":
            import tree_sitter_typescript as tsts

            return Parser(Language(tsts.language_typescript()))
        if ext == ".tsx":
            import tree_sitter_typescript as tsts

            return Parser(Language(tsts.language_tsx()))
    except Exception:
        return None
    return None


def build_outline(source: str, path: Path, *, max_nodes: int = 120) -> str:
    parser = _parser_for_path(path)
    if parser is None:
        return ""
    tree = parser.parse(source.encode("utf-8"))
    lines: list[str] = []
    count = 0

    def walk(node, depth: int) -> None:
        nonlocal count
        if count >= max_nodes:
            return
        if depth > 6:
            return
        row = node.start_point[0] + 1
        lines.append(f"{'  ' * depth}{node.type} @{row}")
        count += 1
        for child in node.children:
            walk(child, depth + 1)
            if count >= max_nodes:
                return

    walk(tree.root_node, 0)
    if count >= max_nodes:
        lines.append("... (outline truncated)")
    return "\n".join(lines)


def build_numbered_source(source: str, max_chars: int) -> str:
    text = source if len(source) <= max_chars else source[:max_chars] + "\n... (truncated)"
    out_lines: list[str] = []
    for i, line in enumerate(text.splitlines(), start=1):
        out_lines.append(f"{i}|{line}")
    return "\n".join(out_lines)
