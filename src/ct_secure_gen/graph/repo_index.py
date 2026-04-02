from __future__ import annotations

import ast
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from tree_sitter import Language, Parser

from ct_secure_gen.logging_config import get_logger
from ct_secure_gen.parse.outline import language_label

_log = get_logger("graph.index")


def _posix_rel(root: Path, path: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def _parser_for_path(path: Path) -> Parser | None:
    ext = path.suffix.lower()
    try:
        if ext in (".js", ".jsx", ".mjs", ".cjs"):
            import tree_sitter_javascript as tsjs

            return Parser(Language(tsjs.language()))
        if ext == ".ts":
            import tree_sitter_typescript as tsts

            return Parser(Language(tsts.language_typescript()))
        if ext == ".tsx":
            import tree_sitter_typescript as tsts

            return Parser(Language(tsts.language_tsx()))
    except Exception as exc:
        _log.debug("tree-sitter parser init failed for %s: %s", path.suffix, exc)
    return None


@dataclass
class ImportEdge:
    source_file: str
    line: int
    spec: str
    resolved_target: str | None
    kind: str

    def to_json_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class SymbolDef:
    file: str
    name: str
    kind: str
    line: int

    def to_json_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class CallEdge:
    caller_file: str
    call_line: int
    callee_name: str
    resolved_callee_file: str | None
    resolved_callee_line: int | None
    resolution: str

    def to_json_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class RepoIndex:
    root: Path
    source_files: list[str] = field(default_factory=list)
    import_edges: list[ImportEdge] = field(default_factory=list)
    symbols: list[SymbolDef] = field(default_factory=list)
    call_edges: list[CallEdge] = field(default_factory=list)
    # caller_file -> local_name -> (target_file, exported_symbol or "*")
    import_bindings: dict[str, dict[str, tuple[str, str]]] = field(default_factory=dict)
    file_line_counts: dict[str, int] = field(default_factory=dict)
    meta: dict[str, Any] = field(default_factory=dict)

    def to_serializable(self) -> dict[str, Any]:
        return {
            "version": 1,
            "root": str(self.root),
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "source_files": list(self.source_files),
            "file_line_counts": dict(self.file_line_counts),
            "import_edges": [e.to_json_dict() for e in self.import_edges],
            "symbols": [s.to_json_dict() for s in self.symbols],
            "call_edges": [c.to_json_dict() for c in self.call_edges],
            "meta": dict(self.meta),
        }


def _resolve_dotted_module(root: Path, dotted: str, file_set: set[str]) -> str | None:
    """Map Python dotted name to a source file under root (best-effort)."""
    parts = [p for p in dotted.split(".") if p]
    if not parts:
        return None
    *parents, last = parts
    base = root
    for p in parents:
        base = base / p
    for suf in (".py", ".pyi"):
        rel = _posix_rel(root, base / f"{last}{suf}")
        if rel in file_set:
            _log.debug("resolve dotted %s -> %s (file)", dotted, rel)
            return rel
    init_py = base / last / "__init__.py"
    if init_py.is_file():
        rel = _posix_rel(root, init_py)
        if rel in file_set:
            _log.debug("resolve dotted %s -> %s (package)", dotted, rel)
            return rel
    return None


def _resolve_js_path_literal(root: Path, current_dir: Path, lit: str, file_set: set[str]) -> str | None:
    raw = lit.strip().strip('"').strip("'").strip("`")
    if not raw or raw.startswith("http"):
        return None
    if raw.startswith("@/"):  # alias — skip
        _log.debug("skip path alias import: %s", raw[:40])
        return None
    cand: Path
    if raw.startswith("."):
        cand = (current_dir / raw).resolve()
    else:
        cand = (root / raw).resolve()
    for suf in ("", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"):
        p = cand if suf == "" else cand.with_suffix(suf.split(".")[-1] if "." in suf else suf)
        if not suf and p.suffix == "":
            for ext in (".ts", ".tsx", ".js", ".jsx"):
                q = p.with_suffix(ext)
                if q.is_file():
                    rel = _posix_rel(root, q)
                    if rel in file_set:
                        return rel
            continue
        if p.is_file():
            rel = _posix_rel(root, p)
            if rel in file_set:
                return rel
    return None


_PY_BUILTINS = frozenset(
    {
        "len",
        "str",
        "int",
        "float",
        "bool",
        "list",
        "dict",
        "set",
        "tuple",
        "print",
        "range",
        "enumerate",
        "zip",
        "map",
        "filter",
        "open",
        "isinstance",
        "getattr",
        "setattr",
        "hasattr",
        "type",
        "super",
        "property",
        "staticmethod",
        "classmethod",
        "Exception",
        "ValueError",
        "KeyError",
        "TypeError",
        "RuntimeError",
        "OSError",
        "IOError",
        "bytes",
        "repr",
        "sorted",
        "min",
        "max",
        "sum",
        "any",
        "all",
        "abs",
        "round",
        "chr",
        "ord",
        "hex",
        "oct",
        "bin",
        "iter",
        "next",
        "input",
        "format",
        "vars",
        "dir",
        "help",
        "id",
        "hash",
        "object",
        "slice",
        "reversed",
        "pow",
        "divmod",
        "callable",
        "issubclass",
        "globals",
        "locals",
    }
)

_JS_GLOBALS = frozenset(
    {
        "console",
        "Math",
        "JSON",
        "Promise",
        "Array",
        "Object",
        "String",
        "Number",
        "Boolean",
        "Date",
        "parseInt",
        "parseFloat",
        "isNaN",
        "isFinite",
        "encodeURIComponent",
        "decodeURIComponent",
        "setTimeout",
        "setInterval",
        "clearTimeout",
        "clearInterval",
        "fetch",
        "require",
        "module",
        "exports",
        "Buffer",
        "process",
        "global",
        "window",
        "document",
    }
)


def _py_importfrom_target(
    root: Path,
    path: Path,
    node: ast.ImportFrom,
    imported_name: str,
    file_set: set[str],
) -> str | None:
    """Resolve the file that provides ``imported_name`` for this ImportFrom node."""
    lvl = node.level or 0
    mod = node.module or ""
    base_dir = path.parent
    for _ in range(lvl - 1):
        base_dir = base_dir.parent
    if lvl == 0 and mod:
        return _resolve_dotted_module(root, mod, file_set)
    parts = [p for p in mod.split(".") if p] if mod else []
    if lvl > 0 and not parts:
        sib = base_dir / f"{imported_name}.py"
        if sib.is_file():
            r = _posix_rel(root, sib.resolve())
            if r in file_set:
                return r
        pkg = base_dir / imported_name / "__init__.py"
        if pkg.is_file():
            r = _posix_rel(root, pkg.resolve())
            if r in file_set:
                return r
        return None
    cand = base_dir.joinpath(*parts) if parts else base_dir
    for suf in (".py", ".pyi"):
        p = cand.with_suffix(suf)
        if p.is_file():
            r = _posix_rel(root, p.resolve())
            if r in file_set:
                return r
    if parts:
        pkg_init = base_dir.joinpath(*parts) / "__init__.py"
        if pkg_init.is_file():
            r = _posix_rel(root, pkg_init.resolve())
            if r in file_set:
                return r
    return None


def _index_python_file(
    path: Path,
    root: Path,
    source: str,
    file_set: set[str],
    index: RepoIndex,
) -> None:
    rel = _posix_rel(root, path)
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        _log.warning("Python parse skip %s: %s", rel, exc)
        index.meta.setdefault("parse_errors", []).append({"file": rel, "lang": "python", "error": str(exc)})
        return

    bindings: dict[str, tuple[str, str]] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                mod = alias.name
                asname = alias.asname or mod.split(".")[0]
                tgt = _resolve_dotted_module(root, mod, file_set)
                index.import_edges.append(
                    ImportEdge(
                        source_file=rel,
                        line=getattr(node, "lineno", 0) or 0,
                        spec=mod,
                        resolved_target=tgt,
                        kind="py_import",
                    )
                )
                if tgt:
                    bindings[asname] = (tgt, "*")
                    _log.debug("py import bind %s:%s -> %s as %s", rel, node.lineno, tgt, asname)
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            for alias in node.names:
                if alias.name == "*":
                    continue
                local = alias.asname or alias.name
                spec = f"{mod}.{alias.name}" if mod else alias.name
                tgt = _py_importfrom_target(root, path, node, alias.name, file_set)
                index.import_edges.append(
                    ImportEdge(
                        source_file=rel,
                        line=getattr(node, "lineno", 0) or 0,
                        spec=spec,
                        resolved_target=tgt,
                        kind="py_from",
                    )
                )
                if tgt:
                    bindings[local] = (tgt, alias.name)
                    _log.debug("py from-import bind %s -> %s (%s)", local, tgt, alias.name)

    index.import_bindings[rel] = bindings

    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef):
            index.symbols.append(SymbolDef(file=rel, name=node.name, kind="class", line=node.lineno))
        elif isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            index.symbols.append(SymbolDef(file=rel, name=node.name, kind="function", line=node.lineno))

    sym_by_file: dict[str, dict[str, int]] = {}
    for s in index.symbols:
        m = sym_by_file.setdefault(s.file, {})
        prev = m.get(s.name)
        if prev is None or s.line < prev:
            m[s.name] = s.line

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        callee = node.func
        name: str | None = None
        if isinstance(callee, ast.Name):
            name = callee.id
        elif isinstance(callee, ast.Attribute):
            name = callee.attr
        if not name or name in _PY_BUILTINS:
            continue
        line = getattr(node, "lineno", 0) or 0
        res_file: str | None = None
        res_line: int | None = None
        resolution = "unresolved"
        if name in bindings:
            tgt_f, exported = bindings[name]
            res_file = tgt_f
            smap = sym_by_file.get(tgt_f, {})
            if exported in smap:
                res_line = smap[exported]
                resolution = "import_binding"
            elif exported == "*" and smap.get(name):
                res_line = smap.get(name)
                resolution = "import_module"
            else:
                resolution = "import_target_file_only"
            _log.debug("call resolve %s:%s %s -> %s:%s (%s)", rel, line, name, res_file, res_line, resolution)
        elif name in sym_by_file.get(rel, {}):
            res_file = rel
            res_line = sym_by_file[rel][name]
            resolution = "same_file"
        index.call_edges.append(
            CallEdge(
                caller_file=rel,
                call_line=line,
                callee_name=name,
                resolved_callee_file=res_file,
                resolved_callee_line=res_line,
                resolution=resolution,
            )
        )


def _txt(node: Any, src: bytes) -> str:
    return src[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def _index_js_like_file(
    path: Path,
    root: Path,
    source: str,
    file_set: set[str],
    index: RepoIndex,
) -> None:
    rel = _posix_rel(root, path)
    parser = _parser_for_path(path)
    if parser is None:
        _log.warning("No parser for %s", rel)
        return
    src_b = source.encode("utf-8")
    tree = parser.parse(src_b)
    bindings: dict[str, tuple[str, str]] = {}
    current_dir = path.parent

    def walk_imports(n: Any) -> None:
        t = n.type
        if t == "import_statement":
            for ch in n.named_children:
                if ch.type == "import_clause":
                    for c2 in ch.named_children:
                        if c2.type == "identifier":
                            mod_name = _txt(c2, src_b)
                            bindings.setdefault(mod_name, (mod_name, "*"))  # unresolved bare
        elif t == "import_declaration":
            src_child = n.child_by_field_name("source")
            if src_child and src_child.type == "string":
                lit = _txt(src_child, src_b)
                tgt = _resolve_js_path_literal(root, current_dir, lit, file_set)
                for ch in n.named_children:
                    if ch.type == "import_clause":
                        ids = [c for c in ch.named_children if c.type == "identifier"]
                        if ids:
                            local = _txt(ids[0], src_b)
                            bindings[local] = (tgt or lit, "*") if tgt else (lit, "*")
                            index.import_edges.append(
                                ImportEdge(
                                    source_file=rel,
                                    line=n.start_point[0] + 1,
                                    spec=lit,
                                    resolved_target=tgt,
                                    kind="js_es_import",
                                )
                            )
                            _log.debug("js import %s -> %s (%s)", lit, tgt, local)
        elif t == "lexical_declaration" or t == "variable_declaration":
            for ch in n.named_children:
                if ch.type != "variable_declarator":
                    continue
                val = ch.child_by_field_name("value")
                name_node = ch.child_by_field_name("name")
                if (
                    val
                    and val.type == "call_expression"
                    and name_node
                    and name_node.type == "identifier"
                ):
                    callee = val.child_by_field_name("function")
                    if callee and callee.type == "identifier" and _txt(callee, src_b) == "require":
                        args = val.child_by_field_name("arguments")
                        if args and args.named_children:
                            a0 = args.named_children[0]
                            if a0.type == "string":
                                lit = _txt(a0, src_b)
                                tgt = _resolve_js_path_literal(root, current_dir, lit, file_set)
                                local = _txt(name_node, src_b)
                                bindings[local] = (tgt or lit, "*")
                                index.import_edges.append(
                                    ImportEdge(
                                        source_file=rel,
                                        line=val.start_point[0] + 1,
                                        spec=lit,
                                        resolved_target=tgt,
                                        kind="js_require",
                                    )
                                )
                                _log.debug("js require %s -> %s", lit, tgt)
        for c in n.children:
            walk_imports(c)

    walk_imports(tree.root_node)
    index.import_bindings[rel] = bindings

    def walk_symbols(n: Any) -> None:
        if n.type == "function_declaration":
            nm = n.child_by_field_name("name")
            if nm:
                index.symbols.append(
                    SymbolDef(file=rel, name=_txt(nm, src_b), kind="function", line=n.start_point[0] + 1)
                )
        elif n.type == "method_definition":
            nm = n.child_by_field_name("name")
            if nm:
                index.symbols.append(
                    SymbolDef(file=rel, name=_txt(nm, src_b), kind="method", line=n.start_point[0] + 1)
                )
        elif n.type == "class_declaration":
            nm = n.child_by_field_name("name")
            if nm:
                index.symbols.append(
                    SymbolDef(file=rel, name=_txt(nm, src_b), kind="class", line=n.start_point[0] + 1)
                )
        for c in n.children:
            walk_symbols(c)

    walk_symbols(tree.root_node)

    sym_by_file: dict[str, dict[str, int]] = {}
    for s in index.symbols:
        m = sym_by_file.setdefault(s.file, {})
        prev = m.get(s.name)
        if prev is None or s.line < prev:
            m[s.name] = s.line

    def record_call(call_node: Any) -> None:
        fnn = call_node.child_by_field_name("function")
        if fnn is None:
            return
        name: str | None = None
        if fnn.type == "identifier":
            name = _txt(fnn, src_b)
        elif fnn.type == "member_expression":
            prop = fnn.child_by_field_name("property")
            if prop:
                name = _txt(prop, src_b)
        if not name or name in _JS_GLOBALS:
            return
        line = call_node.start_point[0] + 1
        res_file: str | None = None
        res_line: int | None = None
        resolution = "unresolved"
        if name in bindings:
            tgt_f, _ = bindings[name]
            if "/" in tgt_f or tgt_f.endswith((".ts", ".js", ".tsx", ".jsx")) or tgt_f in file_set:
                res_file = tgt_f if tgt_f in file_set else None
                if res_file:
                    smap = sym_by_file.get(res_file, {})
                    if name in smap:
                        res_line = smap[name]
                        resolution = "import_binding"
                    else:
                        resolution = "import_target_file_only"
        elif name in sym_by_file.get(rel, {}):
            res_file = rel
            res_line = sym_by_file[rel][name]
            resolution = "same_file"
        index.call_edges.append(
            CallEdge(
                caller_file=rel,
                call_line=line,
                callee_name=name,
                resolved_callee_file=res_file,
                resolved_callee_line=res_line,
                resolution=resolution,
            )
        )

    stack = [tree.root_node]
    while stack:
        n = stack.pop()
        if n.type == "call_expression":
            record_call(n)
        for c in n.children:
            stack.append(c)


def build_repo_index(root: Path, files: list[Path]) -> RepoIndex:
    root = root.resolve()
    _log.info("build_repo_index: root=%s file_count=%s", root, len(files))
    file_set = {_posix_rel(root, p.resolve()) for p in files}
    index = RepoIndex(root=root, source_files=sorted(file_set))
    for rel in sorted(file_set):
        index.file_line_counts[rel] = 0

    for fp in files:
        rel = _posix_rel(root, fp.resolve())
        try:
            text = fp.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            _log.warning("read failed %s: %s", rel, exc)
            continue
        index.file_line_counts[rel] = max(1, text.count("\n") + 1)
        lang = language_label(fp)
        _log.debug("index file %s lang=%s lines=%s", rel, lang, index.file_line_counts[rel])
        if lang == "python":
            _index_python_file(fp, root, text, file_set, index)
        elif lang in ("javascript", "typescript", "tsx"):
            _index_js_like_file(fp, root, text, file_set, index)
        else:
            _log.debug("skip graph index for language=%s (%s)", lang, rel)

    index.meta["import_edge_count"] = len(index.import_edges)
    index.meta["symbol_count"] = len(index.symbols)
    index.meta["call_edge_count"] = len(index.call_edges)
    _log.info(
        "repo_index built: imports=%s symbols=%s calls=%s",
        len(index.import_edges),
        len(index.symbols),
        len(index.call_edges),
    )
    return index
