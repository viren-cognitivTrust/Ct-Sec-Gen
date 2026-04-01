from __future__ import annotations

import ast
from dataclasses import dataclass, field
from typing import Any


@dataclass
class SinkHit:
    line: int
    sink_kind: str
    detail: str
    taint_labels: frozenset[str] = field(default_factory=frozenset)


@dataclass
class FunctionFlowSummary:
    name: str
    lineno: int
    params: list[str]
    sink_hits: list[SinkHit] = field(default_factory=list)


def _merge_sets(a: set[str], b: set[str]) -> set[str]:
    return set(a) | set(b)


def _sources_for_expr(node: ast.expr | None, env: dict[str, set[str]]) -> set[str]:
    """Abstract taint sources for an expression; empty set = no tracked user/param taint."""
    if node is None:
        return set()
    if isinstance(node, ast.Constant):
        return set()
    if isinstance(node, ast.Name):
        return set(env.get(node.id, {f"unknown:{node.id}"}))
    if isinstance(node, ast.Attribute):
        base = _sources_for_expr(node.value, env)
        if base:
            return base
        if isinstance(node.value, ast.Name) and node.value.id in ("request", "req"):
            return {"http:request"}
        return set()
    if isinstance(node, ast.Subscript):
        return _merge_sets(_sources_for_expr(node.value, env), _sources_for_expr(node.slice, env))
    if isinstance(node, ast.BinOp):
        return _merge_sets(_sources_for_expr(node.left, env), _sources_for_expr(node.right, env))
    if isinstance(node, ast.UnaryOp):
        return _sources_for_expr(node.operand, env)
    if isinstance(node, ast.IfExp):
        return _merge_sets(_sources_for_expr(node.body, env), _sources_for_expr(node.orelse, env))
    if isinstance(node, ast.Compare):
        s: set[str] = set()
        s |= _sources_for_expr(node.left, env)
        for comp in node.comparators:
            s |= _sources_for_expr(comp, env)
        return s
    if isinstance(node, ast.Call):
        s = set()
        for a in node.args:
            s |= _sources_for_expr(a, env)
        for kw in node.keywords:
            s |= _sources_for_expr(kw.value, env)
        if isinstance(node.func, ast.Attribute):
            if isinstance(node.func.value, ast.Name) and node.func.value.id in ("request", "req"):
                return _merge_sets(s, {"http:request"})
        if isinstance(node.func, ast.Name) and node.func.id in ("dict", "list", "set"):
            return s
        return s
    if isinstance(node, ast.Dict):
        s = set()
        for k, v in zip(node.keys, node.values, strict=False):
            if k is not None:
                s |= _sources_for_expr(k, env)
            s |= _sources_for_expr(v, env)
        return s
    if isinstance(node, ast.List | ast.Tuple | ast.Set):
        s = set()
        for elt in node.elts:
            s |= _sources_for_expr(elt, env)
        return s
    if isinstance(node, ast.Lambda):
        return set()
    if isinstance(node, ast.JoinedStr):
        s = set()
        for p in node.values:
            if isinstance(p, ast.FormattedValue):
                s |= _sources_for_expr(p.value, env)
        return s
    return set()


def _call_sink_kind(call: ast.Call) -> tuple[str, str] | None:
    """Return (kind, short detail) if this call is a tracked sink."""
    f = call.func
    if isinstance(f, ast.Name):
        n = f.id
        if n in ("eval", "exec"):
            return "dynamic_code", n
        if n in ("open",):
            return "file_open", "open(...)"
        if n == "compile":
            return "dynamic_code", "compile(...)"
    if isinstance(f, ast.Attribute):
        attr = f.attr
        if attr in ("execute", "executemany"):
            return "sql_execute", f"{_attr_chain(f)}"
        if attr in ("system", "popen", "spawn", "execv"):
            return "os_command", f"os.{attr}(...)"
        if attr in ("run", "call", "Popen", "check_output", "check_call"):
            if isinstance(f.value, ast.Name) and f.value.id == "subprocess":
                return "subprocess", f"subprocess.{attr}(...)"
        if attr in ("get", "post", "put", "patch", "delete", "request", "head", "options"):
            if isinstance(f.value, ast.Name) and f.value.id in ("requests", "httpx"):
                return "http_client", f"{f.value.id}.{attr}(...)"
        if attr == "loads" and isinstance(f.value, ast.Name) and f.value.id in ("pickle", "yaml", "cjson"):
            return "deserialization", f"{f.value.id}.loads(...)"
    return None


def _attr_chain(node: ast.Attribute) -> str:
    parts: list[str] = []
    cur: ast.expr = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
    return ".".join(reversed(parts))


def _record_sink(call: ast.Call, env: dict[str, set[str]], out: list[SinkHit]) -> None:
    sk = _call_sink_kind(call)
    if sk is None:
        return
    kind, detail = sk
    line = getattr(call, "lineno", 0) or 0
    taint: set[str] = set()
    if kind == "http_client" and call.args:
        taint |= _sources_for_expr(call.args[0], env)
    elif kind == "sql_execute" and call.args:
        taint |= _sources_for_expr(call.args[0], env)
    elif kind == "file_open" and call.args:
        taint |= _sources_for_expr(call.args[0], env)
    elif kind in ("dynamic_code", "deserialization") and call.args:
        taint |= _sources_for_expr(call.args[0], env)
    elif kind == "subprocess":
        for a in call.args:
            taint |= _sources_for_expr(a, env)
        for kw in call.keywords:
            taint |= _sources_for_expr(kw.value, env)
    elif kind == "os_command" and call.args:
        taint |= _sources_for_expr(call.args[0], env)
    out.append(SinkHit(line=line, sink_kind=kind, detail=detail, taint_labels=frozenset(taint)))


def _assign_targets(node: ast.AST) -> list[str]:
    names: list[str] = []
    if isinstance(node, ast.Name):
        return [node.id]
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
        return [f"{node.value.id}.{node.attr}"]
    if isinstance(node, (ast.Tuple, ast.List)):
        for elt in node.elts:
            names.extend(_assign_targets(elt))
    return names


def _analyze_block(stmts: list[ast.stmt], env: dict[str, set[str]], sink_hits: list[SinkHit]) -> None:
    for stmt in stmts:
        _analyze_stmt(stmt, env, sink_hits)


def _analyze_stmt(stmt: ast.stmt, env: dict[str, set[str]], sink_hits: list[SinkHit]) -> None:
    if isinstance(stmt, ast.Assign):
        src = _sources_for_expr(stmt.value, env)
        for t in stmt.targets:
            for name in _assign_targets(t):
                env[name] = set(src)
        if isinstance(stmt.value, ast.Call):
            _record_sink(stmt.value, env, sink_hits)
    elif isinstance(stmt, ast.AnnAssign):
        if stmt.value is not None:
            src = _sources_for_expr(stmt.value, env)
            for name in _assign_targets(stmt.target):
                env[name] = set(src)
            if isinstance(stmt.value, ast.Call):
                _record_sink(stmt.value, env, sink_hits)
    elif isinstance(stmt, ast.AugAssign):
        tgt_names = _assign_targets(stmt.target)
        rhs = _sources_for_expr(stmt.value, env)
        for name in tgt_names:
            env[name] = _merge_sets(env.get(name, set()), rhs)
        if isinstance(stmt.value, ast.Call):
            _record_sink(stmt.value, env, sink_hits)
    elif isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
        _record_sink(stmt.value, env, sink_hits)
    elif isinstance(stmt, ast.If):
        env_then = {k: set(v) for k, v in env.items()}
        env_else = {k: set(v) for k, v in env.items()}
        _analyze_block(stmt.body, env_then, sink_hits)
        _analyze_block(stmt.orelse, env_else, sink_hits)
        keys = set(env_then) | set(env_else)
        for k in keys:
            env[k] = _merge_sets(env_then.get(k, set()), env_else.get(k, set()))
    elif isinstance(stmt, (ast.For, ast.AsyncFor, ast.While)):
        _analyze_block(stmt.body, env, sink_hits)
        _analyze_block(stmt.orelse, env, sink_hits)
    elif isinstance(stmt, ast.Try):
        _analyze_block(stmt.body, env, sink_hits)
        for h in stmt.handlers:
            _analyze_block(h.body, env, sink_hits)
        _analyze_block(stmt.orelse, env, sink_hits)
        _analyze_block(stmt.finalbody, env, sink_hits)
    elif isinstance(stmt, ast.With | ast.AsyncWith):
        for item in stmt.items:
            if item.optional_vars:
                for name in _assign_targets(item.optional_vars):
                    env[name] = _sources_for_expr(item.context_expr, env)
        _analyze_block(stmt.body, env, sink_hits)
    elif isinstance(stmt, ast.FunctionDef | ast.AsyncFunctionDef):
        pass  # nested functions handled by top-level walk


def _collect_module_level_env(body: list[ast.stmt]) -> dict[str, set[str]]:
    """Top-level assignments only (not inside class/def); seeds names like URL constants."""
    env: dict[str, set[str]] = {}
    for stmt in body:
        if isinstance(stmt, ast.Assign):
            src = _sources_for_expr(stmt.value, env)
            for t in stmt.targets:
                for n in _assign_targets(t):
                    env[n] = set(src)
        elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
            src = _sources_for_expr(stmt.value, env)
            for n in _assign_targets(stmt.target):
                env[n] = set(src)
    return env


def _summarize_function(
    node: ast.FunctionDef | ast.AsyncFunctionDef,
    mod_env: dict[str, set[str]],
) -> FunctionFlowSummary:
    params = [a.arg for a in node.args.args]
    env: dict[str, set[str]] = {k: set(v) for k, v in mod_env.items()}
    for p in params:
        env[p] = {f"param:{p}"}
    sink_hits: list[SinkHit] = []
    _analyze_block(node.body, env, sink_hits)
    return FunctionFlowSummary(
        name=node.name,
        lineno=node.lineno,
        params=params,
        sink_hits=sink_hits,
    )


def analyze_python_local_flow(source: str) -> list[FunctionFlowSummary]:
    """
    Build intraprocedural, flow-insensitive-on-branches taint summaries for Python.

    Not a whole-program DFG: single file, per-function, conservative merges across if-branches,
    no field-sensitive tracking, no cross-file or interprocedural summary edges.
    """
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return []

    mod_env = _collect_module_level_env(tree.body)

    out: list[FunctionFlowSummary] = []
    for n in tree.body:
        if isinstance(n, ast.FunctionDef | ast.AsyncFunctionDef):
            out.append(_summarize_function(n, mod_env))
        elif isinstance(n, ast.ClassDef):
            for item in n.body:
                if isinstance(item, ast.FunctionDef | ast.AsyncFunctionDef):
                    out.append(_summarize_function(item, mod_env))
    return out


def format_dataflow_for_llm(summaries: list[FunctionFlowSummary]) -> str:
    if not summaries:
        return ""

    lines: list[str] = [
        "Automated local dataflow / taint hints (Python `ast`, intraprocedural only):",
        "- Labels like `param:x` mean taint traced from parameter `x`.",
        "- `http:request` is a heuristic when `request`/`req` appears in the expression.",
        "- Empty taint on a sink line often means arguments look constant or unanalyzed (not proof of safety).",
        "- This is NOT a full interprocedural DFG; use it to ground claims, not as sole proof.",
        "",
    ]
    for fn in summaries:
        lines.append(f"Function `{fn.name}` (starts line {fn.lineno}), params: {', '.join(fn.params) or '(none)'}")
        if not fn.sink_hits:
            lines.append("  (no tracked sinks matched in this function body)")
            lines.append("")
            continue
        for hit in sorted(fn.sink_hits, key=lambda h: (h.line, h.sink_kind)):
            labels = ", ".join(sorted(hit.taint_labels)) if hit.taint_labels else "(none / constant-like)"
            lines.append(f"  Line {hit.line}: [{hit.sink_kind}] {hit.detail} — arg taint sources: {labels}")
        lines.append("")
    return "\n".join(lines).rstrip()
