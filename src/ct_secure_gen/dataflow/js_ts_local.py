from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Any

from tree_sitter import Language, Parser

from ct_secure_gen.dataflow.models import FunctionFlowSummary, SinkHit
from ct_secure_gen.logging_config import get_logger

if TYPE_CHECKING:
    pass

_log = get_logger("dataflow.js_ts")

_SRC: bytes = b""


def _txt(n: Any) -> str:
    if n is None:
        return ""
    return _SRC[n.start_byte : n.end_byte].decode("utf-8", errors="replace")


def _line(n: Any) -> int:
    return n.start_point[0] + 1 if n else 0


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
        _log.debug("js_ts parser failed for %s: %s", ext, exc)
    return None


def _merge(a: set[str], b: set[str]) -> set[str]:
    return set(a) | set(b)


def _params(fp: Any) -> list[str]:
    if fp is None:
        return []
    out: list[str] = []
    for ch in fp.named_children:
        if ch.type == "identifier":
            out.append(_txt(ch))
        elif ch.type == "assignment_pattern":
            for sub in ch.named_children:
                if sub.type == "identifier":
                    out.append(_txt(sub))
                    break
        elif ch.type == "rest_pattern" and ch.named_children:
            u = ch.named_children[0]
            if u.type == "identifier":
                out.append(_txt(u))
    return out


def _callee_str(fn: Any) -> str:
    if fn is None:
        return ""
    if fn.type == "identifier":
        return _txt(fn)
    if fn.type == "member_expression":
        o = fn.child_by_field_name("object")
        p = fn.child_by_field_name("property")
        left = _callee_str(o)
        right = _txt(p) if p else ""
        if left and right:
            return f"{left}.{right}"
        return left or right
    if fn.type == "parenthesized_expression" and fn.named_children:
        return _callee_str(fn.named_children[0])
    return ""


def _sources(n: Any, env: dict[str, set[str]]) -> set[str]:
    if n is None:
        return set()
    t = n.type
    if t in ("number", "string", "true", "false", "null", "undefined", "regex", "this", "super"):
        return set()
    if t == "identifier":
        s = _txt(n)
        return set(env.get(s, {f"unknown:{s}"}))
    if t == "member_expression":
        o = n.child_by_field_name("object")
        p = n.child_by_field_name("property")
        b = _sources(o, env)
        if b:
            return b
        if o and o.type == "identifier" and _txt(o) in ("req", "request", "ctx"):
            return {"http:request"}
        return _sources(p, env) if p else set()
    if t == "subscript_expression":
        return _merge(
            _sources(n.child_by_field_name("object"), env),
            _sources(n.child_by_field_name("index"), env),
        )
    if t in ("binary_expression", "binary_operation"):
        return _merge(_sources(n.child_by_field_name("left"), env), _sources(n.child_by_field_name("right"), env))
    if t == "unary_expression":
        return _sources(n.child_by_field_name("argument"), env)
    if t in ("ternary_expression", "conditional_expression"):
        return _merge(
            _sources(n.child_by_field_name("consequence"), env),
            _sources(n.child_by_field_name("alternative"), env),
        )
    if t == "parenthesized_expression" and n.named_children:
        return _sources(n.named_children[0], env)
    if t in ("arrow_function", "function_expression"):
        return set()
    if t in ("object", "object_expression", "object_type", "object_assignment_pattern"):
        s: set[str] = set()
        for ch in n.named_children:
            if ch.type == "pair":
                v = ch.child_by_field_name("value")
                s |= _sources(v, env)
            elif ch.type == "spread_element" and ch.named_children:
                s |= _sources(ch.named_children[0], env)
        return s
    if t in ("array", "array_expression"):
        s = set()
        for ch in n.named_children:
            if ch.type == "spread_element" and ch.named_children:
                s |= _sources(ch.named_children[0], env)
            else:
                s |= _sources(ch, env)
        return s
    if t == "template_string":
        s = set()
        for ch in n.named_children:
            if ch.type == "template_substitution":
                for x in ch.named_children:
                    s |= _sources(x, env)
        return s
    if t in ("as_expression", "satisfies_expression", "non_null_expression") and n.named_children:
        return _sources(n.named_children[0], env)
    if t == "call_expression":
        callee = n.child_by_field_name("function")
        s = set()
        args = n.child_by_field_name("arguments")
        if args:
            for a in args.named_children:
                if a.type == "spread_element" and a.named_children:
                    s |= _sources(a.named_children[0], env)
                else:
                    s |= _sources(a, env)
        if callee and callee.type == "member_expression":
            vo = callee.child_by_field_name("object")
            if vo and vo.type == "identifier" and _txt(vo) in ("req", "request", "ctx"):
                s |= {"http:request"}
        if callee:
            s |= _sources(callee, env)
        return s
    if t == "new_expression":
        ctor = n.child_by_field_name("constructor")
        args = n.child_by_field_name("arguments")
        s = set()
        if ctor:
            s |= _sources(ctor, env)
        if args:
            for a in args.named_children:
                s |= _sources(a, env)
        return s
    if t == "await_expression" and n.named_children:
        return _sources(n.named_children[-1], env)
    if t == "jsx_expression":
        s = set()
        for c in n.named_children:
            s |= _sources(c, env)
        return s
    return set()


_STMT_TYPES = frozenset(
    {
        "statement_block",
        "expression_statement",
        "lexical_declaration",
        "variable_declaration",
        "return_statement",
        "throw_statement",
        "if_statement",
        "for_statement",
        "for_in_statement",
        "while_statement",
        "do_statement",
        "try_statement",
        "switch_statement",
        "break_statement",
        "continue_statement",
        "empty_statement",
    }
)


def _sink_call(call: Any, env: dict[str, set[str]], out: list[SinkHit]) -> None:
    fn = call.child_by_field_name("function")
    chain = _callee_str(fn).lower()
    base = _callee_str(fn)
    ln = _line(call)
    args = call.child_by_field_name("arguments")
    arg_list = list(args.named_children) if args else []

    def add(kind: str, detail: str, idxs: list[int]) -> None:
        t: set[str] = set()
        for i in idxs:
            if 0 <= i < len(arg_list):
                t |= _sources(arg_list[i], env)
        out.append(SinkHit(line=ln, sink_kind=kind, detail=detail, taint_labels=frozenset(t)))

    if base == "eval" or chain.endswith(".eval"):
        add("dynamic_code", "eval(...)", [0])
    if base == "Function":
        add("dynamic_code", "Function(...)", list(range(len(arg_list))))
    if base in ("setTimeout", "setInterval") and arg_list:
        add("dynamic_code", chain, [0])
    if base == "fetch":
        add("http_client", "fetch(...)", [0])
    if chain == "axios" or chain.startswith("axios.") or ".axios." in chain:
        add("http_client", chain, [0, 1] if len(arg_list) > 1 else [0])
    if chain.endswith(".open") and "xmlhttprequest" in chain.replace(" ", ""):
        add("http_client", chain, [1] if len(arg_list) > 1 else [0])
    if any(x in chain for x in (".exec", ".execsync", ".spawn", ".fork", ".execfile")):
        add("process_spawn", chain, list(range(min(3, len(arg_list)))))
    if any(x in chain for x in (".readfile", ".writefile", ".appendfile", ".unlink", ".createreadstream")):
        if "fs" in chain or "fs/promises" in chain:
            add("file_io", chain, [0])
    if ".query" in chain or ".execute" in chain:
        if any(d in chain for d in ("sequelize", "knex", "prisma", "pg", "mysql", "sqlite")):
            add("sql_execute", chain, [0])
    if chain == "document.write" or chain.endswith(".write") and chain.startswith("document."):
        add("dom_write", "document.write(...)", list(range(min(2, len(arg_list)))))


def _sink_new(ne: Any, env: dict[str, set[str]], out: list[SinkHit]) -> None:
    ctor = ne.child_by_field_name("constructor")
    args = ne.child_by_field_name("arguments")
    if ctor and ctor.type == "identifier" and _txt(ctor) == "Function":
        ln = _line(ne)
        t: set[str] = set()
        if args:
            for a in args.named_children:
                t |= _sources(a, env)
        out.append(SinkHit(line=ln, sink_kind="dynamic_code", detail="new Function(...)", taint_labels=frozenset(t)))


def _sink_assign(left: Any, right: Any, env: dict[str, set[str]], out: list[SinkHit]) -> None:
    if left is None or right is None or left.type != "member_expression":
        return
    prop = left.child_by_field_name("property")
    pname = _txt(prop) if prop else ""
    if pname in ("innerHTML", "outerHTML"):
        ln = _line(left)
        t = _sources(right, env)
        out.append(SinkHit(line=ln, sink_kind="dom_html", detail=f".{pname} = ...", taint_labels=frozenset(t)))


def _sink_jsx_attr(attr: Any, env: dict[str, set[str]], out: list[SinkHit]) -> None:
    name = attr.child_by_field_name("name")
    if name is None:
        return
    n = _txt(name)
    if n != "dangerouslySetInnerHTML":
        return
    val = attr.child_by_field_name("value")
    if val is None or val.type != "jsx_expression" or not val.named_children:
        return
    obj = val.named_children[0]
    ln = _line(attr)
    t: set[str] = set()
    if obj.type in ("object", "object_expression"):
        for ch in obj.named_children:
            if ch.type != "pair":
                continue
            k = ch.child_by_field_name("key")
            v = ch.child_by_field_name("value")
            if k and _txt(k) in ("__html", "html") and v:
                t |= _sources(v, env)
    else:
        t |= _sources(obj, env)
    out.append(SinkHit(line=ln, sink_kind="dom_xss", detail="dangerouslySetInnerHTML", taint_labels=frozenset(t)))


def _record_expr(n: Any, env: dict[str, set[str]], out: list[SinkHit]) -> None:
    if n is None:
        return
    if n.type == "call_expression":
        _sink_call(n, env, out)
        fn = n.child_by_field_name("function")
        _record_expr(fn, env, out)
        args = n.child_by_field_name("arguments")
        if args:
            for a in args.named_children:
                _record_expr(a, env, out)
    elif n.type == "new_expression":
        _sink_new(n, env, out)
        for c in n.named_children:
            _record_expr(c, env, out)
    elif n.type == "assignment_expression":
        _sink_assign(n.child_by_field_name("left"), n.child_by_field_name("right"), env, out)
        _record_expr(n.child_by_field_name("right"), env, out)
    elif n.type == "jsx_self_closing_element":
        for ch in n.named_children:
            if ch.type == "jsx_attribute":
                _sink_jsx_attr(ch, env, out)
            _record_expr(ch, env, out)
    elif n.type == "jsx_element":
        for ch in n.named_children:
            _record_expr(ch, env, out)
    elif n.type == "jsx_opening_element":
        for ch in n.named_children:
            if ch.type == "jsx_attribute":
                _sink_jsx_attr(ch, env, out)
            _record_expr(ch, env, out)
    else:
        for c in n.named_children:
            _record_expr(c, env, out)


def _merge_env(dst: dict[str, set[str]], branches: list[dict[str, set[str]]]) -> None:
    keys: set[str] = set()
    for b in branches:
        keys |= set(b.keys())
    for k in keys:
        acc: set[str] = set()
        for b in branches:
            acc |= set(b.get(k, set()))
        dst[k] = acc


def _assign_targets(nm: Any) -> list[str]:
    if nm is None:
        return []
    if nm.type == "identifier":
        return [_txt(nm)]
    if nm.type in ("object_pattern", "array_pattern"):
        out: list[str] = []
        for ch in nm.named_children:
            out.extend(_assign_targets(ch))
        return out
    return []


def _analyze_stmt(n: Any, env: dict[str, set[str]], out: list[SinkHit]) -> None:
    if n is None:
        return
    t = n.type
    if t == "expression_statement" and n.named_children:
        e = n.named_children[0]
        _record_expr(e, env, out)
        if e.type == "assignment_expression":
            left, right = e.child_by_field_name("left"), e.child_by_field_name("right")
            if left and right:
                for nm in _assign_targets(left):
                    env[nm] = set(_sources(right, env))
    elif t in ("lexical_declaration", "variable_declaration"):
        for vd in n.named_children:
            if vd.type != "variable_declarator":
                continue
            nm_node = vd.child_by_field_name("name")
            val = vd.child_by_field_name("value")
            names = _assign_targets(nm_node) if nm_node else []
            if val:
                _record_expr(val, env, out)
                src = _sources(val, env)
                for nm in names:
                    env[nm] = set(src)
    elif t == "if_statement":
        cons = n.child_by_field_name("consequence")
        alt = n.child_by_field_name("alternative")
        e_then = {k: set(v) for k, v in env.items()}
        e_else = {k: set(v) for k, v in env.items()}
        if cons:
            if cons.type == "statement_block":
                _analyze_block(cons, e_then, out)
            else:
                _analyze_stmt(cons, e_then, out)
        if alt:
            if alt.type == "statement_block":
                _analyze_block(alt, e_else, out)
            else:
                _analyze_stmt(alt, e_else, out)
        _merge_env(env, [e_then, e_else])
    elif t == "try_statement":
        for ch in n.named_children:
            if ch.type == "statement_block":
                _analyze_block(ch, env, out)
            elif ch.type == "catch_clause":
                body = ch.child_by_field_name("body")
                if body:
                    _analyze_block(body, env, out)
            elif ch.type == "finally_clause":
                body = ch.child_by_field_name("body")
                if body:
                    _analyze_block(body, env, out)
    elif t == "switch_statement":
        body = n.child_by_field_name("body")
        if not body:
            return
        branches: list[dict[str, set[str]]] = []
        for ch in body.named_children:
            if ch.type not in ("switch_case", "switch_default"):
                continue
            eb = {k: set(v) for k, v in env.items()}
            subs = list(ch.named_children)
            i = 0
            while i < len(subs) and subs[i].type not in _STMT_TYPES:
                i += 1
            for sub in subs[i:]:
                _analyze_stmt(sub, eb, out)
            branches.append(eb)
        if branches:
            _merge_env(env, branches)
    elif t in ("for_statement", "for_in_statement", "while_statement", "do_statement"):
        body = n.child_by_field_name("body")
        if body and body.type == "statement_block":
            _analyze_block(body, env, out)
        elif body:
            _analyze_stmt(body, env, out)
    elif t == "return_statement" and n.named_children:
        _record_expr(n.named_children[0], env, out)
    elif t == "throw_statement" and n.named_children:
        _record_expr(n.named_children[0], env, out)
    elif t == "statement_block":
        _analyze_block(n, env, out)


def _analyze_block(block: Any, env: dict[str, set[str]], out: list[SinkHit]) -> None:
    if block is None:
        return
    for ch in block.named_children:
        _analyze_stmt(ch, env, out)


def _mod_env(root: Any) -> dict[str, set[str]]:
    env: dict[str, set[str]] = {}
    for ch in root.named_children:
        if ch.type not in ("lexical_declaration", "variable_declaration"):
            continue
        for vd in ch.named_children:
            if vd.type != "variable_declarator":
                continue
            nm = vd.child_by_field_name("name")
            val = vd.child_by_field_name("value")
            names = _assign_targets(nm)
            if val:
                src = _sources(val, env)
                for n in names:
                    env[n] = set(src)
    return env


def _fn_meta(fn_node: Any, binding: str | None) -> tuple[str, list[str], Any, int]:
    fp = fn_node.child_by_field_name("parameters")
    params = _params(fp)
    body = fn_node.child_by_field_name("body")
    name = "<anonymous>"
    if fn_node.type == "function_declaration":
        n = fn_node.child_by_field_name("name")
        name = _txt(n) if n else "<anonymous>"
    elif fn_node.type == "method_definition":
        n = fn_node.child_by_field_name("name")
        name = _txt(n) if n else "<anonymous>"
    elif fn_node.type in ("function_expression", "arrow_function"):
        name = binding or "<anonymous>"
    return name, params, body, _line(fn_node)


def _walk_collect_functions(node: Any, acc: list[tuple[str | None, Any]]) -> None:
    t = node.type
    if t == "function_declaration":
        acc.append((None, node))
    elif t == "method_definition":
        acc.append((None, node))
    elif t == "variable_declarator":
        val = node.child_by_field_name("value")
        nm = node.child_by_field_name("name")
        if val and val.type in ("arrow_function", "function_expression") and nm and nm.type == "identifier":
            acc.append((_txt(nm), val))
    for c in node.children:
        _walk_collect_functions(c, acc)


def _summarize_fn(
    fn_node: Any,
    binding: str | None,
    mod_env: dict[str, set[str]],
    src_bytes: bytes,
) -> FunctionFlowSummary:
    global _SRC
    _SRC = src_bytes
    name, params, body, lineno = _fn_meta(fn_node, binding)
    env = {k: set(v) for k, v in mod_env.items()}
    for p in params:
        env[p] = {f"param:{p}"}
    out: list[SinkHit] = []
    if body is None:
        return FunctionFlowSummary(name=name, lineno=lineno, params=params, sink_hits=out)
    if body.type == "statement_block":
        _analyze_block(body, env, out)
    else:
        _record_expr(body, env, out)
    _log.debug("js_ts summarize %s line=%s sinks=%s", name, lineno, len(out))
    return FunctionFlowSummary(name=name, lineno=lineno, params=params, sink_hits=out)


def analyze_js_ts_local_flow(source: str, file_path: Path) -> list[FunctionFlowSummary]:
    parser = _parser_for_path(file_path)
    if parser is None:
        _log.debug("no parser for %s", file_path.suffix)
        return []
    src_bytes = source.encode("utf-8")
    tree = parser.parse(src_bytes)
    global _SRC
    _SRC = src_bytes
    mod = _mod_env(tree.root_node)
    acc: list[tuple[str | None, Any]] = []
    _walk_collect_functions(tree.root_node, acc)
    seen: set[int] = set()
    uniq: list[tuple[str | None, Any]] = []
    for binding, fn_node in acc:
        i = id(fn_node)
        if i in seen:
            continue
        seen.add(i)
        uniq.append((binding, fn_node))
    uniq.sort(key=lambda x: (x[1].start_point[0], x[1].start_point[1]))
    summaries = [_summarize_fn(fn, b, mod, src_bytes) for b, fn in uniq]
    _log.info("js_ts dataflow %s functions=%s", file_path.name, len(summaries))
    return summaries
