from __future__ import annotations

import time
from pathlib import Path

from ct_secure_gen.dataflow import (
    analyze_js_ts_local_flow,
    analyze_python_local_flow,
    format_dataflow_for_llm,
)
from ct_secure_gen.env_bootstrap import env_int
from ct_secure_gen.graph.context import (
    build_file_graph_prompt,
    build_interprocedural_hint_block,
    build_neighbor_source_block,
)
from ct_secure_gen.graph.config_graph import ConfigGraphIndex
from ct_secure_gen.graph.repo_index import RepoIndex
from ct_secure_gen.llm.agent_runner import run_security_agent
from ct_secure_gen.llm.finding_sanitize import sanitize_findings
from ct_secure_gen.llm.json_extract import extract_json_object, normalize_findings
from ct_secure_gen.llm.profiles import LLMProfile
from ct_secure_gen.llm.prompts import (
    AGENT_PROMPT_VERSION,
    PROMPT_VERSION,
    SYSTEM_PROMPT,
    build_user_prompt,
)
from ct_secure_gen.llm.runtime import chat_completion
from ct_secure_gen.logging_config import get_logger
from ct_secure_gen.parse.outline import build_numbered_source, build_outline, language_label
from ct_secure_gen.validation.attack_path import validate_findings_attack_paths

_log = get_logger("llm")


def analyze_source_file(
    *,
    profile: LLMProfile,
    file_path: Path,
    scan_root: Path,
    timeout: float,
    max_file_chars: int,
    repo_index: RepoIndex | None = None,
    rule_hints: str | None = None,
    config_graph: ConfigGraphIndex | None = None,
) -> tuple[list[dict], str | None]:
    """
    Returns (findings, error_message). error_message is set on read/LLM failures.

    When ``repo_index`` is set (Phase 1–4), graph-derived prompt sections are included and
    ``attack_path`` steps are validated after the model returns.
    """
    try:
        raw = file_path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        _log.debug("Read failed: %s (%s)", file_path, exc)
        return [], f"{file_path}: read error: {exc}"

    root = scan_root.resolve()
    try:
        rel = str(file_path.resolve().relative_to(root))
    except ValueError:
        rel = str(file_path)

    _log.info("analyze_source_file start file=%s index_attached=%s", rel, repo_index is not None)

    lang = language_label(file_path)
    config_context = config_graph.summarize_for_file(rel) if config_graph is not None else ""

    agent_mode = env_int("CTSG_AGENT_MODE", 0) == 1
    provider_ok = profile.provider in ("openai", "groq")
    if agent_mode and not provider_ok:
        _log.warning(
            "CTSG_AGENT_MODE=1 but provider=%s does not support tools; using single-shot path",
            profile.provider,
        )

    if agent_mode and provider_ok:
        max_turns = max(1, env_int("CTSG_AGENT_MAX_TURNS", 12))
        max_snippet_lines = max(1, env_int("CTSG_AGENT_MAX_SNIPPET_LINES", 200))
        max_tool_response_chars = max(1_000, env_int("CTSG_AGENT_MAX_TOOL_RESPONSE_CHARS", 24_000))
        _log.info(
            "agent mode file=%s max_turns=%s max_snippet_lines=%s max_tool_response_chars=%s",
            rel,
            max_turns,
            max_snippet_lines,
            max_tool_response_chars,
        )
        t0 = time.perf_counter()
        text, stats = run_security_agent(
            profile=profile,
            scan_root=root,
            primary_relative_path=rel,
            language=lang,
            repo_index=repo_index,
            timeout=timeout,
            max_turns=max_turns,
            max_snippet_lines=max_snippet_lines,
            max_tool_response_chars=max_tool_response_chars,
            rule_hints=rule_hints or "",
            config_context=config_context,
            config_graph=config_graph,
        )
        elapsed = time.perf_counter() - t0
        _log.info(
            "agent done file=%s elapsed_s=%.2f turns=%s tool_calls=%s stop=%s prompt_tokens=%s completion_tokens=%s",
            rel,
            elapsed,
            stats.get("turns"),
            stats.get("tool_calls_executed"),
            stats.get("stop_reason"),
            stats.get("total_prompt_tokens"),
            stats.get("total_completion_tokens"),
        )
        if not text:
            reason = stats.get("stop_reason", "unknown")
            return [], f"{rel}: agent produced no text (stop={reason})"
        obj = extract_json_object(text)
        if obj is None:
            _log.warning(
                "Could not parse JSON from agent response for %s (first 200 chars): %r",
                rel,
                text[:200],
            )
        findings = normalize_findings(obj)
        sanitize_findings(findings)
        line_counts = repo_index.file_line_counts if repo_index is not None else {}
        validate_findings_attack_paths(findings, root, line_counts)
        for item in findings:
            vc = item.get("attack_path_validation", {})
            if vc.get("status") == "issues":
                _log.warning(
                    "path critic: file=%s title=%r issues=%s",
                    rel,
                    item.get("title", "")[:50],
                    len(vc.get("issues", [])),
                )
        for item in findings:
            item.setdefault("source_file", rel)
            item["llm_profile"] = profile.index
            item["llm_provider"] = profile.provider
            item["prompt_version"] = AGENT_PROMPT_VERSION
            item["analysis_mode"] = "agent"
            if lang == "python":
                item["dataflow"] = "python_local_ast"
            elif lang in ("javascript", "typescript", "tsx"):
                item["dataflow"] = "js_ts_tree_sitter_local"
        return findings, None

    outline = build_outline(raw, file_path)
    numbered = build_numbered_source(raw, max_file_chars)

    max_imp_snip = env_int("CTSG_GRAPH_MAX_IMPORT_SNIPPETS", 6)
    max_snip_chars = env_int("CTSG_GRAPH_MAX_NEIGHBOR_CHARS", 4_000)
    max_neighbors = env_int("CTSG_GRAPH_MAX_NEIGHBOR_FILES", 5)
    max_call_hints = env_int("CTSG_GRAPH_MAX_CALL_HINTS", 25)
    max_interproc = env_int("CTSG_GRAPH_MAX_INTERPROC_ROWS", 30)

    graph_context = ""
    related_files_context = ""
    interprocedural_context = ""
    if repo_index is not None:
        graph_context = build_file_graph_prompt(
            repo_index,
            rel,
            max_import_snippets=max_imp_snip,
            max_call_hints=max_call_hints,
        )
        related_files_context = build_neighbor_source_block(
            root,
            repo_index,
            rel,
            max_files=max_neighbors,
            max_chars_per_file=max_snip_chars,
        )
        interprocedural_context = build_interprocedural_hint_block(
            repo_index,
            rel,
            max_rows=max_interproc,
        )
        _log.debug(
            "graph sections chars: graph=%s related=%s interproc=%s",
            len(graph_context),
            len(related_files_context),
            len(interprocedural_context),
        )

    dataflow_context = ""
    if lang == "python":
        summaries = analyze_python_local_flow(raw)
        dataflow_context = format_dataflow_for_llm(summaries, language="python")
        _log.debug("Python local dataflow section: %s chars", len(dataflow_context))
    elif lang in ("javascript", "typescript", "tsx"):
        summaries = analyze_js_ts_local_flow(raw, file_path)
        dataflow_context = format_dataflow_for_llm(summaries, language=lang)
        _log.debug("JS/TS dataflow section: %s chars (lang=%s)", len(dataflow_context), lang)

    user = build_user_prompt(
        relative_path=rel,
        language=lang,
        numbered_source=numbered,
        outline=outline,
        dataflow_context=dataflow_context,
        graph_context=graph_context,
        related_files_context=related_files_context,
        interprocedural_context=interprocedural_context,
        rule_hints=rule_hints or "",
        config_context=config_context,
    )
    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": user},
    ]
    user_chars = len(user)
    _log.info(
        "Prompt payload: file=%s lang=%s user_chars=%s outline=%s graph=%s related=%s dataflow=%s",
        rel,
        lang,
        user_chars,
        len(outline),
        len(graph_context),
        len(related_files_context),
        len(dataflow_context),
    )
    t0 = time.perf_counter()
    try:
        result = chat_completion(profile, messages, timeout=timeout)
    except Exception as exc:
        _log.error("LLM call failed for %s: %s", rel, exc)
        return [], f"{rel}: LLM error: {exc}"
    elapsed = time.perf_counter() - t0
    text = result.text
    if result.prompt_tokens is not None:
        _log.info(
            "LLM tokens file=%s prompt_tokens=%s completion_tokens=%s total_tokens=%s",
            rel,
            result.prompt_tokens,
            result.completion_tokens,
            result.total_tokens,
        )
    else:
        _log.info(
            "LLM tokens file=%s prompt_tokens=(not reported by provider)",
            rel,
        )
    _log.debug(
        "LLM response: file=%s elapsed_s=%.2f response_chars=%s",
        rel,
        elapsed,
        len(text),
    )

    obj = extract_json_object(text)
    if obj is None:
        _log.warning(
            "Could not parse JSON from LLM response for %s (first 200 chars): %r",
            rel,
            text[:200],
        )
    findings = normalize_findings(obj)
    sanitize_findings(findings)

    line_counts = repo_index.file_line_counts if repo_index is not None else {}
    validate_findings_attack_paths(findings, root, line_counts)
    for item in findings:
        vc = item.get("attack_path_validation", {})
        if vc.get("status") == "issues":
            _log.warning(
                "path critic: file=%s title=%r issues=%s",
                rel,
                item.get("title", "")[:50],
                len(vc.get("issues", [])),
            )

    for item in findings:
        item.setdefault("source_file", rel)
        item["llm_profile"] = profile.index
        item["llm_provider"] = profile.provider
        item["prompt_version"] = PROMPT_VERSION
        item["analysis_mode"] = "single_shot"
        if lang == "python":
            item["dataflow"] = "python_local_ast"
        elif lang in ("javascript", "typescript", "tsx"):
            item["dataflow"] = "js_ts_tree_sitter_local"
    return findings, None
