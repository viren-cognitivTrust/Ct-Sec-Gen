from __future__ import annotations

import time
from pathlib import Path

from ct_secure_gen.dataflow import analyze_python_local_flow, format_dataflow_for_llm
from ct_secure_gen.llm.finding_sanitize import sanitize_findings
from ct_secure_gen.llm.json_extract import extract_json_object, normalize_findings
from ct_secure_gen.llm.profiles import LLMProfile
from ct_secure_gen.llm.prompts import PROMPT_VERSION, SYSTEM_PROMPT, build_user_prompt
from ct_secure_gen.llm.runtime import chat_completion
from ct_secure_gen.logging_config import get_logger
from ct_secure_gen.parse.outline import build_numbered_source, build_outline, language_label

_log = get_logger("llm")


def analyze_source_file(
    *,
    profile: LLMProfile,
    file_path: Path,
    scan_root: Path,
    timeout: float,
    max_file_chars: int,
) -> tuple[list[dict], str | None]:
    """
    Returns (findings, error_message). error_message is set on read/LLM failures.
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

    outline = build_outline(raw, file_path)
    numbered = build_numbered_source(raw, max_file_chars)
    lang = language_label(file_path)
    dataflow_context = ""
    if lang == "python":
        summaries = analyze_python_local_flow(raw)
        dataflow_context = format_dataflow_for_llm(summaries)
        _log.debug("Python local dataflow section: %s chars", len(dataflow_context))
    user = build_user_prompt(
        relative_path=rel,
        language=lang,
        numbered_source=numbered,
        outline=outline,
        dataflow_context=dataflow_context,
    )
    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": user},
    ]
    user_chars = len(user)
    _log.debug(
        "Prompt payload: file=%s lang=%s user_message_chars=%s outline_chars=%s",
        rel,
        lang,
        user_chars,
        len(outline),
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
    for item in findings:
        item.setdefault("source_file", rel)
        item["llm_profile"] = profile.index
        item["llm_provider"] = profile.provider
        item["prompt_version"] = PROMPT_VERSION
        if lang == "python":
            item["dataflow"] = "python_local_ast"
    return findings, None
