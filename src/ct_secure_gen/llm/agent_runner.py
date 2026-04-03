from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ct_secure_gen.graph.config_graph import ConfigGraphIndex
from ct_secure_gen.graph.repo_index import RepoIndex
from ct_secure_gen.llm.agent_tools import SECURITY_TOOL_DEFINITIONS, ToolContext, execute_security_tool
from ct_secure_gen.llm.chat_types import LLMChatTurn, ToolCallRequest
from ct_secure_gen.llm.profiles import LLMProfile
from ct_secure_gen.llm.prompts import AGENT_SYSTEM_PROMPT
from ct_secure_gen.llm.runtime import chat_completion, chat_completion_turn
from ct_secure_gen.logging_config import get_logger

_log = get_logger("llm.agent")


def _assistant_message_dict(content: str | None, tool_calls: tuple[ToolCallRequest, ...]) -> dict[str, Any]:
    msg: dict[str, Any] = {"role": "assistant"}
    if content:
        msg["content"] = content
    else:
        msg["content"] = None
    if tool_calls:
        msg["tool_calls"] = [
            {
                "id": tc.id,
                "type": "function",
                "function": {"name": tc.name, "arguments": tc.arguments_json or "{}"},
            }
            for tc in tool_calls
        ]
    return msg


def run_security_agent(
    *,
    profile: LLMProfile,
    scan_root: Path,
    primary_relative_path: str,
    language: str,
    repo_index: RepoIndex | None,
    timeout: float,
    max_turns: int,
    max_snippet_lines: int,
    max_tool_response_chars: int,
    rule_hints: str = "",
    config_context: str = "",
    config_graph: ConfigGraphIndex | None = None,
) -> tuple[str, dict[str, Any]]:
    """
    Multi-turn tool loop; returns (final_assistant_text, stats).

    Final text should contain JSON findings; caller parses it.
    """
    root = scan_root.resolve()
    rel = primary_relative_path.replace("\\", "/")
    ctx = ToolContext(
        scan_root=root,
        repo_index=repo_index,
        max_snippet_lines=max_snippet_lines,
        max_tool_response_chars=max_tool_response_chars,
        config_graph=config_graph,
    )

    seed = (
        f"Primary file to analyze (relative to scan root): {rel}\n"
        f"Language: {language}\n\n"
        "Task: find credible security issues anchored on this primary file. "
        "Use tools to inspect the static call graph, imports, symbols, outlines, dataflow hints, "
        "and exact code snippets as needed.\n\n"
        "When finished, respond with a single message with NO tool calls containing ONLY valid JSON: "
        '{"findings": [...]} or {"findings": []}.'
    )
    if rule_hints.strip():
        seed = seed + "\n\n" + rule_hints.strip()
    if config_context.strip():
        seed = seed + "\n\n" + config_context.strip()

    messages: list[dict[str, Any]] = [
        {"role": "system", "content": AGENT_SYSTEM_PROMPT},
        {"role": "user", "content": seed},
    ]

    stats: dict[str, Any] = {
        "turns": 0,
        "tool_calls_executed": 0,
        "total_prompt_tokens": 0,
        "total_completion_tokens": 0,
        "total_tokens": 0,
        "stop_reason": "unknown",
    }

    final_text = ""

    for turn in range(1, max_turns + 1):
        stats["turns"] = turn
        _log.info(
            "agent turn %s/%s file=%s messages=%s",
            turn,
            max_turns,
            rel,
            len(messages),
        )

        try:
            turn_result: LLMChatTurn = chat_completion_turn(
                profile,
                messages,
                SECURITY_TOOL_DEFINITIONS,
                timeout=timeout,
            )
        except Exception as exc:
            _log.exception("agent turn %s API error: %s", turn, exc)
            stats["stop_reason"] = f"api_error:{exc}"
            return "", stats

        if turn_result.prompt_tokens is not None:
            stats["total_prompt_tokens"] += turn_result.prompt_tokens
        if turn_result.completion_tokens is not None:
            stats["total_completion_tokens"] += turn_result.completion_tokens
        if turn_result.total_tokens is not None:
            stats["total_tokens"] += turn_result.total_tokens

        if turn_result.content:
            preview = turn_result.content[:800] + ("..." if len(turn_result.content) > 800 else "")
            _log.info("agent assistant text (trunc): %s", preview.replace("\n", " "))
        else:
            _log.info("agent assistant text: (empty)")

        if turn_result.tool_calls:
            _log.info(
                "agent tool_calls count=%s names=%s",
                len(turn_result.tool_calls),
                [t.name for t in turn_result.tool_calls],
            )
            for tc in turn_result.tool_calls:
                _log.debug(
                    "agent tool_call id=%s name=%s args=%s",
                    tc.id,
                    tc.name,
                    tc.arguments_json[:500] if tc.arguments_json else "",
                )

        messages.append(_assistant_message_dict(turn_result.content, turn_result.tool_calls))

        if not turn_result.tool_calls:
            final_text = (turn_result.content or "").strip()
            stats["stop_reason"] = "no_tool_calls"
            _log.info("agent finished without tool calls; response_chars=%s", len(final_text))
            break

        for tc in turn_result.tool_calls:
            try:
                args = json.loads(tc.arguments_json) if tc.arguments_json else {}
            except json.JSONDecodeError:
                args = {}
                out = json.dumps({"error": "invalid_arguments_json", "raw": tc.arguments_json[:200]})
            else:
                out = execute_security_tool(tc.name, args, ctx)
            stats["tool_calls_executed"] += 1
            out_preview = out[:400] + ("..." if len(out) > 400 else "")
            _log.info(
                "agent tool result name=%s chars=%s preview=%s",
                tc.name,
                len(out),
                out_preview.replace("\n", " "),
            )
            messages.append(
                {
                    "role": "tool",
                    "tool_call_id": tc.id,
                    "content": out,
                }
            )

    if not final_text:
        stats["stop_reason"] = "max_turns_tool_loop"
        _log.warning("agent hit max_turns=%s with pending tools; nudging JSON-only", max_turns)
        nudge = (
            "You reached the tool budget. Do not call more tools. "
            "Reply with ONLY valid JSON: {\"findings\": [...]} using evidence you already have."
        )
        messages.append({"role": "user", "content": nudge})
        try:
            last = chat_completion(profile, messages, timeout=timeout)
        except Exception as exc:
            _log.exception("agent nudge call failed: %s", exc)
            stats["stop_reason"] = f"nudge_error:{exc}"
            return "", stats
        final_text = (last.text or "").strip()
        if last.prompt_tokens is not None:
            stats["total_prompt_tokens"] += last.prompt_tokens
        if last.completion_tokens is not None:
            stats["total_completion_tokens"] += last.completion_tokens
        if last.total_tokens is not None:
            stats["total_tokens"] += last.total_tokens
        stats["stop_reason"] = "nudge_no_tools"

    return final_text, stats
