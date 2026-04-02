from __future__ import annotations

from typing import Any

from ct_secure_gen.llm.chat_types import LLMChatResult, LLMChatTurn, ToolCallRequest
from ct_secure_gen.llm.usage_extract import usage_triple_from_response


def openai_compatible_chat(
    *,
    api_key: str,
    model: str,
    messages: list[dict[str, Any]],
    base_url: str | None,
    timeout: float,
) -> LLMChatResult:
    from openai import OpenAI

    kwargs: dict[str, Any] = {"api_key": api_key, "timeout": timeout}
    if base_url:
        kwargs["base_url"] = base_url
    client = OpenAI(**kwargs)
    resp = client.chat.completions.create(
        model=model,
        messages=messages,
        temperature=0.2,
    )
    choice = resp.choices[0].message
    text = (choice.content or "").strip()
    pt, ct, tt = usage_triple_from_response(resp)
    return LLMChatResult(text=text, prompt_tokens=pt, completion_tokens=ct, total_tokens=tt)


def openai_compatible_chat_turn(
    *,
    api_key: str,
    model: str,
    messages: list[dict[str, Any]],
    tools: list[dict[str, Any]],
    base_url: str | None,
    timeout: float,
) -> LLMChatTurn:
    """Single chat completion with tool definitions (local function calling loop uses this)."""
    from openai import OpenAI

    kwargs: dict[str, Any] = {"api_key": api_key, "timeout": timeout}
    if base_url:
        kwargs["base_url"] = base_url
    client = OpenAI(**kwargs)
    create_kwargs: dict[str, Any] = {
        "model": model,
        "messages": messages,
        "tools": tools,
        "tool_choice": "auto",
        "temperature": 0.2,
    }
    try:
        resp = client.chat.completions.create(**create_kwargs, parallel_tool_calls=True)
    except TypeError:
        resp = client.chat.completions.create(**create_kwargs)
    choice = resp.choices[0].message
    content = choice.content
    if content is not None:
        content = content.strip() or None
    tcalls: list[ToolCallRequest] = []
    raw_tc = getattr(choice, "tool_calls", None) or []
    for tc in raw_tc:
        fn = getattr(tc, "function", None)
        if fn is None:
            continue
        name = getattr(fn, "name", "") or ""
        args = getattr(fn, "arguments", "") or "{}"
        tid = getattr(tc, "id", "") or ""
        if name and tid:
            tcalls.append(ToolCallRequest(id=tid, name=name, arguments_json=args))
    pt, ct, tt = usage_triple_from_response(resp)
    return LLMChatTurn(
        content=content,
        tool_calls=tuple(tcalls),
        prompt_tokens=pt,
        completion_tokens=ct,
        total_tokens=tt,
    )
