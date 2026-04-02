from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class LLMChatResult:
    """Normalized chat completion output + token usage when the API returns it."""

    text: str
    prompt_tokens: int | None = None
    completion_tokens: int | None = None
    total_tokens: int | None = None


@dataclass(frozen=True)
class ToolCallRequest:
    """Single function tool call from an assistant message (OpenAI-compatible APIs)."""

    id: str
    name: str
    arguments_json: str


@dataclass(frozen=True)
class LLMChatTurn:
    """One model turn; may include tool calls instead of (or with) plain text."""

    content: str | None
    tool_calls: tuple[ToolCallRequest, ...]
    prompt_tokens: int | None = None
    completion_tokens: int | None = None
    total_tokens: int | None = None
