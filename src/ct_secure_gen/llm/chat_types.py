from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class LLMChatResult:
    """Normalized chat completion output + token usage when the API returns it."""

    text: str
    prompt_tokens: int | None = None
    completion_tokens: int | None = None
    total_tokens: int | None = None
