"""LLM client for Groq API (Llama models).

Handles API key management, request/response lifecycle, and JSON parsing.
"""

from __future__ import annotations

import json
import os
from typing import Any

from dotenv import load_dotenv

load_dotenv()

_DEFAULT_MODEL = "llama-3.3-70b-versatile"
_DEFAULT_TIMEOUT = 60


class LLMClient:
    """Manages the connection to Groq's API for Llama model inference."""

    def __init__(
        self,
        api_key: str | None = None,
        model: str | None = None,
        timeout: int | None = None,
    ):
        self._api_key = api_key or os.environ.get("GROQ_API_KEY")
        self._model = model or os.environ.get("CT_LLM_MODEL", _DEFAULT_MODEL)
        try:
            self._timeout = timeout or int(
                os.environ.get("CT_LLM_TIMEOUT", _DEFAULT_TIMEOUT)
            )
        except (ValueError, TypeError):
            self._timeout = _DEFAULT_TIMEOUT

    @property
    def is_available(self) -> bool:
        """True if a Groq API key is configured."""
        return bool(self._api_key)

    def call(
        self,
        system_prompt: str,
        user_content: str,
        temperature: float = 0.2,
    ) -> dict[str, Any] | None:
        """Send a chat completion request and parse the JSON response.

        Returns parsed JSON dict on success, None on failure or if unavailable.
        """
        if not self.is_available:
            return None

        try:
            from groq import Groq

            client = Groq(api_key=self._api_key, timeout=self._timeout)
            response = client.chat.completions.create(
                model=self._model,
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_content},
                ],
                response_format={"type": "json_object"},
                temperature=temperature,
            )
            text = response.choices[0].message.content or ""
            return json.loads(text)
        except Exception:
            return None
