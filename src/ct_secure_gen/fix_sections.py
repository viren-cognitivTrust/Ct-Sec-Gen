"""Parse optional Before:/After: blocks inside the LLM ``fix`` string."""

from __future__ import annotations

import re


def parse_fix_before_after(fix: str | None) -> tuple[str | None, str | None]:
    """
    If ``fix`` contains ``Before:`` ... ``After:`` (case-insensitive), return
    ``(before_text, after_text)``. Otherwise return ``(None, stripped_full_string)``
    when ``fix`` is non-empty, or ``(None, None)`` when empty/missing.
    """
    if not fix or not isinstance(fix, str):
        return None, None
    s = fix.strip()
    if not s:
        return None, None
    m_b = re.search(r"(?i)\bbefore\s*:", s)
    m_a = re.search(r"(?i)\bafter\s*:", s)
    if m_b and m_a and m_a.start() > m_b.end():
        before = s[m_b.end() : m_a.start()].strip()
        after = s[m_a.end() :].strip()
        return before, after
    return None, s
