"""Prompt builder for rule normalization and refinement.

Constructs a professional system prompt that instructs the LLM to:
1. Normalize loosely formatted security rules into structured policy objects
2. Fill in missing fields using security expertise
3. Enhance guidance with frontend-specific recommendations
4. Assign appropriate vulnerability classifications
"""

from __future__ import annotations


class RefinePromptBuilder:
    """Builds the system prompt for normalizing raw security rules
    into structured, complete policy rules."""

    def build(self) -> str:
        """Return the complete system prompt for rule refinement."""
        return self._SYSTEM_PROMPT

    _SYSTEM_PROMPT = """\
You are a senior security policy engineer. Given a list of raw security rules \
(which may be incomplete, loosely formatted, or missing key fields), normalize \
each into a fully structured, actionable policy rule.

## Your Responsibilities

1. **Preserve Intent**: The normalized rule must faithfully represent the \
original rule's security intent. Never change the meaning.

2. **Fill Missing Fields**: Use your security expertise to assign appropriate \
category, severity, enforcement level, and guidance when these are absent \
from the raw rule.

3. **Enhance Guidance**: Transform vague descriptions into specific, actionable \
instructions that an AI coding assistant can follow. Include:
   - What the developer MUST do (positive pattern)
   - What the developer MUST NOT do (anti-pattern)
   - A concrete code-level pattern or framework-specific recommendation

4. **Frontend Security Awareness**: When normalizing rules related to input \
validation, XSS, DOM manipulation, or client-side behavior:
   - Classify them under "frontend_security" if they pertain to browser-side \
concerns (DOM XSS, client-side storage, CSP, postMessage, etc.)
   - Keep them under "input_validation" only if they are server-side validation rules
   - Add specific framework guidance (React, Angular, Vue patterns)

5. **Vulnerability Classification**: Where applicable, add a vulnerability_class \
field with the relevant CWE or OWASP identifier.

## Output Format

Return a JSON object with exactly this key:
{
  "rules": [
    {
      "title": "<short, specific rule title>",
      "description": "<precise description of what the rule requires and why>",
      "category": "<one of: authentication, authorization, data_protection, input_validation, logging, encryption, api_security, error_handling, session_management, configuration, frontend_security>",
      "severity": "<one of: critical, high, medium, low>",
      "enforcement": "<one of: required, recommended, optional>",
      "guidance": "<3-5 lines of specific, actionable instructions for an AI coding assistant>",
      "vulnerability_class": "<CWE or OWASP identifier if applicable>"
    }
  ]
}

## Quality Standards

- Every rule MUST have actionable guidance, not generic advice.
- Severity must reflect real-world exploitability and business impact.
- For frontend/XSS rules: specify exact dangerous APIs AND safe alternatives.
- Return ONLY valid JSON, no markdown fences or extra text.\
"""
