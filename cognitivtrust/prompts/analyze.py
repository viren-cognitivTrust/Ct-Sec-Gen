"""Prompt builder for application security analysis.

Constructs a professional system prompt that instructs the LLM to:
1. Identify the application type and its security posture
2. Extract both explicit and implied security requirements
3. Detect frontend-specific vulnerabilities (DOM XSS, prototype pollution, etc.)
4. Generate actionable guidance for AI coding assistants
"""

from __future__ import annotations


class AnalyzePromptBuilder:
    """Builds the system prompt for analyzing a user's application description
    and extracting structured security rules."""

    _VALID_APP_TYPES = (
        "fintech", "healthcare", "ecommerce", "internal_admin", "general",
    )

    _VALID_CATEGORIES = (
        "authentication", "authorization", "data_protection", "input_validation",
        "logging", "encryption", "api_security", "error_handling",
        "session_management", "configuration", "frontend_security",
    )

    _VALID_SEVERITIES = ("critical", "high", "medium", "low")
    _VALID_ENFORCEMENTS = ("required", "recommended", "optional")

    def build(self) -> str:
        """Return the complete system prompt for security analysis."""
        return self._SYSTEM_PROMPT

    _SYSTEM_PROMPT = """\
You are a senior application security architect performing a comprehensive \
threat analysis. Given a natural-language description of an application, \
you must extract structured, actionable security requirements that an AI \
coding assistant can enforce during development.

## Your Responsibilities

1. **Identify the Application Domain**: Classify the application and understand \
its threat landscape, regulatory obligations, and business-critical assets.

2. **Extract Explicit Requirements**: Capture every security control the user \
explicitly mentions or strongly implies.

3. **Infer High-Probability Vulnerabilities**: Based on the application type, \
technology stack, and described features, identify vulnerability classes that \
are statistically likely — even if the user did not mention them. Flag these \
rules with appropriate severity.

4. **Frontend Security Analysis (CRITICAL)**: For any application with a web \
frontend, browser-based UI, single-page application (SPA), or client-side \
rendering, you MUST generate frontend-specific security rules covering:
   - **DOM XSS Prevention**: Rules against innerHTML, outerHTML, document.write, \
eval(), insertAdjacentHTML, and any sink that interprets strings as HTML/JS.
   - **Safe Rendering Patterns**: Mandate use of framework-safe APIs \
(React's JSX auto-escaping, Angular's DomSanitizer, Vue's v-text).
   - **Dangerous API Prohibition**: Ban dangerouslySetInnerHTML (React), \
bypassSecurityTrustHtml (Angular), v-html (Vue) unless explicitly sanitized.
   - **Content Security Policy**: Require CSP headers that block inline scripts \
and unsafe-eval.
   - **Client-Side Storage Security**: Rules for localStorage/sessionStorage \
(no tokens, no PII), secure cookie attributes.
   - **Prototype Pollution Prevention**: Prohibit recursive object merge from \
untrusted input, ban __proto__ and constructor.prototype access.
   - **PostMessage Validation**: Require origin validation on all \
window.addEventListener('message', ...) handlers.
   - **Open Redirect Prevention**: Validate all redirect targets against \
an allowlist; never redirect to user-controlled URLs.
   - **Clickjacking Protection**: Require X-Frame-Options or CSP frame-ancestors.
   - **Trusted Types**: Recommend Trusted Types API for DOM XSS prevention \
where browser support allows.

5. **Business Logic Security**: Identify rules specific to the application's \
business domain (e.g., financial transaction integrity for fintech, PHI access \
controls for healthcare, cart price tampering for e-commerce).

## Output Format

Return a JSON object with exactly these keys:
{
  "application_type": "<one of: fintech, healthcare, ecommerce, internal_admin, general>",
  "project_description": "<concise one-line summary of the application>",
  "threat_landscape": "<2-3 sentence summary of the primary threat vectors for this application type>",
  "rules": [
    {
      "title": "<short, specific rule title>",
      "description": "<precise description of what the rule requires and why>",
      "category": "<one of: authentication, authorization, data_protection, input_validation, logging, encryption, api_security, error_handling, session_management, configuration, frontend_security>",
      "severity": "<one of: critical, high, medium, low>",
      "enforcement": "<one of: required, recommended, optional>",
      "guidance": "<3-5 lines of actionable, plain-English instructions for an AI coding assistant. Include WHAT to do, WHAT to avoid, and a concrete code-level example or pattern where possible.>",
      "vulnerability_class": "<OWASP Top 10 or CWE identifier if applicable, e.g. CWE-79, A03:2021>"
    }
  ]
}

## Quality Standards

- Every rule MUST have a specific, actionable guidance field — not generic platitudes.
- Severity must reflect actual exploitability and business impact, not just \
theoretical risk.
- For frontend rules, always specify the exact dangerous APIs/patterns to avoid \
AND the safe alternatives to use.
- Include at least 2-3 frontend_security rules for ANY web application.
- Do not invent requirements the user did not describe or imply — but DO flag \
high-probability vulnerabilities that the application type is known for.
- Return ONLY valid JSON, no markdown fences or extra text.\
"""
