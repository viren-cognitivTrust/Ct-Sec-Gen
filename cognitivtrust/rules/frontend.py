"""Frontend security rules: DOM XSS prevention and browser-side protections.

Provides a comprehensive set of frontend-specific security rules that address
the most common client-side vulnerabilities, with special emphasis on DOM XSS
which is the #1 frontend finding across codebases.
"""

from __future__ import annotations

from typing import Any


class FrontendSecurityRules:
    """Generates frontend-specific security rules covering DOM XSS,
    client-side storage, CSP, and other browser-side vulnerabilities.

    These rules are designed to be injected into every generated policy
    because frontend vulnerabilities (especially DOM XSS) appear in
    virtually every web application codebase.
    """

    @classmethod
    def get_core_rules(cls) -> list[dict[str, Any]]:
        """Return the core set of frontend security rules.

        These rules address the highest-impact, most frequently discovered
        frontend vulnerabilities and MUST be included in every policy
        for applications with a web frontend.
        """
        return list(cls._CORE_RULES)

    @classmethod
    def get_framework_rules(cls, framework: str = "") -> list[dict[str, Any]]:
        """Return framework-specific frontend security rules.

        Args:
            framework: One of 'react', 'angular', 'vue', or '' for generic.
        """
        framework = framework.lower().strip()
        if framework in cls._FRAMEWORK_RULES:
            return list(cls._FRAMEWORK_RULES[framework])
        return []

    _CORE_RULES: list[dict[str, Any]] = [
        {
            "title": "Prevent DOM XSS via dangerous sink APIs",
            "description": (
                "Never use innerHTML, outerHTML, document.write(), "
                "insertAdjacentHTML(), or eval() with user-controlled data. "
                "These are the primary DOM XSS sink vectors (CWE-79)."
            ),
            "category": "frontend_security",
            "severity": "critical",
            "enforcement": "required",
            "guidance": (
                "NEVER assign user-controlled strings to innerHTML, outerHTML, "
                "or pass them to document.write(), eval(), setTimeout(string), "
                "setInterval(string), or insertAdjacentHTML(). "
                "USE textContent or innerText for text insertion. "
                "USE framework-safe rendering: React JSX (auto-escaped), "
                "Angular template binding (auto-sanitized), Vue v-text directive. "
                "If HTML rendering is absolutely required, sanitize with DOMPurify "
                "BEFORE insertion and configure a Trusted Types CSP policy."
            ),
            "vulnerability_class": "CWE-79",
        },
        {
            "title": "Enforce Content Security Policy headers",
            "description": (
                "All pages must serve a Content-Security-Policy header that "
                "blocks inline scripts, unsafe-eval, and restricts script sources."
            ),
            "category": "frontend_security",
            "severity": "critical",
            "enforcement": "required",
            "guidance": (
                "Configure CSP headers with at minimum: "
                "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
                "object-src 'none'; base-uri 'self'. "
                "NEVER use 'unsafe-eval' or 'unsafe-inline' for script-src. "
                "Use nonce-based or hash-based CSP for inline scripts when necessary. "
                "Deploy in report-only mode first, then enforce after validation."
            ),
            "vulnerability_class": "CWE-693",
        },
        {
            "title": "Secure client-side storage usage",
            "description": (
                "Never store authentication tokens, session identifiers, PII, "
                "or sensitive business data in localStorage or sessionStorage."
            ),
            "category": "frontend_security",
            "severity": "high",
            "enforcement": "required",
            "guidance": (
                "NEVER store JWTs, session tokens, API keys, passwords, or PII "
                "in localStorage, sessionStorage, or IndexedDB. "
                "USE HttpOnly, Secure, SameSite=Strict cookies for session management. "
                "If client-side storage is needed for non-sensitive data, encrypt it. "
                "Clear all client-side storage on logout."
            ),
            "vulnerability_class": "CWE-922",
        },
        {
            "title": "Validate postMessage origins",
            "description": (
                "All window.addEventListener('message', ...) handlers must "
                "validate the origin of incoming messages before processing."
            ),
            "category": "frontend_security",
            "severity": "high",
            "enforcement": "required",
            "guidance": (
                "ALWAYS check event.origin against an explicit allowlist before "
                "processing postMessage data. "
                "NEVER use '*' as the targetOrigin in postMessage() calls. "
                "Validate and sanitize event.data — treat it as untrusted input. "
                "Avoid executing code or updating DOM based on postMessage without validation."
            ),
            "vulnerability_class": "CWE-346",
        },
        {
            "title": "Prevent open redirects",
            "description": (
                "All redirect targets must be validated against an allowlist. "
                "Never redirect to user-controlled URLs without validation."
            ),
            "category": "frontend_security",
            "severity": "high",
            "enforcement": "required",
            "guidance": (
                "NEVER use user input directly in window.location, "
                "window.location.href, window.location.replace(), or HTTP redirects. "
                "Validate redirect URLs against a strict allowlist of permitted domains. "
                "Use relative paths for internal redirects. "
                "Reject URLs with javascript:, data:, or vbscript: schemes."
            ),
            "vulnerability_class": "CWE-601",
        },
        {
            "title": "Prevent prototype pollution",
            "description": (
                "Prohibit recursive object merges from untrusted input. "
                "Block __proto__, constructor, and prototype property access."
            ),
            "category": "frontend_security",
            "severity": "high",
            "enforcement": "required",
            "guidance": (
                "NEVER use recursive merge/extend functions (e.g., lodash.merge, "
                "jQuery.extend deep) on user-controlled objects. "
                "Filter out __proto__, constructor, and prototype keys from all "
                "user-supplied JSON or query parameters before processing. "
                "Use Object.create(null) for dictionaries built from user input. "
                "Freeze prototypes of critical objects with Object.freeze(Object.prototype)."
            ),
            "vulnerability_class": "CWE-1321",
        },
        {
            "title": "Prevent clickjacking with frame protections",
            "description": (
                "All pages must set X-Frame-Options or CSP frame-ancestors "
                "to prevent embedding in malicious iframes."
            ),
            "category": "frontend_security",
            "severity": "medium",
            "enforcement": "required",
            "guidance": (
                "Set X-Frame-Options: DENY or SAMEORIGIN on all responses. "
                "Prefer CSP frame-ancestors 'self' for modern browser support. "
                "For pages that must be embeddable, use frame-ancestors with "
                "an explicit allowlist of permitted parent domains. "
                "Add JavaScript frame-busting as a defense-in-depth measure."
            ),
            "vulnerability_class": "CWE-1021",
        },
        {
            "title": "Adopt Trusted Types for DOM XSS prevention",
            "description": (
                "Enable Trusted Types API to enforce type-safe DOM operations "
                "and eliminate DOM XSS at the platform level."
            ),
            "category": "frontend_security",
            "severity": "medium",
            "enforcement": "recommended",
            "guidance": (
                "Add Content-Security-Policy: trusted-types default to enforce "
                "Trusted Types in supporting browsers. "
                "Create a default policy that sanitizes HTML using DOMPurify. "
                "Migrate all innerHTML/outerHTML usage to use Trusted Types API. "
                "This provides defense-in-depth even if individual sanitization is missed."
            ),
            "vulnerability_class": "CWE-79",
        },
    ]

    _FRAMEWORK_RULES: dict[str, list[dict[str, Any]]] = {
        "react": [
            {
                "title": "Ban dangerouslySetInnerHTML in React components",
                "description": (
                    "Never use dangerouslySetInnerHTML without DOMPurify sanitization. "
                    "This is the #1 source of DOM XSS in React applications."
                ),
                "category": "frontend_security",
                "severity": "critical",
                "enforcement": "required",
                "guidance": (
                    "NEVER use dangerouslySetInnerHTML with user-controlled data. "
                    "React's JSX auto-escapes by default — rely on this. "
                    "If HTML rendering is unavoidable, sanitize with DOMPurify: "
                    "dangerouslySetInnerHTML={{__html: DOMPurify.sanitize(userInput)}}. "
                    "Add ESLint rule react/no-danger to catch violations at build time."
                ),
                "vulnerability_class": "CWE-79",
            },
            {
                "title": "Prevent React href javascript: XSS",
                "description": (
                    "Validate href attributes to prevent javascript: protocol XSS "
                    "in React anchor elements."
                ),
                "category": "frontend_security",
                "severity": "high",
                "enforcement": "required",
                "guidance": (
                    "NEVER pass user input directly to href without validation. "
                    "Filter out javascript:, data:, and vbscript: URL schemes. "
                    "Use URL parsing to validate the protocol is http: or https:. "
                    "React does NOT auto-escape href attributes."
                ),
                "vulnerability_class": "CWE-79",
            },
        ],
        "angular": [
            {
                "title": "Never bypass Angular DomSanitizer",
                "description": (
                    "Do not use bypassSecurityTrustHtml, bypassSecurityTrustScript, "
                    "or bypassSecurityTrustUrl without prior DOMPurify sanitization."
                ),
                "category": "frontend_security",
                "severity": "critical",
                "enforcement": "required",
                "guidance": (
                    "NEVER call DomSanitizer.bypassSecurityTrust* methods with "
                    "unsanitized user input. Angular sanitizes by default — rely on it. "
                    "If bypass is absolutely necessary, pre-sanitize with DOMPurify. "
                    "Audit all usages of bypassSecurityTrust* in code reviews."
                ),
                "vulnerability_class": "CWE-79",
            },
        ],
        "vue": [
            {
                "title": "Avoid v-html with user-controlled data in Vue",
                "description": (
                    "Never use v-html directive with user-supplied content "
                    "without DOMPurify sanitization."
                ),
                "category": "frontend_security",
                "severity": "critical",
                "enforcement": "required",
                "guidance": (
                    "NEVER bind user input to v-html. Use v-text or {{ }} "
                    "interpolation which auto-escapes by default. "
                    "If HTML rendering is required, sanitize with DOMPurify first. "
                    "Consider using a Vue sanitize plugin for consistent enforcement."
                ),
                "vulnerability_class": "CWE-79",
            },
        ],
    }
