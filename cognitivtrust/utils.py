from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml


def load_yaml(path: Path) -> dict[str, Any]:
    """Load and parse a YAML file."""
    with open(path, encoding="utf-8") as f:
        data = yaml.safe_load(f)
    if not isinstance(data, dict):
        raise ValueError(f"Expected a YAML mapping in {path}, got {type(data).__name__}")
    return data


def write_yaml(path: Path, data: dict[str, Any]) -> None:
    """Write data to a YAML file with clean formatting."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        yaml.dump(
            data,
            f,
            default_flow_style=False,
            sort_keys=False,
            allow_unicode=True,
            width=100,
        )


def write_text(path: Path, text: str) -> None:
    """Write text content to a file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")


def templates_dir() -> Path:
    """Return the path to the bundled templates directory."""
    return Path(__file__).parent / "templates"


# --- Keyword detection for deterministic fallback ---

_APP_TYPE_KEYWORDS: dict[str, list[str]] = {
    "fintech": [
        "fintech", "finance", "financial", "payment", "banking", "bank",
        "transaction", "money", "wallet", "trading", "pci", "pci-dss",
    ],
    "healthcare": [
        "healthcare", "health", "medical", "clinical", "patient", "hipaa",
        "phi", "ehr", "hospital", "diagnosis", "prescription",
    ],
    "ecommerce": [
        "ecommerce", "e-commerce", "shop", "shopping", "store", "cart",
        "checkout", "catalog", "product", "order", "retail", "merchant",
    ],
    "internal_admin": [
        "admin", "dashboard", "internal tool", "back office", "backoffice",
        "management console", "admin panel", "cms", "control panel",
    ],
}

_RULE_CATEGORY_KEYWORDS: dict[str, list[str]] = {
    "authentication": [
        "authentication", "auth", "login", "sign in", "signin", "credential",
        "password", "mfa", "multi-factor", "2fa", "sso",
    ],
    "authorization": [
        "authorization", "rbac", "role", "permission", "access control",
        "privilege", "acl",
    ],
    "data_protection": [
        "pii", "sensitive data", "personal data", "gdpr", "data protection",
        "privacy", "confidential",
    ],
    "input_validation": [
        "sql injection", "injection", "sanitize", "validate input",
        "parameterized", "input validation",
    ],
    "logging": [
        "logging", "audit", "audit trail", "log", "monitor",
    ],
    "encryption": [
        "encrypt", "tls", "https", "ssl", "aes", "cipher", "at rest",
        "in transit",
    ],
    "api_security": [
        "rate limit", "throttle", "cors", "csrf", "api key", "api security",
        "rate-limit",
    ],
    "error_handling": [
        "error handling", "exception", "stack trace", "error message",
    ],
    "session_management": [
        "session", "cookie", "timeout", "idle timeout", "session fixation",
    ],
    "configuration": [
        "configuration", "config", "environment variable", "env var",
        "dependency", "package",
    ],
    "frontend_security": [
        "xss", "dom xss", "cross-site scripting", "innerhtml", "dangerouslysetinnerhtml",
        "document.write", "eval", "outerhtml", "insertadjacenthtml", "srcdoc",
        "javascript:", "onclick", "onerror", "onload", "dom manipulation",
        "template injection", "client-side", "frontend", "front-end", "react",
        "angular", "vue", "dom", "browser", "postmessage", "localstorage",
        "sessionstorage", "indexeddb", "content security policy", "csp",
        "trusted types", "sanitizer api", "dompurify", "prototype pollution",
        "open redirect", "clickjacking", "iframe",
    ],
}


def detect_app_type(text: str) -> str:
    """Detect application type from text using keyword matching."""
    lower = text.lower()
    scores: dict[str, int] = {}
    for app_type, keywords in _APP_TYPE_KEYWORDS.items():
        score = sum(1 for kw in keywords if kw in lower)
        if score > 0:
            scores[app_type] = score

    if not scores:
        return "general"
    return max(scores, key=scores.get)  # type: ignore[arg-type]


def detect_categories(text: str) -> list[str]:
    """Detect which rule categories are relevant to the given text."""
    lower = text.lower()
    found: list[str] = []
    for category, keywords in _RULE_CATEGORY_KEYWORDS.items():
        if any(kw in lower for kw in keywords):
            found.append(category)
    return found


def extract_explicit_requirements(text: str) -> list[dict[str, str]]:
    """Extract explicit security requirements from user description text.

    Looks for patterns like "X must Y", "X should Y", "X required",
    "never X", "always X".
    """
    requirements: list[dict[str, str]] = []
    patterns = [
        r"([^.;,]+?)\s+must\s+([^.;]+)",
        r"([^.;,]+?)\s+should\s+([^.;]+)",
        r"([^.;,]+?)\s+(?:is|are)\s+required",
        r"never\s+([^.;]+)",
        r"always\s+([^.;]+)",
        r"do\s+not\s+([^.;]+)",
        r"don'?t\s+([^.;]+)",
    ]
    for pattern in patterns:
        for match in re.finditer(pattern, text, re.IGNORECASE):
            full_match = match.group(0).strip()
            if len(full_match) > 10:
                requirements.append({
                    "title": _truncate(full_match, 80),
                    "description": full_match,
                })

    return requirements


def _truncate(text: str, max_len: int) -> str:
    if len(text) <= max_len:
        return text
    return text[: max_len - 3] + "..."
