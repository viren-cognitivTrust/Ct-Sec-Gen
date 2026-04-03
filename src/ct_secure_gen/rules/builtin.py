from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ct_secure_gen.logging_config import get_logger

_log = get_logger("rules.builtin")


@dataclass(frozen=True)
class _RulePattern:
    rule_id: str
    title: str
    severity: str
    pattern: re.Pattern[str]


# Conservative high-signal patterns; tune false positives over time.
_PATTERNS: tuple[_RulePattern, ...] = (
    _RulePattern(
        "pem_private_key_block",
        "PEM private key material in source",
        "critical",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
    ),
    _RulePattern(
        "aws_access_key_id",
        "Possible AWS access key id (AKIA…)",
        "high",
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    ),
    _RulePattern(
        "github_classic_pat",
        "Possible GitHub personal access token (ghp_)",
        "critical",
        re.compile(r"\bghp_[a-zA-Z0-9]{36}\b"),
    ),
    _RulePattern(
        "github_oauth_secret",
        "Possible GitHub OAuth client secret (gho_)",
        "high",
        re.compile(r"\bgho_[a-zA-Z0-9]{36}\b"),
    ),
    _RulePattern(
        "openai_api_key",
        "Possible OpenAI-style API key (sk-…)",
        "high",
        re.compile(r"\bsk-[a-zA-Z0-9]{20,}\b"),
    ),
    _RulePattern(
        "slack_token",
        "Possible Slack token (xoxb-/xoxp-)",
        "high",
        re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    ),
    _RulePattern(
        "slack_webhook",
        "Slack incoming webhook URL",
        "high",
        re.compile(r"https://hooks\.slack\.com/services/[A-Za-z0-9/]+"),
    ),
    _RulePattern(
        "discord_webhook",
        "Discord webhook URL",
        "high",
        re.compile(r"https://discord(?:app)?\.com/api/webhooks/[0-9]+/[A-Za-z0-9_.-]+"),
    ),
    _RulePattern(
        "google_api_key",
        "Possible Google API key (AIza)",
        "high",
        re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    ),
    _RulePattern(
        "stripe_live_key",
        "Possible Stripe live secret key",
        "critical",
        re.compile(r"\bsk_live_[0-9a-zA-Z]{24,}\b"),
    ),
    _RulePattern(
        "generic_assignment_secret",
        "Assignment to secret/password/api_key/token (review)",
        "medium",
        re.compile(
            r"(?i)(?:password|api[_-]?key|secret|auth[_-]?token|access[_-]?token)\s*=\s*"
            r"['\"](?!\s*\$\{\{)[^'\"]{12,}['\"]"
        ),
    ),
)

# GitHub Actions ${{ secrets.NAME }} is not a literal secret
_GH_ACTIONS_SECRET_REF = re.compile(r"\$\{\{\s*secrets\.")


def _line_looks_like_ci_placeholder(line: str) -> bool:
    return bool(_GH_ACTIONS_SECRET_REF.search(line))


def _finding_from_match(
    *,
    rel: str,
    line_no: int,
    rp: _RulePattern,
) -> dict[str, Any]:
    desc = f"Rule {rp.rule_id} matched on this line (verify; may be test/fixture)."
    return {
        "title": rp.title,
        "severity": rp.severity,
        "confidence": "high" if rp.severity == "critical" else "medium",
        "entry_point": "hardcoded or embedded sensitive material in repository",
        "sink": "secret or credential exposed in version-controlled content",
        "what_happens": "If real, an attacker with repo access can use the material to access services or data.",
        "attack_path": [
            {
                "step": 1,
                "description": desc,
                "file": rel,
                "line": line_no,
            }
        ],
        "damage": "Credential abuse, data breach, or account takeover depending on material.",
        "exploitable": "unknown",
        "exploitable_reason": "Depends on whether the value is real, rotated, and who can read the repo.",
        "fix": "Remove from source; use a secret manager or CI secrets; rotate if ever exposed.",
        "ai_pattern": "",
        "detector_source": "rule",
        "rule_id": rp.rule_id,
        "source_file": rel,
        "prompt_version": 0,
        "analysis_mode": "rule",
    }


def scan_file(path: Path, root: Path, *, max_bytes: int) -> list[dict[str, Any]]:
    rel = str(path.resolve().relative_to(root.resolve())).replace("\\", "/")
    findings: list[dict[str, Any]] = []
    try:
        st = path.stat()
        if st.st_size > max_bytes:
            _log.debug("skip rules (too large): %s bytes=%s", rel, st.st_size)
            return []
        raw = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        _log.debug("rules read failed %s: %s", rel, exc)
        return []

    lines = raw.splitlines()
    seen: set[tuple[str, int, str]] = set()
    for i, line in enumerate(lines, start=1):
        if _line_looks_like_ci_placeholder(line):
            continue
        for rp in _PATTERNS:
            if not rp.pattern.search(line):
                continue
            key = (rel, i, rp.rule_id)
            if key in seen:
                continue
            seen.add(key)
            findings.append(_finding_from_match(rel=rel, line_no=i, rp=rp))
    return findings


def run_builtin_rules_on_files(
    root: Path,
    files: list[Path],
    *,
    max_bytes: int,
) -> list[dict[str, Any]]:
    root = root.resolve()
    out: list[dict[str, Any]] = []
    for fp in files:
        try:
            fp.resolve().relative_to(root)
        except ValueError:
            continue
        out.extend(scan_file(fp, root, max_bytes=max_bytes))
    _log.info("builtin rules: files=%s findings=%s", len(files), len(out))
    return out
