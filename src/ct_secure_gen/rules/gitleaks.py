from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from ct_secure_gen.logging_config import get_logger

_log = get_logger("rules.gitleaks")


def _normalize_gitleaks_item(obj: dict[str, Any], root: Path) -> dict[str, Any] | None:
    """Map gitleaks JSON line to ct-secure-gen style finding."""
    desc = str(obj.get("Description") or obj.get("description") or "Gitleaks finding").strip()
    file_path = obj.get("File") or obj.get("file") or ""
    if not file_path:
        return None
    try:
        p = Path(str(file_path)).resolve()
        rel = str(p.relative_to(root.resolve())).replace("\\", "/")
    except ValueError:
        rel = str(file_path).replace("\\", "/")

    line = obj.get("StartLine") or obj.get("startLine") or obj.get("line") or 1
    try:
        line = int(line)
    except (TypeError, ValueError):
        line = 1
    rule_id = str(obj.get("RuleID") or obj.get("ruleID") or "gitleaks")
    secret = obj.get("Secret") or obj.get("secret")
    redacted = "[REDACTED]" if secret else ""

    return {
        "title": f"{desc} ({rule_id})",
        "severity": "high",
        "confidence": "high",
        "entry_point": "secret or credential pattern matched by gitleaks",
        "sink": "material present in repository or git history (per gitleaks scan)",
        "what_happens": "If valid, leaked credentials can be abused by anyone with access to the scanned scope.",
        "attack_path": [
            {
                "step": 1,
                "description": f"Gitleaks rule {rule_id} matched at this location. {redacted}",
                "file": rel,
                "line": max(1, line),
            }
        ],
        "damage": "Depends on credential type; treat as serious until proven test data.",
        "exploitable": "unknown",
        "exploitable_reason": "Confirm with owners; rotate secrets if production.",
        "fix": "Remove from history if committed, rotate credentials, use secret storage.",
        "ai_pattern": "",
        "detector_source": "rule",
        "rule_id": f"gitleaks:{rule_id}",
        "source_file": rel,
        "prompt_version": 0,
        "analysis_mode": "rule",
    }


def run_gitleaks_detect(root: Path, *, timeout: float = 600.0) -> tuple[list[dict[str, Any]], str | None]:
    """
    Run ``gitleaks detect`` when the binary is on PATH.
    Returns (findings, error_message). error_message set if binary missing or run failed.
    """
    exe = shutil.which("gitleaks")
    if not exe:
        _log.debug("gitleaks not on PATH; skipping (install for git-history + extra secret coverage)")
        return [], None

    root = root.resolve()
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
        report_path = Path(tmp.name)

    try:
        cmd = [
            exe,
            "detect",
            "--source",
            str(root),
            "--report-format",
            "json",
            "--report-path",
            str(report_path),
            "-v",
        ]
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        if proc.returncode not in (0, 1):
            # 1 = leaks found in some versions; 0 = clean
            err = (proc.stderr or proc.stdout or "").strip()
            _log.warning("gitleaks exit=%s: %s", proc.returncode, err[:500])
            return [], f"gitleaks failed (exit {proc.returncode}): {err[:400]}"

        if not report_path.is_file() or report_path.stat().st_size == 0:
            _log.info("gitleaks: no report file or empty (clean)")
            return [], None

        raw = report_path.read_text(encoding="utf-8", errors="replace")
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            return [], f"gitleaks JSON parse error: {exc}"

        items: list[dict[str, Any]]
        if isinstance(data, list):
            items = data
        elif isinstance(data, dict) and "findings" in data:
            items = data["findings"]  # type: ignore[assignment]
        else:
            items = []

        out: list[dict[str, Any]] = []
        for it in items:
            if isinstance(it, dict):
                n = _normalize_gitleaks_item(it, root)
                if n:
                    out.append(n)
        _log.info("gitleaks: findings=%s", len(out))
        return out, None
    except subprocess.TimeoutExpired:
        return [], "gitleaks timed out"
    except OSError as exc:
        return [], f"gitleaks OS error: {exc}"
    finally:
        report_path.unlink(missing_ok=True)
