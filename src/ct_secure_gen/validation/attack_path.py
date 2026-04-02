from __future__ import annotations

from pathlib import Path
from typing import Any

from ct_secure_gen.logging_config import get_logger

_log = get_logger("validate.path")


def validate_findings_attack_paths(
    findings: list[dict[str, Any]],
    scan_root: Path,
    file_line_counts: dict[str, int],
) -> None:
    """
    Phase 0 + Phase 4 (programmatic critic): annotate each finding with attack_path_validation.
    Mutates findings in place.
    """
    root = scan_root.resolve()
    for idx, fin in enumerate(findings):
        ap = fin.get("attack_path")
        if not isinstance(ap, list) or not ap:
            fin["attack_path_validation"] = {
                "status": "no_steps",
                "issues": [],
                "checked_steps": 0,
            }
            _log.debug("finding[%s] %s: no attack_path", idx, fin.get("title", "")[:40])
            continue

        issues: list[dict[str, Any]] = []
        for step in ap:
            if not isinstance(step, dict):
                issues.append({"kind": "step_not_object", "detail": str(step)[:120]})
                continue
            f = step.get("file")
            line = step.get("line")
            if f is None or line is None:
                issues.append({"kind": "missing_file_or_line", "step": step})
                continue
            if not isinstance(line, int):
                try:
                    line = int(line)
                except (TypeError, ValueError):
                    issues.append({"kind": "line_not_int", "file": f, "line": line})
                    continue
            rel = str(f).replace("\\", "/").lstrip("/")
            try:
                candidate = (root / rel).resolve()
                candidate.relative_to(root)
            except ValueError:
                issues.append({"kind": "file_outside_root", "file": f})
                _log.warning("attack_path step file outside root: %s", f)
                continue
            except OSError:
                issues.append({"kind": "path_error", "file": f})
                continue

            if not candidate.is_file():
                issues.append({"kind": "file_not_found", "file": rel})
                _log.debug("attack_path references missing file: %s", rel)
                continue

            max_line = file_line_counts.get(rel)
            if max_line is None:
                try:
                    content = candidate.read_text(encoding="utf-8", errors="replace")
                    max_line = max(1, content.count("\n") + 1)
                except OSError:
                    max_line = None
            if max_line is not None and (line < 1 or line > max_line):
                issues.append(
                    {
                        "kind": "line_out_of_range",
                        "file": rel,
                        "line": line,
                        "max_line": max_line,
                    }
                )
                _log.debug("attack_path line OOR: %s:%s (max %s)", rel, line, max_line)

        status = "ok" if not issues else "issues"
        fin["attack_path_validation"] = {
            "status": status,
            "issues": issues,
            "checked_steps": len(ap),
        }
        if issues:
            _log.info(
                "finding[%s] attack_path_validation=%s issue_count=%s title=%r",
                idx,
                status,
                len(issues),
                fin.get("title", "")[:60],
            )
        else:
            _log.debug("finding[%s] attack_path_validation=ok steps=%s", idx, len(ap))
