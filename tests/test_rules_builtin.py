from __future__ import annotations

from pathlib import Path

from ct_secure_gen.discovery import discover_all_scan_files
from ct_secure_gen.rules.builtin import run_builtin_rules_on_files
from ct_secure_gen.rules.merge import dedupe_rule_findings, merge_rule_and_llm_findings


def test_discover_all_includes_dockerfile(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("x=1\n", encoding="utf-8")
    (tmp_path / "Dockerfile").write_text("FROM python:3.12\n", encoding="utf-8")
    (tmp_path / ".github" / "workflows").mkdir(parents=True)
    (tmp_path / ".github" / "workflows" / "ci.yml").write_text("on: push\n", encoding="utf-8")

    found = discover_all_scan_files(tmp_path)
    names = {p.name for p in found}
    assert "app.py" in names
    assert "Dockerfile" in names
    assert "ci.yml" in names


def test_builtin_detects_pem(tmp_path: Path) -> None:
    root = tmp_path
    f = root / "leak.py"
    f.write_text('x = """-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----"""\n', encoding="utf-8")
    hits = run_builtin_rules_on_files(root, [f], max_bytes=100_000)
    assert len(hits) >= 1
    assert any(h.get("rule_id") == "pem_private_key_block" for h in hits)


def test_merge_skips_llm_duplicate_line(tmp_path: Path) -> None:
    rule = [
        {
            "title": "Rule hit",
            "source_file": "a.py",
            "attack_path": [{"step": 1, "file": "a.py", "line": 5, "description": "x"}],
            "rule_id": "r1",
        }
    ]
    llm = [
        {
            "title": "LLM dup",
            "source_file": "a.py",
            "attack_path": [{"step": 1, "file": "a.py", "line": 5, "description": "y"}],
        }
    ]
    m = merge_rule_and_llm_findings(rule, llm)
    assert len(m) == 1


def test_dedupe_rule_findings() -> None:
    a = {"source_file": "f.py", "rule_id": "x", "attack_path": [{"line": 1, "file": "f.py", "description": "d"}]}
    b = dict(a)
    assert len(dedupe_rule_findings([a, b])) == 1
