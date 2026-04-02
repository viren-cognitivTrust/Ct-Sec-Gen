from pathlib import Path

from ct_secure_gen.graph.repo_index import build_repo_index
from ct_secure_gen.validation.attack_path import validate_findings_attack_paths


def test_build_repo_index_python_import_and_call(tmp_path: Path) -> None:
    util = tmp_path / "util.py"
    util.write_text(
        "def helper(x):\n    return x\n",
        encoding="utf-8",
    )
    main = tmp_path / "main.py"
    main.write_text(
        "from util import helper\n\ndef run(u):\n    return helper(u)\n",
        encoding="utf-8",
    )
    files = [util, main]
    idx = build_repo_index(tmp_path, files)
    assert any(e.source_file == "main.py" and e.resolved_target == "util.py" for e in idx.import_edges)
    calls = [c for c in idx.call_edges if c.caller_file == "main.py" and c.callee_name == "helper"]
    assert calls
    assert calls[0].resolution in ("import_binding", "import_target_file_only", "same_file")


def test_validate_attack_path_ok(tmp_path: Path) -> None:
    f = tmp_path / "a.py"
    f.write_text("line1\nline2\nline3\n", encoding="utf-8")
    counts = {"a.py": 3}
    findings = [
        {
            "title": "t",
            "attack_path": [{"step": 1, "file": "a.py", "line": 2, "description": "x"}],
        }
    ]
    validate_findings_attack_paths(findings, tmp_path, counts)
    assert findings[0]["attack_path_validation"]["status"] == "ok"


def test_validate_attack_path_bad_line(tmp_path: Path) -> None:
    f = tmp_path / "a.py"
    f.write_text("line1\n", encoding="utf-8")
    findings = [
        {
            "title": "t",
            "attack_path": [{"step": 1, "file": "a.py", "line": 99, "description": "x"}],
        }
    ]
    validate_findings_attack_paths(findings, tmp_path, {"a.py": 1})
    assert findings[0]["attack_path_validation"]["status"] == "issues"


def test_js_ts_dataflow_fetch(tmp_path: Path) -> None:
    from ct_secure_gen.dataflow import analyze_js_ts_local_flow

    p = tmp_path / "x.ts"
    p.write_text("export function f(url: string) { fetch(url); }\n", encoding="utf-8")
    sums = analyze_js_ts_local_flow(p.read_text(encoding="utf-8"), p)
    assert any(s.name == "f" for s in sums)
    fn = next(s for s in sums if s.name == "f")
    assert any(h.sink_kind == "http_client" for h in fn.sink_hits)
