from ct_secure_gen.llm.finding_sanitize import sanitize_finding


def test_sanitize_renumbers_and_drops_bad_lines() -> None:
    f = {
        "attack_path": [
            {"step": 9, "description": "ok", "file": "a.py", "line": 1},
            {"step": 2, "description": "bad line", "file": "a.py", "line": "x"},
            {"step": 3, "description": "also ok", "file": "a.py", "line": 2},
        ]
    }
    sanitize_finding(f)
    assert len(f["attack_path"]) == 2
    assert f["attack_path"][0]["step"] == 1
    assert f["attack_path"][1]["step"] == 2
    assert f["attack_path"][0]["line"] == 1
    assert f["attack_path"][1]["line"] == 2
