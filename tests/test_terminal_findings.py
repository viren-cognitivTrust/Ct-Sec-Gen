from ct_secure_gen.terminal_findings import format_all_findings_terminal, format_finding_terminal_box


def test_format_finding_box_sections() -> None:
    fin = {
        "title": "SQL injection",
        "severity": "critical",
        "what_happens": "Attacker injects SQL via the payment form.",
        "entry_point": "POST /api/payment",
        "attack_path": [
            {"step": 1, "description": "card_number read from body", "file": "app.py", "line": 10},
            {"step": 2, "description": "concatenated into query", "file": "app.py", "line": 12},
        ],
        "damage": "Customer data exposed.\nNo auth on route.",
        "exploitable": "yes",
        "exploitable_reason": "Reachable from public API.",
        "fix": "Before:\nBAD\nAfter:\nGOOD",
        "source_file": "backend/pay.py",
    }
    out = format_finding_terminal_box(fin, 1, inner_width=60, use_color=False, total=3)
    assert "WHAT HAPPENS" in out
    assert "HOW THEY DO IT" in out
    assert "Entry -> POST /api/payment" in out
    assert "Step 1 ->" in out
    assert "REAL DAMAGE" in out
    assert "EXPLOITABLE NOW?" in out
    assert "FIX" in out
    assert "Before:" in out
    assert "After:" in out
    assert "Finding 1/3" in out
    assert "╭" in out or "┌" in out


def test_format_all_empty() -> None:
    assert format_all_findings_terminal([]) == ""
