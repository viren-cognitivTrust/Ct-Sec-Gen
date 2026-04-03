from ct_secure_gen.fix_sections import parse_fix_before_after


def test_parse_split() -> None:
    b, a = parse_fix_before_after("Before:\nx=1\nAfter:\nx=2")
    assert b == "x=1"
    assert a == "x=2"


def test_parse_case_insensitive() -> None:
    b, a = parse_fix_before_after("BEFORE:\nA\nafter:\nB")
    assert b == "A"
    assert a == "B"


def test_parse_plain() -> None:
    b, a = parse_fix_before_after("Use parameterized queries.")
    assert b is None
    assert a == "Use parameterized queries."
