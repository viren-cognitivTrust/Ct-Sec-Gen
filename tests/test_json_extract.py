from ct_secure_gen.llm.json_extract import extract_json_object, normalize_findings


def test_extract_json_object_fenced() -> None:
    text = 'Here:\n```json\n{"findings": []}\n```\n'
    obj = extract_json_object(text)
    assert obj == {"findings": []}


def test_normalize_findings() -> None:
    assert normalize_findings({"findings": [{"a": 1}, "bad", {"b": 2}]}) == [{"a": 1}, {"b": 2}]
