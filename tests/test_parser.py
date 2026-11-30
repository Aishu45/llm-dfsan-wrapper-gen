import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from parser import clean_and_parse  # noqa: E402

VALID = '{"function": "strlen", "taint_propagation": {}, "dfsan_mapping": {}}'


def test_plain_json():
    assert clean_and_parse(VALID)["function"] == "strlen"


def test_markdown_fence_and_prose():
    text = f"Here is the spec:\n```json\n{VALID}\n```\nHope this helps."
    assert clean_and_parse(text)["function"] == "strlen"


def test_trailing_commas():
    text = '{"function": "x", "taint_propagation": {"a": [1, 2,],}, "dfsan_mapping": {},}'
    assert clean_and_parse(text)["taint_propagation"]["a"] == [1, 2]


def test_missing_required_key():
    assert clean_and_parse('{"function": "x"}') is None


def test_no_json():
    assert clean_and_parse("I cannot answer that.") is None
    assert clean_and_parse("only an opening { brace") is None
    assert clean_and_parse("") is None
    assert clean_and_parse(None) is None
