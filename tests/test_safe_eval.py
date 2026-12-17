from __future__ import annotations

import pytest

from saas_ai_tm.safe_eval import (
    ExpressionError,
    UnknownFact,
    evaluate,
    evaluate_bool,
    referenced_names,
)

CTX = {
    "a": {"b": True, "n": 3, "mode": "cross_record_rag", "items": ["x", "y"]},
    "opt": None,
    "flag": False,
}


@pytest.mark.parametrize(
    "expr,expected",
    [
        ("a.b == true", True),
        ("a.b == True", True),
        ("a.n >= 3 and a.n < 4", True),
        ("a.mode in ['cross_record_rag', 'enterprise_wide_connectors']", True),
        ("a.mode not in ('none',)", True),
        ("'x' in a.items", True),
        ("len(a.items) == 2", True),
        ("not flag", True),
        ("flag or a.b", True),
        ("1 < a.n < 5", True),
        ("1 < a.n < 2", False),
        ("-1 < a.n", True),
        ("opt == null", True),
        ("a.items == []", False),
    ],
)
def test_expressions(expr: str, expected: bool) -> None:
    assert evaluate_bool(expr, CTX) is expected


def test_unknown_propagation_with_kleene_logic() -> None:
    with pytest.raises(UnknownFact) as exc:
        evaluate("opt.persistent == true", CTX)
    assert exc.value.path == "opt"
    assert evaluate_bool("a.b == true or opt.x == true", CTX) is True
    assert evaluate_bool("flag == true and opt.x == true", CTX) is False
    with pytest.raises(UnknownFact):
        evaluate("a.b == true and opt.x == true", CTX)
    with pytest.raises(UnknownFact):
        evaluate("opt > 1", CTX)


@pytest.mark.parametrize(
    "expr",
    [
        "__import__('os').system('id')",
        "a.__class__",
        "open('x')",
        "[x for x in a.items]",
        "lambda: 1",
        "a.n + 1",
        "a['b']",
        "len(a.items, 2)",
        "len(x=1)",
        "b'bytes' == 1",
        "a.n ==",
    ],
)
def test_rejects_unsafe_or_unsupported(expr: str) -> None:
    with pytest.raises(ExpressionError):
        evaluate(expr, CTX)


def test_unknown_names_and_type_errors() -> None:
    with pytest.raises(ExpressionError, match=r"unknown name 'a\.zz'"):
        evaluate("a.zz == 1", CTX)
    with pytest.raises(ExpressionError, match="cannot look up"):
        evaluate("a.n.x == 1", CTX)
    with pytest.raises(ExpressionError, match="cannot compare"):
        evaluate("a.mode > 1", CTX)


def test_referenced_names() -> None:
    assert referenced_names("a.b == true and len(a.items) > 0 or flag") == {
        "a.b",
        "a.items",
        "flag",
    }
