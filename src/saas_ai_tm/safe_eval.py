"""A tiny, restricted expression evaluator for rule conditions and probe assertions.

Only a whitelisted subset of Python expression syntax is accepted:

* literals (str, int, float, bool), lists/tuples of literals, and the names
  ``true``/``false``/``null`` (YAML-style) as well as ``True``/``False``/``None``;
* dotted lookups into the supplied context mapping (``grounding.mode``);
* comparisons (``== != < <= > >= in not in``), ``and``/``or``/``not``;
* a single whitelisted call, ``len(x)``.

Nothing is ever passed to ``eval``/``exec``/``compile`` with code objects that could run
arbitrary code: the AST is walked by hand. Attribute names starting with ``_`` are
rejected outright.

Unknown facts
-------------
If a lookup traverses a value that is ``None`` (for example an omitted optional manifest
block) the evaluator raises :class:`UnknownFact`. ``and``/``or`` are short-circuited with
Kleene semantics so ``x == false or unknown`` is still ``True`` when ``x`` is false.
"""

from __future__ import annotations

import ast
import operator
from collections.abc import Callable, Mapping
from functools import lru_cache
from typing import Any

_CONSTS = {"true": True, "false": False, "null": None, "True": True, "False": False, "None": None}

_CMP: dict[type[ast.cmpop], Callable[[Any, Any], bool]] = {
    ast.Eq: operator.eq,
    ast.NotEq: operator.ne,
    ast.Lt: operator.lt,
    ast.LtE: operator.le,
    ast.Gt: operator.gt,
    ast.GtE: operator.ge,
    ast.In: lambda a, b: a in b,
    ast.NotIn: lambda a, b: a not in b,
}
_FUNCS: dict[str, Callable[[Any], Any]] = {"len": len}


class ExpressionError(ValueError):
    """The expression uses syntax or names that are not allowed."""


class UnknownFact(LookupError):  # noqa: N818 - a signal, not a failure
    """A referenced fact is unknown (its containing block was omitted or is null)."""

    def __init__(self, path: str) -> None:
        super().__init__(path)
        self.path = path


@lru_cache(maxsize=1024)
def parse(expr: str) -> ast.Expression:
    try:
        tree = ast.parse(expr, mode="eval")
    except SyntaxError as exc:
        raise ExpressionError(f"syntax error in {expr!r}: {exc.msg}") from exc
    _check(tree.body, expr)
    return tree


def _check(node: ast.AST, expr: str) -> None:
    allowed = (
        ast.BoolOp,
        ast.And,
        ast.Or,
        ast.UnaryOp,
        ast.Not,
        ast.USub,
        ast.Compare,
        ast.Name,
        ast.Load,
        ast.Attribute,
        ast.Constant,
        ast.List,
        ast.Tuple,
        ast.Call,
        *_CMP.keys(),
    )
    for sub in ast.walk(node):
        if not isinstance(sub, allowed):
            raise ExpressionError(f"{type(sub).__name__} is not allowed in {expr!r}")
        if isinstance(sub, ast.Attribute) and sub.attr.startswith("_"):
            raise ExpressionError(f"private attribute access is not allowed in {expr!r}")
        if isinstance(sub, ast.Call):
            if not isinstance(sub.func, ast.Name) or sub.func.id not in _FUNCS:
                raise ExpressionError(f"only {sorted(_FUNCS)} may be called in {expr!r}")
            if sub.keywords or len(sub.args) != 1:
                raise ExpressionError(f"len() takes exactly one argument in {expr!r}")
        if isinstance(sub, ast.Constant) and not isinstance(
            sub.value, str | int | float | bool | type(None)
        ):
            raise ExpressionError(f"unsupported literal in {expr!r}")


def _dotted(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return f"{_dotted(node.value)}.{node.attr}"
    raise ExpressionError("only dotted names may be looked up")


def _lookup(path: str, ctx: Mapping[str, Any]) -> Any:
    cur: Any = ctx
    walked: list[str] = []
    for part in path.split("."):
        if cur is None:
            raise UnknownFact(".".join(walked))
        walked.append(part)
        if isinstance(cur, Mapping):
            if part not in cur:
                raise ExpressionError(f"unknown name '{'.'.join(walked)}'")
            cur = cur[part]
        else:
            raise ExpressionError(f"cannot look up '{part}' on a {type(cur).__name__}")
    return cur


def _eval(node: ast.AST, ctx: Mapping[str, Any]) -> Any:
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.Name):
        if node.id in _CONSTS:
            return _CONSTS[node.id]
        value = _lookup(node.id, ctx)
        return value
    if isinstance(node, ast.Attribute):
        path = _dotted(node)
        value = _lookup(path, ctx)
        return value
    if isinstance(node, ast.List | ast.Tuple):
        return [_eval(e, ctx) for e in node.elts]
    if isinstance(node, ast.UnaryOp):
        operand = _eval(node.operand, ctx)
        if isinstance(node.op, ast.Not):
            return not operand
        return -operand
    if isinstance(node, ast.Call):
        assert isinstance(node.func, ast.Name)
        return _FUNCS[node.func.id](_eval(node.args[0], ctx))
    if isinstance(node, ast.BoolOp):
        unknown: UnknownFact | None = None
        is_and = isinstance(node.op, ast.And)
        for value_node in node.values:
            try:
                value = bool(_eval(value_node, ctx))
            except UnknownFact as exc:
                unknown = unknown or exc
                continue
            if is_and and not value:
                return False
            if not is_and and value:
                return True
        if unknown is not None:
            raise unknown
        return is_and
    if isinstance(node, ast.Compare):
        left = _eval(node.left, ctx)
        for op, comp in zip(node.ops, node.comparators, strict=True):
            right = _eval(comp, ctx)
            explicit_null = _is_null_literal(comp) or _is_null_literal(node.left)
            if (left is None or right is None) and not explicit_null:
                raise UnknownFact(_safe_path(node.left))
            try:
                ok = _CMP[type(op)](left, right)
            except TypeError as exc:
                raise ExpressionError(f"cannot compare {left!r} and {right!r}") from exc
            if not ok:
                return False
            left = right
        return True
    raise ExpressionError(f"{type(node).__name__} is not allowed")  # pragma: no cover


def _is_null_literal(node: ast.AST) -> bool:
    return isinstance(node, ast.Name) and node.id in {"null", "None"}


def _safe_path(node: ast.AST) -> str:
    try:
        return _dotted(node)
    except ExpressionError:
        return "<expression>"


def evaluate(expr: str, ctx: Mapping[str, Any]) -> Any:
    """Evaluate ``expr`` against ``ctx``. Raises ExpressionError or UnknownFact."""
    return _eval(parse(expr).body, ctx)


def evaluate_bool(expr: str, ctx: Mapping[str, Any]) -> bool:
    return bool(evaluate(expr, ctx))


def referenced_names(expr: str) -> set[str]:
    """Longest dotted names referenced by ``expr`` (excluding literals and functions)."""
    tree = parse(expr)
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute):
            names.add(_dotted(node))
        elif isinstance(node, ast.Name) and node.id not in _CONSTS and node.id not in _FUNCS:
            names.add(node.id)
    return {n for n in names if not any(o != n and o.startswith(n + ".") for o in names)}
