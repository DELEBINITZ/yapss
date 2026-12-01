"""A safe subset of the nuclei DSL for `dsl` matchers.

Expressions are translated (``&&``/``||``/``!`` -> Python), parsed to an AST,
and rejected unless every node is on a strict whitelist (no attribute access,
no imports, calls only to whitelisted helpers). Evaluation runs with empty
builtins. Anything unsupported or malformed evaluates to ``False`` — a bad or
hostile expression can neither crash a scan nor execute code.
"""
import ast
import re

_ALLOWED = {
    ast.Expression, ast.BoolOp, ast.UnaryOp, ast.BinOp, ast.Compare, ast.Call,
    ast.Name, ast.Load, ast.And, ast.Or, ast.Not, ast.USub,
    ast.Eq, ast.NotEq, ast.Lt, ast.Gt, ast.LtE, ast.GtE, ast.In, ast.NotIn,
    ast.Add, ast.Sub, ast.Mod, ast.Mult, ast.List, ast.Tuple, ast.Constant,
}
# Legacy literal node types (Python < 3.8 compatibility; harmless on 3.9+).
for _name in ("Str", "Num", "NameConstant", "Bytes"):
    _n = getattr(ast, _name, None)
    if _n is not None:
        _ALLOWED.add(_n)


def _regex(pattern, value):
    try:
        return re.search(pattern, value or "") is not None
    except re.error:
        return False


_FUNCS = {
    "contains": lambda s, sub: (sub in (s or "")),
    "contains_any": lambda s, *subs: any((x in (s or "")) for x in subs),
    "contains_all": lambda s, *subs: all((x in (s or "")) for x in subs),
    "startswith": lambda s, p: (s or "").startswith(p),
    "endswith": lambda s, p: (s or "").endswith(p),
    "to_lower": lambda s: (s or "").lower(),
    "tolower": lambda s: (s or "").lower(),
    "to_upper": lambda s: (s or "").upper(),
    "toupper": lambda s: (s or "").upper(),
    "len": lambda s: len(s if s is not None else ""),
    "regex": _regex,
    "trim": lambda s: (s or "").strip(),
}


def _translate(expr):
    expr = expr.replace("&&", " and ").replace("||", " or ")
    expr = re.sub(r"!(?!=)", " not ", expr)  # ! but not !=
    return expr.strip()  # leading space would be an IndentationError in eval mode


def _validate(tree):
    for node in ast.walk(tree):
        if type(node) not in _ALLOWED:
            raise ValueError("disallowed node %s" % type(node).__name__)
        if isinstance(node, ast.Call):
            if not isinstance(node.func, ast.Name) or node.func.id not in _FUNCS:
                raise ValueError("disallowed call")


def evaluate_dsl(expr, context):
    """Evaluate one DSL expression against ``context``; False on anything unsafe/unsupported."""
    try:
        tree = ast.parse(_translate(expr), mode="eval")
        _validate(tree)
        namespace = {"__builtins__": {}}
        namespace.update(_FUNCS)
        namespace.update(context or {})
        return bool(eval(compile(tree, "<dsl>", "eval"), namespace))
    except Exception:
        return False
