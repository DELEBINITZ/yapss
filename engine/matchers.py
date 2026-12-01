"""Matcher evaluation for template requests.

Supported matcher ``type``s: ``status``, ``word``, ``regex``, ``header``.
``word``/``regex`` take a ``part`` (``body`` default, ``header``, or ``all``)
and an inner ``condition`` (``or`` default, or ``and``). The top-level
``matchers-condition`` (passed as ``condition``) combines matchers with
``and`` (default) or ``or``.
"""
import re

from engine.dsl import evaluate_dsl


def _dsl_context(response):
    header_text = "\n".join("%s: %s" % (k, v) for k, v in response.headers.items())
    body = response.text or ""
    return {"body": body, "status_code": response.status_code,
            "content_length": len(body), "header": header_text, "all_headers": header_text}


def _part_text(response, part):
    if part in ("header", "headers"):
        return "\n".join("%s: %s" % (k, v) for k, v in response.headers.items())
    if part == "all":
        header_text = "\n".join("%s: %s" % (k, v) for k, v in response.headers.items())
        return header_text + "\n" + (response.text or "")
    return response.text or ""


def _match_one(matcher, response):
    mtype = matcher.get("type")
    if mtype == "status":
        return response.status_code in matcher.get("status", [])
    if mtype == "word":
        text = _part_text(response, matcher.get("part", "body"))
        words = matcher.get("words", [])
        if matcher.get("condition", "or") == "and":
            return all(w in text for w in words)
        return any(w in text for w in words)
    if mtype == "regex":
        text = _part_text(response, matcher.get("part", "body"))
        patterns = matcher.get("regex", [])

        def _ok(pattern):
            # Templates may carry Go/RE2 regex invalid in Python re — a bad
            # pattern must never crash the scan; treat it as no-match.
            try:
                return re.search(pattern, text) is not None
            except re.error:
                return False

        if matcher.get("condition", "or") == "and":
            return all(_ok(p) for p in patterns)
        return any(_ok(p) for p in patterns)
    if mtype == "header":
        key = (matcher.get("key") or "").lower()
        value = matcher.get("value")
        actual = None
        for k, v in response.headers.items():
            if k.lower() == key:
                actual = v
                break
        if actual is None:
            return False
        if value is None:
            return True
        return re.search(value, actual) is not None
    if mtype == "dsl":
        exprs = matcher.get("dsl", [])
        if not exprs:
            return False
        ctx = _dsl_context(response)
        if matcher.get("condition", "and") == "or":
            return any(evaluate_dsl(e, ctx) for e in exprs)
        return all(evaluate_dsl(e, ctx) for e in exprs)
    return False


def evaluate(matchers, condition, response):
    """Return whether ``response`` satisfies ``matchers`` under ``condition``."""
    if not matchers:
        return False
    results = [_match_one(m, response) for m in matchers]
    if condition == "or":
        return any(results)
    return all(results)
