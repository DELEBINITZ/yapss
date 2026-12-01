"""Matcher evaluation for template requests.

Supported matcher ``type``s: ``status``, ``word``, ``regex``, ``header``.
``word``/``regex`` take a ``part`` (``body`` default, ``header``, or ``all``)
and an inner ``condition`` (``or`` default, or ``and``). The top-level
``matchers-condition`` (passed as ``condition``) combines matchers with
``and`` (default) or ``or``.
"""
import re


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
    return False


def evaluate(matchers, condition, response):
    """Return whether ``response`` satisfies ``matchers`` under ``condition``."""
    if not matchers:
        return False
    results = [_match_one(m, response) for m in matchers]
    if condition == "or":
        return any(results)
    return all(results)
