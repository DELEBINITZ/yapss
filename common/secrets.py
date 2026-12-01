"""Secret detection over page content.

Two correctness rules the audited original broke:
  1. The input is never globally lowercased — case-sensitive signatures
     (AWS ``AKIA…``, Google ``AIza…``) match the real casing.
  2. Structurally-valid but low-entropy matches are filtered, so
     ``AKIA`` + 16 identical chars is not reported as a live key.
"""
import math
import os
import re
from collections import Counter

import yaml

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_DEFAULT = os.path.join(_ROOT, "data", "secret_signatures.yaml")
_SIGS = None


def _entropy(value):
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((n / length) * math.log2(n / length) for n in counts.values())


def _load():
    global _SIGS
    if _SIGS is None:
        with open(_DEFAULT) as handle:
            _SIGS = yaml.safe_load(handle) or []
    return _SIGS


def scan_text(text):
    """Return a list of ``{name, match, confidence, verified}`` findings."""
    if not text:
        return []
    results = []
    for sig in _load():
        flags = 0 if sig.get("case_sensitive", True) else re.IGNORECASE
        entropy_min = sig.get("entropy_min")
        for match in re.finditer(sig["regex"], text, flags):
            value = match.group(0)
            if entropy_min is not None and _entropy(value) < entropy_min:
                continue
            results.append({
                "name": sig["name"],
                "match": value,
                "confidence": sig.get("confidence", "medium"),
                "verified": "unknown",
            })
    return results
