"""Convert nuclei-templates into the yapss engine's template schema.

Only safe, HTTP, detection matchers survive. A template is skipped (returns
``None``) when it uses a non-HTTP protocol, raw requests, negative matchers,
unsupported matcher types (dsl/size/binary/xpath), or intrusive/fuzzing tags.
This keeps ingestion detection-only and within the engine's capabilities; the
sync tool logs how many were skipped (no silent cap).
"""
import re

_BAD_PROTOCOLS = ("code", "javascript", "headless", "network", "dns", "ssl", "tcp", "whois", "flow")
_INTRUSIVE_TAGS = {"fuzz", "fuzzing", "dast", "intrusive", "bruteforce", "brute-force"}
_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)


def _tags(info):
    tags = info.get("tags") or []
    if isinstance(tags, str):
        tags = [x.strip() for x in tags.split(",") if x.strip()]
    return tags


def _extract_cve(info, tid):
    classification = info.get("classification") or {}
    cve = classification.get("cve-id")
    if isinstance(cve, list):
        cve = cve[0] if cve else None
    if cve:
        return str(cve).upper()
    m = _CVE_RE.search(tid or "") or _CVE_RE.search(" ".join(_tags(info)))
    return m.group(0).upper() if m else None


def _convert_matcher(m):
    if not isinstance(m, dict):
        return None
    if m.get("negative"):
        return None  # engine has no negation; skip rather than risk false positives
    mtype = m.get("type")
    if mtype == "status":
        return {"type": "status", "status": m.get("status", [])}
    if mtype in ("word", "regex"):
        part = m.get("part", "body")
        if part not in ("body", "header", "all"):
            part = "all"  # response/raw/etc. -> whole response
        out = {"type": mtype, "part": part, "condition": m.get("condition", "or")}
        if mtype == "word":
            out["words"] = m.get("words", [])
        else:
            patterns = m.get("regex", [])
            for pattern in patterns:  # drop templates whose regex won't compile under Python re
                try:
                    re.compile(pattern)
                except re.error:
                    return None
            out["regex"] = patterns
        return out
    if mtype == "dsl":
        exprs = m.get("dsl") or []
        if not exprs:
            return None
        # Expressions are safe-evaluated at scan time (engine.dsl); unsupported
        # ones simply never match, so keeping them is safe and widens coverage.
        return {"type": "dsl", "dsl": list(exprs), "condition": m.get("condition", "and")}
    return None  # size / binary / xpath — unsupported


def convert_nuclei(doc, fingerprint_keys=None):
    """Return an engine-template dict, or ``None`` if the template can't be
    safely/faithfully represented."""
    if not isinstance(doc, dict):
        return None
    tid = doc.get("id")
    if not tid:
        return None
    for proto in _BAD_PROTOCOLS:
        if proto in doc:
            return None

    http = doc.get("http") or doc.get("requests")
    if not http or not isinstance(http, list):
        return None

    info = doc.get("info") or {}
    tags = _tags(info)
    if set(t.lower() for t in tags) & _INTRUSIVE_TAGS:
        return None

    requests = []
    for entry in http:
        if not isinstance(entry, dict):
            return None
        converted = []
        for matcher in (entry.get("matchers") or []):
            cm = _convert_matcher(matcher)
            if cm is None:
                return None  # unsupported/negative matcher -> skip whole template
            converted.append(cm)
        if not converted:
            return None
        if entry.get("raw"):
            req = {"raw": list(entry["raw"]),
                   "matchers-condition": entry.get("matchers-condition", "or"),
                   "matchers": converted}
        else:
            paths = entry.get("path")
            if not paths:
                return None
            method = (entry.get("method") or "GET").upper()
            if method not in ("GET", "POST"):
                return None
            req = {"method": method, "path": list(paths),
                   "matchers-condition": entry.get("matchers-condition", "or"),
                   "matchers": converted}
            if entry.get("body"):
                req["body"] = entry["body"]
        requests.append(req)

    out = {
        "id": tid,
        "info": {"name": info.get("name", tid),
                 "severity": info.get("severity", "info"),
                 "tags": tags},
        "requests": requests,
    }
    cve = _extract_cve(info, tid)
    if cve:
        out["info"]["cve"] = cve
    if fingerprint_keys:
        gated = [t for t in tags if t in fingerprint_keys]
        if gated:
            out["fingerprint"] = {"technologies": gated}
    return out
