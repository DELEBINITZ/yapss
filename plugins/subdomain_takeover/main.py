"""Subdomain takeover detection (CNAME/NXDOMAIN + HTTP body fingerprint).

Uses the vendored can-i-take-over-xyz ``fingerprints.json``. Two paths:
  - dangling CNAME to an NXDOMAIN-takeover service (no HTTP needed), and
  - CNAME to a service whose unclaimed-page fingerprint appears in the body.
``resolve_cname`` / ``host_resolves`` are module-level so they can be swapped
in tests and so DNS stays injectable.
"""
import json
import os
import socket

from common import http_client, web_utils

ISSUE = "subdomain_takeover"
_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
_DATA = os.path.join(_ROOT, "data", "takeover_fingerprints.json")
_FP = None


def _load_fingerprints():
    global _FP
    if _FP is None:
        try:
            with open(_DATA) as handle:
                _FP = json.load(handle)
        except (IOError, ValueError):
            _FP = []
    return _FP


def resolve_cname(host):
    try:
        name, _aliases, _addrs = socket.gethostbyname_ex(host)
        return name
    except Exception:
        return None


def host_resolves(host):
    try:
        socket.getaddrinfo(host, None)
        return True
    except Exception:
        return False


def _finding(service, reason, confidence):
    return {
        "issue_result": "Possible subdomain takeover (%s): %s" % (service, reason),
        "confidence": confidence,
        "raw_data": {"service": service, "reason": reason},
    }


def run(asset, ports, config):
    details = []
    cname = resolve_cname(asset)
    if not cname:
        return {"issue_name": ISSUE, "issue_details": details}

    session = None
    scan_id = config.get("_scan_id", "local")
    for entry in _load_fingerprints():
        if not entry.get("vulnerable"):
            continue
        patterns = entry.get("cname") or []
        if not any(p and p in cname for p in patterns):
            continue
        service = entry.get("service", "unknown")
        if entry.get("nxdomain") or entry.get("fingerprint") == "NXDOMAIN":
            if not host_resolves(cname):
                details.append(_finding(service, "dangling CNAME resolves NXDOMAIN", "high"))
                break
        else:
            marker = entry.get("fingerprint")
            if not marker:
                continue
            if session is None:
                session = http_client.get_session(config)
            acc = http_client.RequestAccounting()
            for port in (ports or [80, 443]):
                url = "%s://%s:%s/" % (web_utils.get_scheme(port), asset, port)
                resp = web_utils.get_page_source(url, session, acc, scan_id)
                if resp and marker in resp.text:
                    details.append(_finding(service, "unclaimed-service fingerprint in body", "high"))
                    break
            if details:
                break
    return {"issue_name": ISSUE, "issue_details": details}


if __name__ == "__main__":
    print(run("example.com", [80], {"http": {}}))
