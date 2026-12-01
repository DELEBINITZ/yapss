"""Technology fingerprinting — one recon probe per asset, cached and reused.

Gates CVE checks on tech match (so a Citrix probe only fires at Citrix). The
``recon_failed`` flag is the key safety signal: when every probe fails with a
network error (dead proxy/egress), the scan is marked DEGRADED instead of
reported clean. "Couldn't look" is never "looked, found nothing".
"""
import json
import os
import re

from easmworkerlib import scan_caching

from common import web_utils

_DB_CACHE = {}


class FingerprintResult(object):
    def __init__(self, technologies, recon_failed):
        self.technologies = technologies
        self.recon_failed = recon_failed


def _load_db(path):
    if path not in _DB_CACHE:
        with open(path) as handle:
            _DB_CACHE[path] = json.load(handle)
    return _DB_CACHE[path]


def _header_value(headers, name):
    for key, value in headers.items():
        if key.lower() == name.lower():
            return value
    return None


def _matches(tech_def, headers, body, cookies):
    has_group = False
    header_def = tech_def.get("headers")
    if header_def:
        has_group = True
        for name, pattern in header_def.items():
            value = _header_value(headers, name)
            if value is None or not re.search(pattern, value, re.I):
                return False
    html = tech_def.get("html")
    if html:
        has_group = True
        if not any(re.search(pat, body, re.I) for pat in html):
            return False
    cookie_pats = tech_def.get("cookies")
    if cookie_pats:
        has_group = True
        if not any(re.search(pat, cookies, re.I) for pat in cookie_pats):
            return False
    return has_group


def fingerprint(asset, ports, session, accounting, scan_id, config):
    """Probe ``asset`` once across ``ports`` and return a FingerprintResult."""
    fp_cfg = (config or {}).get("fingerprint", {})
    db_path = fp_cfg.get("data", "data/fingerprints.json")
    db = _load_db(db_path)

    probe_ports = ports or [80, 443]
    attempts = 0
    successes = 0
    techs = set()
    for port in probe_ports:
        url = "%s://%s:%s/" % (web_utils.get_scheme(port), asset, port)
        attempts += 1
        resp = web_utils.get_page_source(url, session, accounting, scan_id)
        if resp is None:
            continue
        successes += 1
        cookies = _header_value(resp.headers, "Set-Cookie") or ""
        for tech, tech_def in db.items():
            if _matches(tech_def, resp.headers, resp.text, cookies):
                techs.add(tech)

    recon_failed = attempts > 0 and successes == 0
    result = FingerprintResult(sorted(techs), recon_failed)
    scan_caching.set("fingerprint:%s:%s" % (scan_id, asset),
                     {"technologies": result.technologies, "recon_failed": recon_failed})
    return result
