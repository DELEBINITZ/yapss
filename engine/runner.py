"""Template execution — select, probe, match, emit issue_tracker records.

Selection = tag allowlist INTERSECT ``applicable()`` (port + fingerprint gate).
Each matched template yields one ``{"issue_name", "issue_details": [...]}`` dict
in the exact contract ``format_data`` consumes, enriched with KEV/EPSS/severity.
"""
import logging

try:
    from urllib.parse import urlparse
except ImportError:  # pragma: no cover
    from urlparse import urlparse

from common import http_client, kev_epss, web_utils
from engine.matchers import evaluate
from engine.template import applicable, load_templates

logger = logging.getLogger(__name__)


def _eligible_ports(template, ports):
    if template.ports:
        return [p for p in ports if p in template.ports]
    return list(ports)


def _fetch(method, url, req, session, accounting, scan_id):
    if method.upper() == "GET":
        return web_utils.get_page_source(url, session, accounting, scan_id)
    headers = web_utils.build_headers(urlparse(url).netloc or url)
    resp = http_client.request(session, method, url, accounting,
                               headers=headers, data=req.get("body"))
    if resp is None:
        return None
    return web_utils.CachedResponse(resp.status_code, resp.headers, resp.text, resp.url)


def _run_template(template, asset, ports, session, accounting, scan_id):
    details = []
    cve = template.cve
    enrich = kev_epss.lookup(cve) if cve else {"kev": False, "epss": None}
    severity = kev_epss.severity(cve, template.severity) if cve else template.severity
    name = template.info.get("name", template.id)
    confidence = template.info.get("confidence", "medium")

    for port in _eligible_ports(template, ports):
        base = "%s://%s:%s" % (web_utils.get_scheme(port), asset, port)
        matched = False
        for req in template.requests:
            method = req.get("method", "GET")
            condition = req.get("matchers-condition", "and")
            matchers = req.get("matchers", [])
            for raw_path in (req.get("path") or ["{{BaseURL}}/"]):
                url = raw_path.replace("{{BaseURL}}", base)
                resp = _fetch(method, url, req, session, accounting, scan_id)
                if resp is None:
                    continue
                if evaluate(matchers, condition, resp):
                    details.append({
                        "issue_result": name,
                        "port": str(port),
                        "url": url,
                        "confidence": confidence,
                        "kev": enrich["kev"],
                        "epss": enrich["epss"],
                        "severity": severity,
                        "raw_data": {"template": template.id, "status": resp.status_code},
                    })
                    matched = True
                    break
            if matched:
                break
    return details


def run_templates(asset, ports, technologies, session, accounting, scan_id, config, deadline=None):
    """Run every eligible template against ``asset``; return finding dicts.

    ``deadline`` (epoch seconds) bounds the run to the scan's global wall-clock
    budget: once reached, no further templates are started.
    """
    import time

    engine_cfg = (config or {}).get("engine", {})
    dirs = [engine_cfg.get("templates_dir", "engine/templates")]
    dirs += list(engine_cfg.get("extra_templates_dirs") or [])
    allowlist = set(engine_cfg.get("tag_allowlist") or [])

    kev_cfg = (config or {}).get("kev_epss")
    if kev_cfg:
        kev_epss.configure(kev_cfg.get("kev"), kev_cfg.get("epss"))

    templates = []
    seen = set()
    for directory in dirs:  # earlier dirs win on duplicate ids (seed over vendor)
        for template in load_templates(directory):
            if template.id in seen:
                continue
            seen.add(template.id)
            templates.append(template)

    findings = []
    for template in templates:
        if deadline is not None and time.time() >= deadline:
            logger.warning("global budget reached; engine run truncated before %s", template.id)
            break
        if allowlist and not (set(template.tags) & allowlist):
            continue
        if not applicable(template, ports, technologies):
            continue
        try:
            details = _run_template(template, asset, ports, session, accounting, scan_id)
        except Exception as exc:  # one bad template must never abort the whole run
            logger.warning("template %s errored, skipping: %s", template.id, exc)
            continue
        if details:
            findings.append({"issue_name": template.id, "issue_details": details})
    return findings
