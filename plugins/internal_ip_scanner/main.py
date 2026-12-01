"""Internal (RFC1918) IP address leakage in responses.

Detection-only: fetches the page and flags private-range IPs disclosed in the
body or headers (common in error pages, debug output, redirects, SSRF echoes).
"""
import re

from common import http_client, web_utils

ISSUE = "internal_ip_exposed"
_RFC1918 = re.compile(
    r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}"
    r"|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}"
    r"|192\.168\.\d{1,3}\.\d{1,3})\b"
)


def _scan(text):
    return sorted(set(m.group(0) for m in _RFC1918.finditer(text or "")))


def run(asset, ports, config):
    details = []
    session = http_client.get_session(config)
    acc = http_client.RequestAccounting()
    scan_id = config.get("_scan_id", "local")
    for port in ports:
        url = "%s://%s:%s/" % (web_utils.get_scheme(port), asset, port)
        resp = web_utils.get_page_source(url, session, acc, scan_id)
        if not resp:
            continue
        header_text = "\n".join("%s: %s" % (k, v) for k, v in resp.headers.items())
        found = _scan(resp.text) + _scan(header_text)
        found = sorted(set(found))
        if found:
            details.append({
                "issue_result": "Internal RFC1918 IP address(es) disclosed: %s" % ", ".join(found),
                "port": str(port),
                "url": url,
                "confidence": "medium",
                "raw_data": {"addresses": found},
            })
    return {"issue_name": ISSUE, "issue_details": details}


if __name__ == "__main__":
    print(run("127.0.0.1", [80], {"http": {}}))
