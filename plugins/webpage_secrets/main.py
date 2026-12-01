"""Exposed secrets in page source.

Uses the shared, case-correct ``common.secrets`` corpus (the original
lowercased the whole page and killed every uppercase-requiring key). The full
secret is never echoed back into a finding — only a short prefix.
"""
from common import http_client, secrets, web_utils

ISSUE = "webpage_secrets"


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
        for hit in secrets.scan_text(resp.text):
            masked = (hit["match"][:6] + "…") if len(hit["match"]) > 6 else "…"
            details.append({
                "issue_result": "Exposed secret in page source: %s" % hit["name"],
                "port": str(port),
                "url": url,
                "confidence": hit["confidence"],
                "raw_data": {"name": hit["name"], "match_prefix": masked, "verified": hit["verified"]},
            })
    return {"issue_name": ISSUE, "issue_details": details}


if __name__ == "__main__":
    print(run("127.0.0.1", [80], {"http": {}}))
