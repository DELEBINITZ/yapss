"""CVE-2022-36883 — Jenkins Git plugin unauthenticated SCM trigger / info leak.

Detection-only: a benign GET to the notifyCommit endpoint; a vulnerable
instance echoes SCM markers. No commit is forced, no exploit payload.
"""
from common import http_client, web_utils

ISSUE = "jenkins_cve_2022_36883"
CVE = "CVE-2022-36883"


def run(asset, ports, config):
    details = []
    session = http_client.get_session(config)
    acc = http_client.RequestAccounting()
    scan_id = config.get("_scan_id", "local")
    for port in ports:
        base = "%s://%s:%s" % (web_utils.get_scheme(port), asset, port)
        url = base + "/git/notifyCommit?url=https://example.com/repo.git"
        resp = web_utils.get_page_source(url, session, acc, scan_id)
        if resp and resp.status_code == 200 and "repository:" in resp.text and "SCM API plugin" in resp.text:
            details.append({
                "issue_result": "Possibly vulnerable to CVE-2022-36883 (Jenkins Git plugin unauth SCM trigger).",
                "port": str(port),
                "url": url,
                "confidence": "medium",
                "cve": CVE,
                "severity": "medium",
            })
    return {"issue_name": ISSUE, "issue_details": details}


if __name__ == "__main__":
    print(run("127.0.0.1", [8080], {"http": {}}))
