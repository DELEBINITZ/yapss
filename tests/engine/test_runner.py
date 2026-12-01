from common import http_client, web_utils
from engine.runner import run_templates

HTTP = {"http": {"timeout": 2, "retries": 0, "backoff_factor": 0, "verify": False, "proxy_env": "CUSTOM_HTTP_PROXY"}}


def _ctx():
    web_utils.clear_cache()
    return http_client.get_session(HTTP), http_client.RequestAccounting()


def _port(base):
    return int(base.rsplit(":", 1)[1])


def _config(tmp_path, allowlist):
    cfg = dict(HTTP)
    cfg["engine"] = {"enabled": True, "templates_dir": str(tmp_path), "tag_allowlist": allowlist}
    return cfg


def _write(tmp_path, name, body):
    (tmp_path / name).write_text(body)


SNOW = """
id: servicenow-demo
info: {name: ServiceNow demo, severity: high, tags: [cve], cve: CVE-2022-38463}
requests:
  - method: GET
    path: ["{{BaseURL}}/login.do"]
    matchers:
      - {type: status, status: [200]}
      - {type: word, part: body, words: ["ServiceNow"]}
"""


def test_matching_template_emits_finding(http_server, tmp_path):
    base, register = http_server
    register("/login.do", 200, body="Welcome to ServiceNow")
    _write(tmp_path, "snow.yaml", SNOW)
    session, acc = _ctx()
    findings = run_templates("127.0.0.1", [_port(base)], [], session, acc, "s1", _config(tmp_path, ["cve"]))
    assert len(findings) == 1
    f = findings[0]
    assert f["issue_name"] == "servicenow-demo"
    assert f["issue_details"][0]["url"].endswith("/login.do")
    assert f["issue_details"][0]["port"] == str(_port(base))


def test_non_matching_emits_nothing(http_server, tmp_path):
    base, register = http_server
    register("/login.do", 200, body="nothing here")
    _write(tmp_path, "snow.yaml", SNOW)
    session, acc = _ctx()
    findings = run_templates("127.0.0.1", [_port(base)], [], session, acc, "s2", _config(tmp_path, ["cve"]))
    assert findings == []


def test_tag_allowlist_filters(http_server, tmp_path):
    base, register = http_server
    register("/login.do", 200, body="Welcome to ServiceNow")
    _write(tmp_path, "snow.yaml", SNOW)
    session, acc = _ctx()
    findings = run_templates("127.0.0.1", [_port(base)], [], session, acc, "s3", _config(tmp_path, ["exposure"]))
    assert findings == []  # tag 'cve' not in allowlist


KEV_TMPL = """
id: kev-demo
info: {name: KEV demo, severity: medium, tags: [kev], cve: CVE-2021-44228}
requests:
  - method: GET
    path: ["{{BaseURL}}/x"]
    matchers:
      - {type: status, status: [200]}
"""


def test_finding_carries_kev_epss(http_server, tmp_path):
    base, register = http_server
    register("/x", 200, body="anything")
    _write(tmp_path, "kev.yaml", KEV_TMPL)
    session, acc = _ctx()
    findings = run_templates("127.0.0.1", [_port(base)], [], session, acc, "s4", _config(tmp_path, ["kev"]))
    detail = findings[0]["issue_details"][0]
    assert detail["kev"] is True  # CVE-2021-44228 (Log4Shell) is in KEV
    assert isinstance(detail["epss"], float)
    assert detail["severity"] == "critical"  # base 'medium' escalated by KEV
