import os

os.environ.setdefault("SCAN_ID", "e2e")
os.environ.setdefault("secret_file_name", "x")
os.environ.setdefault("asm_api_host", "http://asm.local")
os.environ.setdefault("asm_api_key", "key")
os.environ.setdefault("CLIENT_ID", "client")
os.environ.setdefault("YAPSS_LOG_DIR", "/tmp/yapss-test-logs")

import main as main_mod  # noqa: E402
import worker  # noqa: E402
from common import web_utils  # noqa: E402

PLUGIN_SRC = (
    "from common import http_client, web_utils, secrets\n"
    "def run(asset, ports, config):\n"
    "    details = []\n"
    "    s = http_client.get_session(config); a = http_client.RequestAccounting()\n"
    "    for port in ports:\n"
    "        url = 'http://%s:%s/' % (asset, port)\n"
    "        r = web_utils.get_page_source(url, s, a, 'e2e')\n"
    "        if r:\n"
    "            for hit in secrets.scan_text(r.text):\n"
    "                details.append({'issue_result': hit['name'], 'port': str(port), 'url': url})\n"
    "    return {'issue_name': 'secretscan_issue', 'issue_details': details}\n"
)

TEMPLATE = """
id: e2e-demo
info: {name: E2E demo, severity: medium, tags: [exposure], cve: CVE-2021-44228}
ports: [%d]
requests:
  - method: GET
    path: ["{{BaseURL}}/seed"]
    matchers:
      - {type: word, part: body, words: ["VULN_MARKER"]}
"""


def test_end_to_end_seeded_finding(http_server, tmp_path):
    web_utils.clear_cache()
    base, register = http_server
    port = int(base.rsplit(":", 1)[1])
    register("/", 200, headers={"Server": "nginx"}, body="leak AKIAIOSFODNN7EXAMPLE here")
    register("/seed", 200, body="this is a VULN_MARKER page")

    pdir = tmp_path / "plugins"
    (pdir / "secretscan").mkdir(parents=True)
    (pdir / "secretscan" / "main.py").write_text(PLUGIN_SRC)
    (pdir / "secretscan" / "config.yaml").write_text("assets: [ip_address]\nports: [%d]\n" % port)

    tdir = tmp_path / "templates"
    tdir.mkdir()
    (tdir / "e2e.yaml").write_text(TEMPLATE % port)

    cfg = {
        "plugins": {"plugins_dir": str(pdir), "enabled_plugins": ["secretscan"]},
        "engine": {"enabled": True, "templates_dir": str(tdir), "tag_allowlist": ["exposure"]},
        "fingerprint": {"enabled": True, "data": "data/fingerprints.json"},
        "kev_epss": {"enabled": True, "kev": "data/kev.json", "epss": "data/epss.csv"},
        "http": {"timeout": 2, "retries": 0, "backoff_factor": 0, "verify": False, "proxy_env": "CUSTOM_HTTP_PROXY"},
        "egress_health": {"fail_ratio": 0.8, "min_requests": 5},
        "runner": {"per_check_timeout": 5, "global_budget": 30},
    }

    result = main_mod.main(("127.0.0.1", "ip_address", [port]), scan_id="e2e", config=cfg)

    assert "e2e-demo" in result["findings"]          # engine template fired (keyed by issue id)
    assert "secretscan" in result["findings"]         # plugin fired (keyed by plugin name)
    assert result["findings"]["secretscan"]["issue_name"] == "secretscan_issue"
    assert result["degraded"] is False

    records = worker.format_data(result["findings"], "e2e", "127.0.0.1", result["degraded"])
    eng = [r for r in records if r["issue_name"] == "e2e-demo"][0]
    assert eng["issue_data"][0]["kev"] is True          # CVE-2021-44228 in KEV
    assert isinstance(eng["issue_data"][0]["epss"], float)
    assert eng["issue_data"][0]["severity"] == "critical"
