from common import http_client, web_utils
from engine.convert import convert_nuclei
from engine.runner import run_templates

HTTP = {"http": {"timeout": 2, "retries": 0, "backoff_factor": 0, "verify": False, "proxy_env": "X"}}

RAW_TMPL = """
id: raw-demo
info: {name: raw demo, severity: info, tags: [exposure]}
ports: [%d]
requests:
  - raw:
      - |
        GET /rawpath HTTP/1.1
        Host: {{Hostname}}
        Accept: */*
    matchers:
      - {type: word, words: ["RAWHIT"]}
"""


def test_runner_executes_raw_request(http_server, tmp_path):
    base, register = http_server
    port = int(base.rsplit(":", 1)[1])
    register("/rawpath", 200, body="this is a RAWHIT body")
    d = tmp_path / "t"
    d.mkdir()
    (d / "raw.yaml").write_text(RAW_TMPL % port)
    cfg = dict(HTTP)
    cfg["engine"] = {"enabled": True, "templates_dir": str(d), "tag_allowlist": ["exposure"]}
    web_utils.clear_cache()
    s = http_client.get_session(cfg)
    a = http_client.RequestAccounting()
    ids = {f["issue_name"] for f in run_templates("127.0.0.1", [port], [], s, a, "s", cfg)}
    assert "raw-demo" in ids


def test_convert_keeps_raw_request():
    doc = {"id": "r", "info": {"tags": ["cve"]},
           "http": [{"raw": ["GET / HTTP/1.1\nHost: {{Hostname}}"],
                     "matchers": [{"type": "status", "status": [200]}]}]}
    out = convert_nuclei(doc)
    assert out is not None
    assert out["requests"][0]["raw"]
