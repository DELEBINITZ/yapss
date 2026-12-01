from common.web_utils import CachedResponse
from engine.convert import convert_nuclei
from engine.matchers import evaluate
from engine.runner import run_templates
from common import http_client, web_utils

BAD = "(?<name>x)"  # valid in Go/RE2, invalid in Python re


def resp(body=""):
    return CachedResponse(200, {}, body, "http://t/")


def test_match_regex_bad_pattern_does_not_raise():
    # an uncompilable regex must evaluate to no-match, never crash
    assert evaluate([{"type": "regex", "regex": [BAD], "part": "body"}], "and", resp("x")) is False


def test_convert_rejects_uncompilable_regex():
    doc = {"id": "x", "info": {"tags": ["cve"]},
           "http": [{"path": ["{{BaseURL}}/"], "matchers": [{"type": "regex", "regex": [BAD]}]}]}
    assert convert_nuclei(doc) is None


def test_runner_isolates_bad_template(http_server, tmp_path):
    base, register = http_server
    port = int(base.rsplit(":", 1)[1])
    register("/good", 200, body="HIT")
    d = tmp_path / "t"
    d.mkdir()
    # bad template: uncompilable regex; good template: plain word
    (d / "bad.yaml").write_text(
        "id: bad\ninfo: {name: bad, severity: info, tags: [exposure]}\nports: [%d]\n"
        "requests:\n  - method: GET\n    path: ['{{BaseURL}}/good']\n"
        "    matchers:\n      - {type: regex, regex: ['(?<n>x)']}\n" % port)
    (d / "good.yaml").write_text(
        "id: good\ninfo: {name: good, severity: info, tags: [exposure]}\nports: [%d]\n"
        "requests:\n  - method: GET\n    path: ['{{BaseURL}}/good']\n"
        "    matchers:\n      - {type: word, words: ['HIT']}\n" % port)
    cfg = {"engine": {"enabled": True, "templates_dir": str(d), "tag_allowlist": ["exposure"]},
           "http": {"timeout": 2, "retries": 0, "backoff_factor": 0, "verify": False, "proxy_env": "X"}}
    web_utils.clear_cache()
    s = http_client.get_session(cfg)
    a = http_client.RequestAccounting()
    ids = {f["issue_name"] for f in run_templates("127.0.0.1", [port], [], s, a, "s", cfg)}  # must not raise
    assert "good" in ids
