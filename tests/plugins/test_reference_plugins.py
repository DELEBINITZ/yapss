import importlib.util
import os

from common import web_utils

HTTP = {"http": {"timeout": 2, "retries": 0, "backoff_factor": 0, "verify": False, "proxy_env": "CUSTOM_HTTP_PROXY"}}


def _load(name):
    path = os.path.join("plugins", name, "main.py")
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _port(base):
    return int(base.rsplit(":", 1)[1])


def _assert_contract(result):
    assert isinstance(result, dict)
    assert "issue_name" in result and "issue_details" in result
    assert isinstance(result["issue_details"], list)


def test_jenkins_detects_marker(http_server):
    web_utils.clear_cache()
    base, register = http_server
    register("/git/notifyCommit", 200, body="repository: x\nSCM API plugin loaded")
    mod = _load("jenkins_cve_2022_36883")
    result = mod.run("127.0.0.1", [_port(base)], HTTP)
    _assert_contract(result)
    assert result["issue_name"] == "jenkins_cve_2022_36883"
    assert len(result["issue_details"]) == 1
    assert result["issue_details"][0]["cve"] == "CVE-2022-36883"


def test_webpage_secrets_uses_common(http_server):
    web_utils.clear_cache()
    base, register = http_server
    register("/", 200, body="config AKIAIOSFODNN7EXAMPLE here")
    mod = _load("webpage_secrets")
    result = mod.run("127.0.0.1", [_port(base)], HTTP)
    _assert_contract(result)
    names = [d["raw_data"]["name"] for d in result["issue_details"]]
    assert "aws-access-key-id" in names
    # the full secret must NOT be echoed back
    assert all("EXAMPLE" not in d["raw_data"]["match_prefix"] for d in result["issue_details"])


def test_internal_ip_scanner_flags_leaked_rfc1918(http_server):
    web_utils.clear_cache()
    base, register = http_server
    register("/", 200, body="backend at 10.1.2.3 and 192.168.0.9")
    mod = _load("internal_ip_scanner")
    result = mod.run("127.0.0.1", [_port(base)], HTTP)
    _assert_contract(result)
    assert result["issue_details"]
    addrs = result["issue_details"][0]["raw_data"]["addresses"]
    assert "10.1.2.3" in addrs and "192.168.0.9" in addrs


def test_log4j_disabled_returns_no_finding(http_server):
    web_utils.clear_cache()
    base, register = http_server
    register("/", 200, body="ok")
    mod = _load("log4j_cve_2021_44228")
    cfg = dict(HTTP)
    cfg["interactsh"] = {"enabled": False, "server": ""}
    result = mod.run("127.0.0.1", [_port(base)], cfg)  # must not raise
    _assert_contract(result)
    assert result["issue_details"] == []


def test_log4j_enabled_oob_confirms(http_server):
    web_utils.clear_cache()
    base, register = http_server
    register("/", 200, body="ok")
    mod = _load("log4j_cve_2021_44228")

    class FakeClient(object):
        enabled = True

        def new_correlation_url(self):
            return "abc123.oob.test"

        def poll(self):
            return [{"protocol": "ldap", "id": 1}]

    cfg = dict(HTTP)
    cfg["_interactsh_client"] = FakeClient()
    result = mod.run("127.0.0.1", [_port(base)], cfg)
    _assert_contract(result)
    assert len(result["issue_details"]) == 1
    assert result["issue_details"][0]["confidence"] == "high"
    assert result["issue_details"][0]["cve"] == "CVE-2021-44228"


def test_takeover_nxdomain_cname(monkeypatch):
    mod = _load("subdomain_takeover")
    monkeypatch.setattr(mod, "resolve_cname", lambda host: "myapp.us-east-1.elasticbeanstalk.com")
    monkeypatch.setattr(mod, "host_resolves", lambda host: False)
    result = mod.run("sub.example.com", [80], HTTP)
    _assert_contract(result)
    assert result["issue_details"]
    assert "Elastic Beanstalk" in result["issue_details"][0]["raw_data"]["service"]
