from common import http_client, web_utils

CONFIG = {"http": {"timeout": 2, "retries": 0, "backoff_factor": 0, "verify": False, "proxy_env": "CUSTOM_HTTP_PROXY"}}


def _ctx():
    web_utils.clear_cache()
    return http_client.get_session(CONFIG), http_client.RequestAccounting()


def test_get_scheme_mapping():
    assert web_utils.get_scheme(443) == "https"
    assert web_utils.get_scheme(80) == "http"
    assert web_utils.get_scheme(8443) == "https"
    assert web_utils.get_scheme(9090) == "https"
    assert web_utils.get_scheme(8080) == "http"
    assert web_utils.get_scheme(1443) == "http"  # pins the endswith('443') bug fix


def test_build_headers_host_is_bare_asset():
    headers = web_utils.build_headers("example.com")
    assert headers["Host"] == "example.com"
    assert "://" not in headers["Host"]
    assert headers["User-Agent"].startswith("Mozilla/")
    assert "X-FR-Scanner" in headers


def test_cache_preserves_404(http_server):
    base, register = http_server
    session, acc = _ctx()
    register("/nf", status=404, body="nope")
    first = web_utils.get_page_source(base + "/nf", session, acc, scan_id="s1")
    assert first.status_code == 404
    register("/nf", status=200, body="now ok")  # server changes...
    second = web_utils.get_page_source(base + "/nf", session, acc, scan_id="s1")
    assert second.status_code == 404  # ...cache still serves the real 404, never a forged 200


def test_cache_ttl_expiry(http_server):
    base, register = http_server
    session, acc = _ctx()
    register("/t", status=200, body="a")
    first = web_utils.get_page_source(base + "/t", session, acc, scan_id="s2", ttl=0)
    assert first.text == "a"
    register("/t", status=200, body="b")
    second = web_utils.get_page_source(base + "/t", session, acc, scan_id="s2", ttl=0)
    assert second.text == "b"  # ttl=0 forces refetch
