import socket

from common import http_client


def _closed_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


CONFIG = {"http": {"timeout": 2, "retries": 0, "backoff_factor": 0, "verify": False, "proxy_env": "CUSTOM_HTTP_PROXY"}}


def test_request_counts_ok(http_server):
    base, register = http_server
    register("/ok", status=200, body="x")
    session = http_client.get_session(CONFIG)
    acc = http_client.RequestAccounting()
    resp = http_client.request(session, "GET", base + "/ok", acc)
    assert resp is not None and resp.status_code == 200
    assert acc.ok == 1 and acc.net_fail == 0


def test_request_counts_net_fail():
    session = http_client.get_session(CONFIG)
    acc = http_client.RequestAccounting()
    resp = http_client.request(session, "GET", "http://127.0.0.1:%d/" % _closed_port(), acc)
    assert resp is None
    assert acc.net_fail == 1


def test_fail_ratio(http_server):
    base, register = http_server
    register("/ok", status=200, body="x")
    session = http_client.get_session(CONFIG)
    acc = http_client.RequestAccounting()
    http_client.request(session, "GET", base + "/ok", acc)
    for _ in range(3):
        http_client.request(session, "GET", "http://127.0.0.1:%d/" % _closed_port(), acc)
    assert acc.total() == 4
    assert acc.fail_ratio() == 0.75


def test_no_proxy_env_runs_direct(http_server, monkeypatch):
    monkeypatch.delenv("CUSTOM_HTTP_PROXY", raising=False)
    base, register = http_server
    register("/ok", status=200, body="x")
    session = http_client.get_session(CONFIG)
    assert not session.proxies
    acc = http_client.RequestAccounting()
    resp = http_client.request(session, "GET", base + "/ok", acc)
    assert resp is not None and resp.status_code == 200
