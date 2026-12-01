import socket

from common import fingerprint, http_client, web_utils

CONFIG = {
    "http": {"timeout": 2, "retries": 0, "backoff_factor": 0, "verify": False, "proxy_env": "CUSTOM_HTTP_PROXY"},
    "fingerprint": {"enabled": True, "data": "data/fingerprints.json"},
}


def _closed_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _ctx():
    web_utils.clear_cache()
    return http_client.get_session(CONFIG), http_client.RequestAccounting()


def _port_of(base):
    return int(base.rsplit(":", 1)[1])


def test_detects_tech_from_header(http_server):
    base, register = http_server
    register("/", status=200, headers={"Server": "nginx/1.25.3"}, body="hello")
    session, acc = _ctx()
    result = fingerprint.fingerprint("127.0.0.1", [_port_of(base)], session, acc, "s1", CONFIG)
    assert "nginx" in result.technologies
    assert result.recon_failed is False


def test_detects_from_html_regex(http_server):
    base, register = http_server
    register("/", status=200, body="<link href='/wp-content/themes/x/style.css'>")
    session, acc = _ctx()
    result = fingerprint.fingerprint("127.0.0.1", [_port_of(base)], session, acc, "s2", CONFIG)
    assert "wordpress" in result.technologies


def test_recon_failed_on_network_error():
    session, acc = _ctx()
    result = fingerprint.fingerprint("127.0.0.1", [_closed_port()], session, acc, "s3", CONFIG)
    assert result.recon_failed is True
    assert result.technologies == []
