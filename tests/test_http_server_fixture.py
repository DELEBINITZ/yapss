import requests


def test_http_server_fixture_serves_registered_path(http_server):
    base, register = http_server
    register("/x", status=200, body="hi")
    resp = requests.get(base + "/x")
    assert resp.status_code == 200
    assert resp.text == "hi"
