import re

from common import interactsh

DISABLED = {"interactsh": {"enabled": False, "server": "", "token_env": "INTERACTSH_TOKEN"}}
ENABLED = {"interactsh": {"enabled": True, "server": "oob.example.test", "token_env": "INTERACTSH_TOKEN"}}


def test_disabled_when_no_server():
    client = interactsh.InteractshClient(DISABLED)
    assert client.enabled is False
    assert client.new_correlation_url() is None
    assert client.poll() == []


def test_correlation_id_charset():
    client = interactsh.InteractshClient(ENABLED)
    assert client.enabled is True
    url = client.new_correlation_url()
    assert url.endswith(".oob.example.test")
    cid = url.split(".", 1)[0]
    assert re.match(r"^[a-z0-9]+$", cid)
    # fixed length, not variable/biased
    assert cid == client.new_correlation_url().split(".", 1)[0] or len(cid) == len(client.new_correlation_url().split(".", 1)[0])


def test_poll_handles_bad_json(monkeypatch):
    client = interactsh.InteractshClient(ENABLED)

    class BadResp(object):
        def json(self):
            raise ValueError("not json")

    monkeypatch.setattr(client, "_http_get", lambda url: BadResp())
    assert client.poll() == []  # guarded, no raise
