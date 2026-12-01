import re

from common import useragent


def test_user_agent_is_str():
    ua = useragent.get_user_agent()
    assert isinstance(ua, str)
    assert ua.startswith("Mozilla/")


def test_corpus_is_modern():
    # Fixes the 2013-2018 corpus bug: the pool must carry a current browser.
    pool = useragent.load_pool()
    majors = []
    for ua in pool:
        m = re.search(r"Chrome/(\d+)", ua)
        if m:
            majors.append(int(m.group(1)))
    assert majors, "no Chrome UA in pool"
    assert max(majors) >= 120


def test_proxy_none_when_unset(monkeypatch):
    monkeypatch.delenv("CUSTOM_HTTP_PROXY", raising=False)
    assert useragent.get_requests_https_proxy() is None


def test_proxy_dict_when_set(monkeypatch):
    monkeypatch.setenv("CUSTOM_HTTP_PROXY", "http://proxy:8080")
    proxy = useragent.get_requests_https_proxy()
    assert proxy == {"http": "http://proxy:8080", "https": "http://proxy:8080"}
