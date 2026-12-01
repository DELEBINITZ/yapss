"""Central HTTP session factory with retry, proxy wiring, and per-task
request accounting. Every outbound request in yapss goes through
``request()`` so a dead egress proxy becomes a measurable signal
(see ``RequestAccounting``) instead of a silently swallowed failure.
"""
import os

import requests
from requests.adapters import HTTPAdapter

try:  # urllib3 ships inside requests in some builds
    from urllib3.util.retry import Retry
except ImportError:  # pragma: no cover
    from requests.packages.urllib3.util.retry import Retry


class RequestAccounting(object):
    """Counts successful vs. network-failed requests for one scan task."""

    def __init__(self):
        self.ok = 0
        self.net_fail = 0

    def total(self):
        return self.ok + self.net_fail

    def fail_ratio(self):
        total = self.total()
        if total == 0:
            return 0.0
        return self.net_fail / float(total)


def _build_adapter(retries, backoff):
    if retries and retries > 0:
        kwargs = dict(total=retries, backoff_factor=backoff,
                      status_forcelist=(500, 502, 503, 504))
        try:
            retry = Retry(allowed_methods=None, **kwargs)
        except TypeError:  # older urllib3 names it method_whitelist
            retry = Retry(method_whitelist=None, **kwargs)
        return HTTPAdapter(max_retries=retry)
    return HTTPAdapter(max_retries=0)


def get_session(config):
    """Return a configured ``requests.Session``.

    Proxy comes from the env var named by ``config['http']['proxy_env']``
    when set; otherwise the session runs direct (no proxies).
    """
    http = (config or {}).get("http", {})
    session = requests.Session()
    adapter = _build_adapter(int(http.get("retries", 0) or 0),
                             float(http.get("backoff_factor", 0) or 0))
    session.mount("http://", adapter)
    session.mount("https://", adapter)

    proxy_env = http.get("proxy_env")
    proxy_val = os.environ.get(proxy_env) if proxy_env else None
    if proxy_val:
        session.proxies = {"http": proxy_val, "https": proxy_val}

    # Defaults applied in request(); requests.Session has no native default.
    session._yapss_timeout = http.get("timeout", 10)
    session._yapss_verify = http.get("verify", False)
    return session


def request(session, method, url, accounting, **kwargs):
    """Perform a request, counting the outcome.

    Returns the ``Response`` on success (``accounting.ok`` += 1), or ``None``
    on any ``requests.RequestException`` (``accounting.net_fail`` += 1). Never
    raises for network errors — callers get an explicit ``None``.
    """
    kwargs.setdefault("timeout", getattr(session, "_yapss_timeout", 10))
    kwargs.setdefault("verify", getattr(session, "_yapss_verify", False))
    try:
        resp = session.request(method, url, **kwargs)
        accounting.ok += 1
        return resp
    except requests.RequestException:
        accounting.net_fail += 1
        return None
