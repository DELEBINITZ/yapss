"""Page fetching with a correct, TTL'd cache and shared request helpers.

Unlike the audited original, the cache stores the *real* status code and
headers (never a forged 200 with empty headers), is keyed by ``scan_id`` so
long-lived workers don't bleed content across scans, and honours a TTL.
"""
import time

try:
    from urllib.parse import urlparse
except ImportError:  # pragma: no cover - py2 only
    from urlparse import urlparse

from easmworkerlib import get_fr_scanner_http_header

from common import http_client, useragent

_HTTPS_PORTS = (443, 8443, 9090)
# key (scan_id, url) -> (status, headers, body, ts, ttl)
_CACHE = {}


class CachedResponse(object):
    """Minimal response view the engine matchers and plugins consume."""

    def __init__(self, status_code, headers, text, url):
        self.status_code = status_code
        self.headers = dict(headers or {})
        self.text = text or ""
        self.url = url


def get_scheme(port):
    """Map a port to its scheme. Only the explicit TLS ports are https."""
    try:
        port = int(port)
    except (TypeError, ValueError):
        return "http"
    return "https" if port in _HTTPS_PORTS else "http"


def build_headers(asset, extra=None):
    """Standard probe headers: bare-host ``Host``, modern UA, scanner id."""
    headers = {"Host": asset, "User-Agent": useragent.get_user_agent()}
    headers.update(get_fr_scanner_http_header())
    if extra:
        headers.update(extra)
    return headers


def _host_of(url):
    netloc = urlparse(url).netloc
    return netloc or url


def get_page_source(url, session, accounting, scan_id, cache=True, ttl=900, **kwargs):
    """Fetch ``url`` as a ``CachedResponse`` (or ``None`` on network error)."""
    key = (scan_id, url)
    if cache:
        item = _CACHE.get(key)
        if item is not None:
            status, headers, body, ts, item_ttl = item
            if item_ttl is None or (time.time() - ts) < item_ttl:
                return CachedResponse(status, headers, body, url)
            _CACHE.pop(key, None)

    headers = build_headers(_host_of(url), kwargs.pop("headers", None))
    resp = http_client.request(session, "GET", url, accounting, headers=headers, **kwargs)
    if resp is None:
        return None
    cached = CachedResponse(resp.status_code, resp.headers, resp.text, resp.url)
    if cache:
        _CACHE[key] = (cached.status_code, cached.headers, cached.text, time.time(), ttl)
    return cached


def clear_cache():
    """Test/health helper: drop all cached responses."""
    _CACHE.clear()
