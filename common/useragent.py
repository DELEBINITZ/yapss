"""User-Agent rotation + proxy helpers.

The UA pool is a current, periodically-refreshable corpus (``data/
user_agents.txt``) — not the stale 2013-2018 strings a WAF flags instantly.
``get_requests_https_proxy`` returns ``None`` when no proxy is configured so
standalone scans proceed direct, logging the condition once.
"""
import logging
import os
import random

logger = logging.getLogger(__name__)

_POOL = None
_PROXY_WARNED = False
_FALLBACK = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
_DATA = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                     "data", "user_agents.txt")


def load_pool():
    """Load and cache the UA pool; falls back to a single current UA."""
    global _POOL
    if _POOL is None:
        pool = []
        try:
            with open(_DATA) as handle:
                for line in handle:
                    line = line.strip()
                    if line and not line.startswith("#"):
                        pool.append(line)
        except IOError:
            pool = []
        _POOL = pool or [_FALLBACK]
    return _POOL


def get_user_agent():
    """Return a random current User-Agent string (always a ``str``)."""
    return random.choice(load_pool())


def get_requests_https_proxy():
    """Return ``{"http":..,"https":..}`` from ``CUSTOM_HTTP_PROXY`` or ``None``."""
    global _PROXY_WARNED
    val = os.environ.get("CUSTOM_HTTP_PROXY")
    if not val:
        if not _PROXY_WARNED:
            logger.warning("CUSTOM_HTTP_PROXY unset; requests will run direct")
            _PROXY_WARNED = True
        return None
    return {"http": val, "https": val}
