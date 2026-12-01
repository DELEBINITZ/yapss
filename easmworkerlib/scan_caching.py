"""STUB — real lib is a Redis-backed per-scan cache. Local = in-memory dict."""
import time

_STORE = {}


def set(key, value, ttl=None):
    """Store ``value`` under ``key``; expires after ``ttl`` seconds if given."""
    expires = None if ttl is None else time.time() + ttl
    _STORE[key] = (value, expires)


def get(key):
    """Return the stored value, or ``None`` if missing or expired."""
    item = _STORE.get(key)
    if item is None:
        return None
    value, expires = item
    if expires is not None and time.time() >= expires:
        _STORE.pop(key, None)
        return None
    return value


def clear():
    """Test helper: drop all cached entries."""
    _STORE.clear()
