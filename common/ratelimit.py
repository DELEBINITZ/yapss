"""Shared per-host rate limiting + a simple honeypot heuristic.

A multi-tenant scanner that fires N checks at one asset must not become N
simultaneous connections with no ceiling (lockouts, poisoning). ``HostLimiter``
caps concurrency per host; ``looks_like_honeypot`` flags a tarpit that answers
every path identically.
"""
import threading


class _Slot(object):
    def __init__(self, sem):
        self._sem = sem

    def __enter__(self):
        self._sem.acquire()
        return self

    def __exit__(self, *exc):
        self._sem.release()
        return False


class HostLimiter(object):
    def __init__(self, max_per_host):
        self.max_per_host = max(1, int(max_per_host))
        self._sems = {}
        self._lock = threading.Lock()

    def slot(self, host):
        """Return a context manager that bounds concurrency for ``host``."""
        with self._lock:
            sem = self._sems.get(host)
            if sem is None:
                sem = threading.Semaphore(self.max_per_host)
                self._sems[host] = sem
        return _Slot(sem)


def looks_like_honeypot(responses, min_count=3):
    """True when >= ``min_count`` responses are all 200 with identical bodies."""
    if not responses or len(responses) < min_count:
        return False
    if any(getattr(r, "status_code", None) != 200 for r in responses):
        return False
    bodies = set(getattr(r, "text", "") for r in responses)
    return len(bodies) == 1
