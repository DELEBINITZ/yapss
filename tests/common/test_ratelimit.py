import threading
import time

from common.ratelimit import HostLimiter, looks_like_honeypot
from common.web_utils import CachedResponse


def test_limiter_caps_concurrency():
    lim = HostLimiter(1)
    order = []
    held = lim.slot("h")
    held.__enter__()  # occupy the single slot
    done = threading.Event()

    def worker():
        with lim.slot("h"):
            order.append("second")
            done.set()

    th = threading.Thread(target=worker)
    th.start()
    time.sleep(0.1)
    assert order == []  # blocked while slot held
    held.__exit__(None, None, None)  # release
    assert done.wait(1)
    assert order == ["second"]
    th.join()


def test_honeypot_all_identical_200():
    same = [CachedResponse(200, {}, "IDENTICAL", "u%d" % i) for i in range(3)]
    assert looks_like_honeypot(same) is True
    varied = [
        CachedResponse(200, {}, "a", "u1"),
        CachedResponse(404, {}, "b", "u2"),
        CachedResponse(200, {}, "c", "u3"),
    ]
    assert looks_like_honeypot(varied) is False
