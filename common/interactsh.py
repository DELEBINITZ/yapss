"""Hardened Interactsh / OAST client.

Fixes over the audited original: correlation IDs use a fixed alphabet via
``random.choice`` (not the biased ``chr(ord(i)+rand)`` that could emit
non-alphanumerics / collide), ``poll`` is fully guarded (never crashes a
plugin child on a bad response), the token comes from the environment (not a
committed plaintext), and the client runs in **disabled mode** when no OOB
server is configured — checks that rely on it degrade to fingerprint-only with
lower confidence instead of raising.

Full RSA-register + AES-decrypt against a live Interactsh server is a deploy
seam; the local client provides ID generation, guarded polling, and the
disabled-mode contract the log4j plugin relies on.
"""
import logging
import os
import random
import string

logger = logging.getLogger(__name__)

_ALPHABET = string.ascii_lowercase + string.digits
_ID_LEN = 20


class InteractshClient(object):
    def __init__(self, config):
        cfg = (config or {}).get("interactsh", {})
        self.server = cfg.get("server") or ""
        self.enabled = bool(cfg.get("enabled") and self.server)
        token_env = cfg.get("token_env")
        self.token = os.environ.get(token_env) if token_env else None

    def _gen_id(self):
        return "".join(random.choice(_ALPHABET) for _ in range(_ID_LEN))

    def new_correlation_url(self):
        """Return a unique ``<id>.<server>`` callback host, or ``None`` if disabled."""
        if not self.enabled:
            return None
        return "%s.%s" % (self._gen_id(), self.server)

    def _http_get(self, url):
        try:
            import requests
            headers = {}
            if self.token:
                headers["Authorization"] = self.token
            return requests.get(url, headers=headers, timeout=10, verify=False)
        except Exception:  # network/import issues must not crash the caller
            return None

    def poll(self):
        """Return interaction records (possibly empty). Never raises."""
        if not self.enabled:
            return []
        resp = self._http_get("https://%s/poll" % self.server)
        if resp is None:
            return []
        try:
            data = resp.json()
        except Exception:
            return []
        if not isinstance(data, dict):
            return []
        return data.get("data") or []
