"""KEV / EPSS lookups over vendored offline snapshots (see scripts/refresh_feeds.py).

Pure offline at scan time. ``lookup`` answers "is this CVE known-exploited and
how likely is exploitation", and ``severity`` escalates a base rating to
``critical`` when a CVE is in CISA KEV or has EPSS >= 0.5 — exploitation-informed
prioritization instead of CVSS alone.
"""
import json
import os

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_DEFAULT_KEV = os.path.join(_ROOT, "data", "kev.json")
_DEFAULT_EPSS = os.path.join(_ROOT, "data", "epss.csv")
_EPSS_THRESHOLD = 0.5

_kev_path = _DEFAULT_KEV
_epss_path = _DEFAULT_EPSS
_kev = None
_epss = None


def configure(kev_path=None, epss_path=None):
    """Point lookups at specific snapshot files and reset the caches."""
    global _kev_path, _epss_path, _kev, _epss
    _kev_path = kev_path or _DEFAULT_KEV
    _epss_path = epss_path or _DEFAULT_EPSS
    _kev = None
    _epss = None


def _load():
    global _kev, _epss
    if _kev is None:
        try:
            with open(_kev_path) as handle:
                _kev = set(json.load(handle).get("cves", []))
        except (IOError, ValueError):
            _kev = set()
    if _epss is None:
        _epss = {}
        try:
            with open(_epss_path) as handle:
                for line in handle:
                    line = line.strip()
                    if not line or line.startswith("cve,"):
                        continue
                    parts = line.split(",")
                    try:
                        _epss[parts[0]] = float(parts[1])
                    except (IndexError, ValueError):
                        continue
        except IOError:
            pass


def lookup(cve):
    """Return ``{"kev": bool, "epss": Optional[float]}`` for a CVE id."""
    _load()
    return {"kev": cve in _kev, "epss": _epss.get(cve)}


def severity(cve, base):
    """Escalate ``base`` to ``critical`` on KEV or EPSS >= threshold."""
    info = lookup(cve)
    if info["kev"] or (info["epss"] is not None and info["epss"] >= _EPSS_THRESHOLD):
        return "critical"
    return (base or "info").lower()
