#!/usr/bin/env python3
"""Build-time refresh of vendored threat-intel snapshots (NOT run at scan time).

Pulls public feeds and trims them into small committed data files:
  - data/kev.json   : all CISA KEV cveIDs (ids only — compact, bool lookups)
  - data/epss.csv   : FIRST EPSS scores trimmed to the CVEs we check
  - data/takeover_fingerprints.json : can-i-take-over-xyz service fingerprints

Usage: python3 scripts/refresh_feeds.py [kev|epss|takeover|all]
This is the documented refresh seam from the design; the scanner itself only
reads the committed outputs via common/kev_epss.py.
"""
import gzip
import io
import json
import os
import sys

import requests

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA = os.path.join(ROOT, "data")

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://epss.cyentia.com/epss_scores-current.csv.gz"
TAKEOVER_URL = "https://raw.githubusercontent.com/EdOverflow/can-i-take-over-xyz/master/fingerprints.json"

# CVEs the shipped templates/plugins check — EPSS is trimmed to these.
TRACKED_CVES = [
    "CVE-2021-44228", "CVE-2021-45046", "CVE-2023-3519", "CVE-2022-38463",
    "CVE-2022-36883", "CVE-2022-0540", "CVE-2022-26138", "CVE-2022-28219",
    "CVE-2023-36845", "CVE-2022-22242", "CVE-2022-21500", "CVE-2022-24288",
    "CVE-2023-26360", "CVE-2025-29927", "CVE-2024-3400", "CVE-2023-34362",
]


def refresh_kev():
    resp = requests.get(KEV_URL, timeout=60)
    resp.raise_for_status()
    doc = resp.json()
    cves = sorted({v["cveID"] for v in doc.get("vulnerabilities", [])})
    out = {"catalogVersion": doc.get("catalogVersion"), "count": len(cves), "cves": cves}
    path = os.path.join(DATA, "kev.json")
    with open(path, "w") as handle:
        json.dump(out, handle, indent=0)
        handle.write("\n")
    print("wrote %s (%d KEV cves)" % (path, len(cves)))


def refresh_epss():
    resp = requests.get(EPSS_URL, timeout=60)
    resp.raise_for_status()
    text = gzip.GzipFile(fileobj=io.BytesIO(resp.content)).read().decode("utf-8")
    wanted = set(TRACKED_CVES)
    rows = []
    for line in text.splitlines():
        if not line or line.startswith("#") or line.startswith("cve,"):
            continue
        parts = line.split(",")
        if parts[0] in wanted:
            rows.append((parts[0], parts[1], parts[2] if len(parts) > 2 else ""))
    path = os.path.join(DATA, "epss.csv")
    with open(path, "w") as handle:
        handle.write("cve,epss,percentile\n")
        for cve, epss, pct in sorted(rows):
            handle.write("%s,%s,%s\n" % (cve, epss, pct))
    print("wrote %s (%d of %d tracked CVEs found)" % (path, len(rows), len(wanted)))


def refresh_takeover():
    resp = requests.get(TAKEOVER_URL, timeout=60)
    resp.raise_for_status()
    path = os.path.join(DATA, "takeover_fingerprints.json")
    with open(path, "w") as handle:
        json.dump(resp.json(), handle, indent=2)
        handle.write("\n")
    print("wrote %s" % path)


def main(argv):
    which = argv[1] if len(argv) > 1 else "all"
    if which in ("kev", "all"):
        refresh_kev()
    if which in ("epss", "all"):
        refresh_epss()
    if which in ("takeover", "all"):
        refresh_takeover()


if __name__ == "__main__":
    main(sys.argv)
