"""DNS hygiene detection (email-auth records, DNSSEC, zone transfer).

Detection-only reads: missing SPF, missing/weak DMARC, missing DNSSEC, and an
open AXFR zone transfer (a misconfiguration that leaks the whole zone). Uses
dnspython when available; degrades to no findings (logged) if it is not.
"""
import logging

logger = logging.getLogger(__name__)
ISSUE = "dns_misconfiguration"

try:
    import dns.resolver
    import dns.query
    import dns.zone
    _HAVE_DNS = True
except Exception:  # pragma: no cover
    _HAVE_DNS = False


def assess(facts):
    """Pure logic over collected DNS facts -> list of issue dicts."""
    issues = []
    txt = facts.get("txt") or []
    dmarc = facts.get("dmarc") or []
    if not any(t.lower().startswith("v=spf1") for t in txt):
        issues.append({"kind": "missing-spf", "detail": "no v=spf1 TXT record"})
    if not any("v=dmarc1" in t.lower() for t in dmarc):
        issues.append({"kind": "missing-dmarc", "detail": "no DMARC record"})
    elif any("p=none" in t.lower().replace(" ", "") for t in dmarc):
        issues.append({"kind": "weak-dmarc", "detail": "DMARC policy p=none"})
    if not facts.get("dnssec"):
        issues.append({"kind": "missing-dnssec", "detail": "no DNSKEY record"})
    if facts.get("axfr"):
        issues.append({"kind": "zone-transfer",
                       "detail": "AXFR open (%d records leaked)" % len(facts["axfr"])})
    return issues


def _txt(name):
    out = []
    try:
        for rdata in dns.resolver.resolve(name, "TXT"):
            out.append(b"".join(rdata.strings).decode("utf-8", "ignore")
                       if hasattr(rdata, "strings") else str(rdata).strip('"'))
    except Exception:
        pass
    return out


def _has_dnssec(domain):
    try:
        dns.resolver.resolve(domain, "DNSKEY")
        return True
    except Exception:
        return False


def _axfr(domain):
    records = []
    try:
        for ns in dns.resolver.resolve(domain, "NS"):
            nsname = str(ns.target).rstrip(".")
            try:
                 nsip = str(dns.resolver.resolve(nsname, "A")[0])
            except Exception:
                continue
            try:
                zone = dns.zone.from_xfr(dns.query.xfr(nsip, domain, timeout=5))
                records.extend(str(n) for n in zone.nodes.keys())
            except Exception:
                continue
    except Exception:
        pass
    return records


def collect(domain):
    return {
        "txt": _txt(domain),
        "dmarc": _txt("_dmarc." + domain),
        "dnssec": _has_dnssec(domain),
        "axfr": _axfr(domain),
    }


def run(asset, ports, config):
    if not _HAVE_DNS:
        logger.warning("dnspython unavailable; dns_audit skipped for %s", asset)
        return {"issue_name": ISSUE, "issue_details": []}
    details = []
    for issue in assess(collect(asset)):
        details.append({
            "issue_result": "DNS %s for %s: %s" % (issue["kind"], asset, issue["detail"]),
            "confidence": "high" if issue["kind"] == "zone-transfer" else "medium",
            "raw_data": {"kind": issue["kind"]},
        })
    return {"issue_name": ISSUE, "issue_details": details}


if __name__ == "__main__":
    print(run("example.com", [], {}))
