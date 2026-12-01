"""Service banner / version detection on non-HTTP ports.

Detection-only: connects, reads whatever banner the service volunteers, and
reports the service + version string (useful inventory + feeds version-based
CVE mapping). It does not send protocol commands or probes beyond the initial
read, so it won't disturb the service.
"""
import socket

ISSUE = "service_version_disclosure"
_DEFAULT_PORTS = (21, 22, 23, 25, 110, 143, 465, 587, 993, 995, 3306, 5432)


def identify(banner):
    """Map a banner (bytes) to ``{service, version, banner}`` or ``None``."""
    if not banner:
        return None
    try:
        text = banner.decode("utf-8", "ignore").strip()
    except Exception:
        return None
    if not text or not any(32 <= ord(c) < 127 for c in text):
        return None
    printable = "".join(c for c in text if 32 <= ord(c) < 127).strip()
    if len(printable) < 3:
        return None
    first = printable.splitlines()[0]
    low = printable.lower()

    if first.startswith("SSH-"):
        return {"service": "ssh", "version": first, "banner": first}
    if "vsftpd" in low or "proftpd" in low or "filezilla" in low or "ftp" in low and first.startswith("220"):
        return {"service": "ftp", "version": first, "banner": first}
    if "esmtp" in low or "smtp" in low or "postfix" in low or "exim" in low or "sendmail" in low:
        return {"service": "smtp", "version": first, "banner": first}
    if first.startswith("+OK"):
        return {"service": "pop3", "version": first, "banner": first}
    if first.startswith("* OK") or "imap" in low:
        return {"service": "imap", "version": first, "banner": first}
    if "mysql" in low or "mariadb" in low:
        return {"service": "mysql", "version": first, "banner": first}
    if first.startswith("220") or first.startswith("200"):
        return {"service": "unknown", "version": first, "banner": first}
    return {"service": "unknown", "version": first, "banner": first}


def _grab(host, port, timeout=5):
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            return sock.recv(1024)
    except Exception:
        return b""


def run(asset, ports, config):
    details = []
    for port in ports:
        info = identify(_grab(asset, port))
        if not info:
            continue
        details.append({
            "issue_result": "%s service banner on port %s: %s" % (info["service"], port, info["version"]),
            "port": str(port),
            "confidence": "high",
            "raw_data": {"service": info["service"], "banner": info["banner"][:200]},
        })
    return {"issue_name": ISSUE, "issue_details": details}


if __name__ == "__main__":
    print(run("127.0.0.1", [22], {}))
