"""TLS/SSL hygiene detection.

Detection-only: opens a TLS connection, reads the negotiated protocol/cipher
and the certificate, and reports weak protocol, weak cipher, expired / soon-to-
expire, self-signed, or hostname-mismatch certificates. Uses only the stdlib
``ssl``/``socket`` — no exploitation.
"""
import socket
import ssl
import time

ISSUE = "tls_ssl_issues"
_WEAK_PROTOCOLS = ("SSLv2", "SSLv3", "TLSv1", "TLSv1.1")
_WEAK_CIPHER_TOKENS = ("RC4", "3DES", "DES-", "NULL", "EXPORT", "MD5", "ANON", "ADH")
_TLS_PORTS = (443, 8443, 9443, 10443, 993, 995, 465, 636, 989, 990, 5986)


def _days_to_expiry(not_after):
    try:
        expires = time.mktime(time.strptime(not_after, "%b %d %H:%M:%S %Y %Z"))
    except (ValueError, TypeError):
        return None
    return (expires - time.time()) / 86400.0


def assess(protocol, cipher, verify_error, cert, host):
    """Pure logic: given a connection's facts, return a list of issue dicts."""
    issues = []
    if protocol in _WEAK_PROTOCOLS:
        issues.append({"kind": "weak-protocol", "detail": "negotiated %s" % protocol})
    if cipher:
        upper = cipher.upper()
        if any(tok in upper for tok in _WEAK_CIPHER_TOKENS):
            issues.append({"kind": "weak-cipher", "detail": cipher})

    err = (verify_error or "").lower()
    if "expired" in err:
        issues.append({"kind": "expired", "detail": verify_error})
    elif "self" in err and "signed" in err:
        issues.append({"kind": "self-signed", "detail": verify_error})
    elif "hostname mismatch" in err or "doesn't match" in err or "not match" in err:
        issues.append({"kind": "hostname-mismatch", "detail": verify_error})
    elif err:
        issues.append({"kind": "cert-verify-failed", "detail": verify_error})

    if cert and not any(i["kind"] in ("expired",) for i in issues):
        days = _days_to_expiry(cert.get("notAfter"))
        if days is not None:
            if days < 0:
                issues.append({"kind": "expired", "detail": "notAfter %s" % cert.get("notAfter")})
            elif days < 30:
                issues.append({"kind": "expiring-soon", "detail": "%d days left" % int(days)})
    return issues


def _probe(host, port, timeout=8):
    protocol = cipher = verify_error = None
    cert = None
    # 1) non-verifying: negotiated protocol + cipher, and cert (binary/dict best-effort)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                protocol = ssock.version()
                c = ssock.cipher()
                cipher = c[0] if c else None
    except Exception as exc:
        return None, None, repr(exc), None
    # 2) verifying: capture why validation fails, or read notAfter when it passes
    vctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with vctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
    except ssl.SSLCertVerificationError as exc:
        verify_error = str(exc)
    except Exception as exc:
        verify_error = str(exc)
    return protocol, cipher, verify_error, cert


def run(asset, ports, config):
    details = []
    for port in ports:
        protocol, cipher, verify_error, cert = _probe(asset, port)
        if protocol is None and verify_error is None:
            continue  # not a TLS service / unreachable
        for issue in assess(protocol, cipher, verify_error, cert, asset):
            details.append({
                "issue_result": "TLS %s on port %s: %s" % (issue["kind"], port, issue["detail"]),
                "port": str(port),
                "confidence": "high",
                "raw_data": {"kind": issue["kind"], "protocol": protocol, "cipher": cipher},
            })
    return {"issue_name": ISSUE, "issue_details": details}


if __name__ == "__main__":
    print(run("example.com", [443], {}))
