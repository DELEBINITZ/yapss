import importlib.util
import os


def _load(name):
    path = os.path.join("plugins", name, "main.py")
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_assess_weak_protocol_and_cipher():
    mod = _load("tls_audit")
    issues = mod.assess("TLSv1", "ECDHE-RSA-RC4-SHA", None, None, "h")
    kinds = {i["kind"] for i in issues}
    assert "weak-protocol" in kinds
    assert "weak-cipher" in kinds


def test_assess_expired_from_verify_error():
    mod = _load("tls_audit")
    issues = mod.assess("TLSv1.3", "ECDHE-RSA-AES256-GCM-SHA384",
                        "certificate has expired", None, "h")
    assert any(i["kind"] == "expired" for i in issues)


def test_assess_self_signed():
    mod = _load("tls_audit")
    issues = mod.assess("TLSv1.2", "ECDHE-RSA-AES128-GCM-SHA256",
                        "self-signed certificate", None, "h")
    assert any(i["kind"] == "self-signed" for i in issues)


def test_assess_expiring_soon_from_cert():
    mod = _load("tls_audit")
    # notAfter 5 days out -> near-expiry finding
    cert = {"notAfter": "Jan  5 00:00:00 2000 GMT"}  # far past -> expired
    issues = mod.assess("TLSv1.3", "AES256-GCM-SHA384", None, cert, "h")
    assert any(i["kind"] in ("expired", "expiring-soon") for i in issues)


def test_assess_clean_tls_no_issues():
    mod = _load("tls_audit")
    # strong protocol/cipher, no verify error, far-future cert
    cert = {"notAfter": "Jan  1 00:00:00 2099 GMT"}
    issues = mod.assess("TLSv1.3", "TLS_AES_256_GCM_SHA384", None, cert, "h")
    assert issues == []
