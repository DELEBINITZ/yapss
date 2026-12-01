import importlib.util
import os


def _load(name):
    path = os.path.join("plugins", name, "main.py")
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_identify_ssh():
    mod = _load("service_banner")
    out = mod.identify(b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1\r\n")
    assert out["service"] == "ssh"
    assert "OpenSSH_8.9p1" in out["version"]


def test_identify_ftp():
    mod = _load("service_banner")
    out = mod.identify(b"220 (vsFTPd 3.0.3)\r\n")
    assert out["service"] == "ftp"
    assert "vsFTPd 3.0.3" in out["version"]


def test_identify_smtp():
    mod = _load("service_banner")
    out = mod.identify(b"220 mail.example.com ESMTP Postfix (Ubuntu)\r\n")
    assert out["service"] == "smtp"


def test_identify_empty_is_none():
    mod = _load("service_banner")
    assert mod.identify(b"") is None
    assert mod.identify(b"\x00\x01\x02") is None  # non-printable junk
