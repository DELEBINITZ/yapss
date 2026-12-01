import hashlib

from easmworkerlib import get_fr_scanner_http_header, scan_caching


def test_fr_header_is_md5_of_client_id(monkeypatch):
    monkeypatch.setenv("CLIENT_ID", "abc")
    expected = hashlib.md5("abc".encode()).hexdigest()
    assert get_fr_scanner_http_header()["X-FR-Scanner"] == expected


def test_scan_cache_set_get():
    scan_caching.set("k", {"v": 1})
    assert scan_caching.get("k") == {"v": 1}


def test_scan_cache_miss_is_none():
    assert scan_caching.get("definitely-absent-key") is None
