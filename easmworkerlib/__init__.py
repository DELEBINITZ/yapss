"""LOCAL STUB of the internal ``easmworkerlib`` package.

This is NOT the real library. It provides just enough surface for yapss to
run standalone (local harness + tests). At deploy the real ``easmworkerlib``
replaces this package unchanged. Nothing here talks to AWS, Celery, or any
internal service.
"""
import hashlib
import os


def get_fr_scanner_http_header():
    """Return the scanner-identification header.

    Mirrors the real lib: MD5 of ``CLIENT_ID`` (empty string when unset).
    """
    client_id = os.environ.get("CLIENT_ID") or ""
    return {"X-FR-Scanner": hashlib.md5(client_id.encode()).hexdigest()}
